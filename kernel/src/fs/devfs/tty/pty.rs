//! UNIX 98 PTYs. One line discipline per pair. Directory entries never
//! count as open slave descriptors, and dup/fork share an open endpoint.
use super::*;
use crate::{
    fs::{
        devfs::{pts::Devpts, DEV_FS},
        epoll::EdgeSource,
        file::{File, FileObject, OpenContext, OpenFile},
    },
    process::thread::Thread,
    syscall::Oflags,
    vfs::FileSystem,
};
use alloc::sync::Weak;

const TIOCSCTTY: u32 = 0x540e;
const TIOCNOTTY: u32 = 0x5422;
const TIOCGSID: u32 = 0x5429;
const TIOCGPTN: u32 = 0x80045430;
const TIOCSPTLCK: u32 = 0x40045431;
const TIOCGPTLCK: u32 = 0x80045439;
const TIOCGPTPEER: u32 = 0x5441;
const FIONREAD: u32 = 0x541b;
const TIOCOUTQ: u32 = 0x5411;
const TIOCGLCKTRMIOS: u32 = 0x5456;
const TIOCPKT: u32 = 0x5420;
const TIOCGPKT: u32 = 0x80045438;
const TIOCSETD: u32 = 0x5423;
const TIOCGETD: u32 = 0x5424;

// Private scalar ioctls shared with neoos-libc/tty.rs. Only a privileged
// process on its own controlling terminal can inspect or set a timestamp.
const NEO_SUDO_AGE: u32 = 0x4e01;
const NEO_SUDO_SAVE: u32 = 0x4e02;
const NEO_SUDO_CLEAR: u32 = 0x4e03;

pub(super) struct SudoStamp {
    uid: u32,
    account: u64,
    issued: Duration,
}

pub struct Session {
    pub id: u64,
    terminal: Mutex<Weak<Tty>>,
}

impl Session {
    pub fn new(id: u64) -> Arc<Self> {
        Arc::new(Self {
            id,
            terminal: Mutex::new(Weak::new()),
        })
    }

    fn tty(&self) -> Option<Arc<Tty>> {
        self.terminal
            .lock()
            .upgrade()
            .filter(|tty| tty.input.lock().sid == self.id)
    }

    pub(crate) fn terminal_info(&self) -> (usize, i64) {
        let Some(tty) = self.tty() else {
            return (0, -1);
        };
        let dev = match tty.number() {
            Some(n) => make_dev(136 + n / 256, n % 256),
            None => make_dev(5, 0),
        };
        (dev, tty.foreground() as i64)
    }

    pub fn attach(&self, tty: &Arc<Tty>, group: u64) -> KResult<()> {
        let mut binding = self.terminal.lock();
        if let Some(old) = binding.upgrade() {
            if old.input.lock().sid == self.id && !Arc::ptr_eq(&old, tty) {
                return Err(Errno::EPERM);
            }
        }
        let mut state = tty.input.lock();
        if state.hung_up || (state.sid != 0 && state.sid != self.id) {
            return Err(Errno::EPERM);
        }
        if state.sid == 0 {
            state.sid = self.id;
            state.foreground = group;
        }
        *binding = Arc::downgrade(tty);
        Ok(())
    }

    pub fn disconnect(&self) {
        let mut binding = self.terminal.lock();
        if let Some(tty) = binding.upgrade() {
            let mut state = tty.input.lock();
            if state.sid == self.id {
                disconnect(&mut state);
            }
        }
        *binding = Weak::new();
    }
}

// Last close may run with the process table or file table locked.
// Defer group lookup and signal delivery to the console service loop.
static HANGUPS: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

fn disconnect(state: &mut Input) {
    state.sudo_stamp = None;
    if state.foreground != 0 {
        HANGUPS.lock().push((state.sid, state.foreground));
    }
    state.sid = 0;
    state.foreground = 0;
}

pub(super) fn service_hangups() {
    let pending = core::mem::take(&mut *HANGUPS.lock());
    for (sid, group) in pending {
        for process in search_by_group_id(group) {
            if process.lock().session.id == sid {
                for sig in [Signal::SIGHUP, Signal::SIGCONT] {
                    send_signal(process.clone(), -1, SigInfo::new(sig as i32, 128));
                }
            }
        }
    }
}

pub enum TerminalNode {
    Console,
    Controlling,
    Multiplexer(Weak<Devpts>),
    Node(Arc<Tty>),
}

pub enum Pty {
    Master(Arc<Tty>),
    Slave(Arc<Tty>),
}

impl Inode for TerminalNode {
    fn open(&self, ctx: &mut OpenContext) -> KResult<OpenFile> {
        let tty = match self {
            Self::Console => return Ok(OpenFile::Console(TTY.clone())),
            Self::Multiplexer(fs) => {
                let pts = fs.upgrade().ok_or(Errno::ENODEV)?;
                let settings = pts.settings();
                let tty = pts.allocate(|number| {
                    Arc::new(Tty {
                        pts: Some((pts.clone(), number)),
                        input: Line::new(Input {
                            locked: true,
                            uid: ctx.creds.uid.effective,
                            gid: settings.gid.unwrap_or(ctx.creds.gid.effective),
                            mode: settings.mode,
                            ..Input::default()
                        }),
                    })
                })?;
                return Ok(OpenFile::Pty(Arc::new(Pty::Master(tty))));
            }
            Self::Node(tty) => tty.clone(),
            Self::Controlling => {
                let process = ctx.thread.parent.lock();
                if process.detached {
                    return Err(Errno::ENXIO);
                }
                process.session.tty().ok_or(Errno::ENXIO)?
            }
        };
        if tty.pts.is_none() {
            ctx.node = Arc::new(Self::Console);
            return Ok(OpenFile::Console(tty));
        }
        let end = tty.open_slave()?;
        ctx.node = Arc::new(Self::Node(tty.clone()));
        let mut process = ctx.thread.parent.lock();
        if !ctx.flags.contains(Oflags::NOCTTY)
            && process.process_id == process.session.id
            && process.session.tty().is_none()
        {
            // Opening a terminal already owned by another session is permitted,
            // but acquiring it as a controlling terminal is not.
            if process
                .session
                .attach(&tty, process.process_group_id)
                .is_ok()
            {
                process.detached = false;
            }
        }
        Ok(OpenFile::Pty(end))
    }
    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        match self {
            Self::Node(tty) => Some(tty.pts.as_ref()?.0.clone()),
            _ => DEV_FS.fs(),
        }
    }
    fn metadata(&self) -> KResult<Metadata> {
        let mut meta = TTY.metadata()?;
        match self {
            Self::Console => (),
            Self::Controlling => {
                meta.mode = 0o666;
                meta.inode = *TTY_INODE;
                meta.rdev = make_dev(5, 0);
            }
            Self::Multiplexer(_) => {
                meta.mode = 0o666;
                meta.inode = *PTMX_INODE;
                meta.rdev = make_dev(5, 2);
            }
            Self::Node(tty) => {
                let (pts, n) = tty.pts.as_ref().unwrap();
                meta.dev = pts.dev;
                meta.inode = 2 + n;
                meta.rdev = make_dev(136 + n / 256, n % 256);
                let state = tty.input.lock();
                meta.uid = state.uid;
                meta.gid = state.gid;
                meta.mode = state.mode;
            }
        }
        Ok(meta)
    }
    fn update(&self, change: crate::vfs::Change<'_>) -> KResult<()> {
        if let Self::Node(tty) = self {
            let mut state = tty.input.lock();
            let patch = change.resolve(crate::vfs::Permissions {
                uid: state.uid,
                gid: state.gid,
                mode: state.mode,
                kind: FileType::CharDevice,
            })?;
            state.uid = patch.uid.unwrap_or(state.uid);
            state.gid = patch.gid.unwrap_or(state.gid);
            state.mode = patch.mode.unwrap_or(state.mode);
        } else {
            change.resolve(self.metadata()?.permissions())?;
        }
        Ok(())
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        match self {
            Pty::Master(tty) => {
                let (pts, number) = tty.pts.as_ref().unwrap();
                pts.release(*number);
                let mut state = tty.input.lock();
                state.hung_up = true;
                state.flush();
                disconnect(&mut state);
            }
            Pty::Slave(tty) => {
                let mut state = tty.input.lock();
                state.slaves -= 1;
                if state.slaves == 0 {
                    state.output_events += 1;
                    state.flush();
                    state.set_flow(false, true, false);
                }
            }
        }
    }
}

impl Tty {
    fn number(&self) -> Option<usize> {
        self.pts.as_ref().map(|(_, number)| *number)
    }

    fn open_slave(self: &Arc<Self>) -> KResult<Arc<Pty>> {
        let mut state = self.input.lock();
        if state.locked || state.hung_up {
            return Err(Errno::EIO);
        }
        state.slaves += 1;
        state.opened = true;
        Ok(Arc::new(Pty::Slave(self.clone())))
    }

    fn deliver(&self) {
        let pending = core::mem::take(&mut self.input.lock().signals);
        for (group, signal) in pending {
            for process in search_by_group_id(group) {
                send_signal(process, -1, SigInfo::new(signal as i32, 128));
            }
        }
    }

    pub async fn ioctl(
        self: &Arc<Self>,
        thread: &Thread,
        master: bool,
        cmd: u32,
        arg: u64,
    ) -> KResult<usize> {
        let put_int = |value: i32| crate::syscall::write_user_record(thread, arg, value);
        let get_int = || -> KResult<i32> {
            let bytes = thread.vm().lock().get_slice::<u8>(arg, 4)?;
            Ok(i32::from_ne_bytes(bytes.try_into().unwrap()))
        };
        if !master {
            self.check_job(false, Some(cmd)).await?;
        }
        match cmd {
            NEO_SUDO_AGE | NEO_SUDO_SAVE | NEO_SUDO_CLEAR => {
                let p = thread.parent.lock();
                if p.creds.uid.effective != 0
                    || !thread.capable(crate::process::capabilities::SETUID)
                {
                    return Err(Errno::EPERM);
                }
                let mut state = self.input.lock();
                if master
                    || p.detached
                    || state.hung_up
                    || state.sid == 0
                    || state.sid != p.session.id
                {
                    return Err(Errno::ENOTTY);
                }
                let uid = p.creds.uid.real;
                if cmd == NEO_SUDO_CLEAR {
                    if uid == 0 || state.sudo_stamp.as_ref().is_some_and(|s| s.uid == uid) {
                        state.sudo_stamp = None;
                    }
                    return Ok(0);
                }
                if p.process_group_id != state.foreground {
                    return Err(Errno::EPERM);
                }
                let now = crate::arch::timer::rdtsc_timer();
                if cmd == NEO_SUDO_SAVE {
                    state.sudo_stamp = Some(SudoStamp {
                        uid,
                        account: arg,
                        issued: now,
                    });
                    return Ok(0);
                }
                return state
                    .sudo_stamp
                    .as_ref()
                    .filter(|s| s.uid == uid && s.account == arg)
                    .and_then(|s| now.checked_sub(s.issued))
                    .map(|elapsed| elapsed.as_secs() as usize)
                    .ok_or(Errno::ENOENT);
            }
            TIOCGPTN if master => return put_int(self.number().unwrap() as i32),
            TIOCSPTLCK if master => {
                let lock = get_int()?;
                self.input.lock().locked = lock != 0;
                return Ok(0);
            }
            TIOCGPTLCK if master => {
                let locked = self.input.lock().locked;
                return put_int(locked as i32);
            }
            TIOCGPTPEER if master => {
                let flags = Oflags::from_bits_truncate(arg);
                let file = File::new(
                    Arc::new(TerminalNode::Node(self.clone())),
                    &alloc::format!("/dev/pts/{}", self.number().unwrap()),
                    flags.contains(Oflags::CLOEXEC),
                    flags.to_open_options(),
                    OpenFile::Pty(self.open_slave()?),
                );
                return thread
                    .parent
                    .lock()
                    .add_file(FileObject::File(file))
                    .map(|fd| fd as usize);
            }
            TIOCSCTTY if !master => {
                let mut p = thread.parent.lock();
                if p.session.id != p.process_id {
                    return Err(Errno::EPERM);
                }
                p.session.attach(self, p.process_group_id)?;
                p.detached = false;
                return Ok(0);
            }
            TIOCNOTTY | TIOCGSID | TIOCGPGRP | TIOCSPGRP => {
                let (session, pid, detached) = {
                    let p = thread.parent.lock();
                    (p.session.clone(), p.process_id, p.detached)
                };
                let sid = self.input.lock().sid;
                if (!master || matches!(cmd, TIOCNOTTY | TIOCSPGRP))
                    && (detached || session.id != sid)
                {
                    return Err(Errno::ENOTTY);
                }
                match cmd {
                    TIOCNOTTY => {
                        if pid == sid {
                            session.disconnect();
                        }
                        thread.parent.lock().detached = true;
                        return Ok(0);
                    }
                    TIOCGSID if sid == 0 => return Err(Errno::ENOTTY),
                    TIOCGSID => return put_int(sid as i32),
                    TIOCGPGRP => return put_int(self.foreground() as i32),
                    _ => {
                        let group = get_int()?;
                        if group <= 0 {
                            return Err(Errno::EINVAL);
                        }
                        if !search_by_group_id(group as u64)
                            .iter()
                            .any(|p| p.lock().session.id == sid)
                        {
                            return Err(Errno::EPERM);
                        }
                        self.set_foreground(group as u64);
                        return Ok(0);
                    }
                }
            }
            // A PTY write copies directly into the peer's receive queue.
            // tcdrain (TCSBRK, 1) must not wait for the peer to read it.
            // There is no physical break signal on a software terminal.
            TCSBRK | TCSBRKP | TIOCSBRK | TIOCCBRK => return Ok(0),
            TIOCOUTQ => return put_int(0),
            TIOCGETD => return put_int(0), // N_TTY
            TIOCSETD => {
                return if get_int()? == 0 {
                    Ok(0)
                } else {
                    Err(Errno::EINVAL)
                }
            }
            TIOCPKT if master => {
                let enabled = get_int()? != 0;
                let mut state = self.input.lock();
                if state.packet_mode != enabled {
                    state.packet_status = 0;
                }
                state.packet_mode = enabled;
                return Ok(0);
            }
            TIOCGPKT if master => {
                let enabled = self.input.lock().packet_mode;
                return put_int(enabled as i32);
            }
            TCXONC => {
                let mut state = self.input.lock();
                if state.hung_up {
                    return Err(Errno::EIO);
                }
                match arg {
                    0 | 1 => state.set_flow(master, true, arg == 0), // TCOOFF / TCOON
                    2 | 3 => {
                        // TCIOFF / TCION transmit a configurable character.
                        let byte = state.termios.c_cc[if arg == 2 { VSTOP } else { VSTART }];
                        if byte == 0 {
                            return Ok(0);
                        }
                        if master {
                            if !state.room_for_input() {
                                return Err(Errno::EAGAIN);
                            }
                            state.master_input(byte);
                            drop(state);
                            self.deliver();
                        } else if self.pts.is_some() {
                            if state.output.len() >= MAX_INPUT {
                                return Err(Errno::EAGAIN);
                            }
                            state.output.push_back(byte);
                            state.output_events += 1;
                        } else {
                            drop(state);
                            write_serial(0, &[byte]);
                        }
                    }
                    _ => return Err(Errno::EINVAL),
                }
                return Ok(0);
            }
            TIOCGLCKTRMIOS => return crate::syscall::write_user_record(thread, arg, [0u8; 36]),
            TCGETA => {
                // TCGETA, x86-64 legacy struct termio
                let t = self.input.lock().termios.clone();
                let mut bytes = [0u8; 18];
                for (dst, word) in bytes[..8]
                    .chunks_exact_mut(2)
                    .zip([t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag])
                {
                    dst.copy_from_slice(&(word as u16).to_ne_bytes());
                }
                bytes[8] = t.c_line;
                bytes[9..17].copy_from_slice(&t.c_cc[..8]);
                return crate::syscall::write_user_record(thread, arg, bytes);
            }
            TCSETA | TCSETAW | TCSETAF => {
                // TCSETA, TCSETAW, TCSETAF
                let bytes = thread.vm().lock().get_slice::<[u8; 18]>(arg, 1)?;
                let b = bytes[0];
                let mut state = self.input.lock();
                let mut t = state.termios.clone();
                for (word, src) in [
                    &mut t.c_iflag,
                    &mut t.c_oflag,
                    &mut t.c_cflag,
                    &mut t.c_lflag,
                ]
                .into_iter()
                .zip(b[..8].chunks_exact(2))
                {
                    *word = (*word & !0xffff) | u16::from_ne_bytes(src.try_into().unwrap()) as u32;
                }
                t.c_line = b[8];
                t.c_cc[..8].copy_from_slice(&b[9..17]);
                state.configure(t, cmd == TCSETAF);
                return Ok(0);
            }
            FIONREAD => {
                let count = {
                    let state = self.input.lock();
                    if master {
                        state.output.len()
                    } else {
                        state.bytes.len()
                    }
                };
                return put_int(count as i32);
            }
            TCFLSH => {
                if arg > 2 {
                    return Err(Errno::EINVAL);
                }
                let mut state = self.input.lock();
                if arg != u64::from(!master) {
                    state.flush();
                    if state.packet_mode {
                        state.packet_status |= 1;
                        state.output_events += 1;
                    }
                }
                if arg != u64::from(master) {
                    if !state.output.is_empty() {
                        state.space_events = state.space_events.wrapping_add(1);
                    }
                    state.output.clear();
                    if state.packet_mode {
                        state.packet_status |= 2;
                        state.output_events += 1;
                    }
                }
                return Ok(0);
            }
            _ => (),
        }
        self.validate_ioctl(cmd, arg)?;
        let result = self.io_control(cmd, arg as usize);
        if self.pts.is_some() {
            self.deliver();
        }
        result
    }
}

impl Pty {
    pub fn endpoint(&self) -> (&Arc<Tty>, bool) {
        match self {
            Self::Master(tty) => (tty, true),
            Self::Slave(tty) => (tty, false),
        }
    }

    pub fn readiness(&self) -> (PollStatus, bool) {
        let (tty, master) = self.endpoint();
        let state = tty.input.lock();
        if master {
            (state.master_status(), state.slaves_closed())
        } else {
            (state.terminal_status(), state.hung_up)
        }
    }

    pub async fn read(&self, buf: &mut [u8], nonblock: bool) -> KResult<usize> {
        let (tty, master) = self.endpoint();
        if !master {
            return tty.read(buf, nonblock).await;
        }
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            {
                let mut state = tty.input.lock();
                if state.packet_mode && state.packet_status != 0 {
                    let status = core::mem::take(&mut state.packet_status);
                    drop(state);
                    buf[0] = status;
                    return Ok(1);
                }
                if !state.output.is_empty() {
                    let prefix = usize::from(state.packet_mode);
                    let n = (buf.len() - prefix).min(state.output.len()).min(4096);
                    let data: Vec<_> = state.output.drain(..n).collect();
                    if n != 0 {
                        state.space_events = state.space_events.wrapping_add(1);
                    }
                    drop(state);
                    if prefix != 0 {
                        buf[0] = 0;
                    }
                    buf[prefix..prefix + n].copy_from_slice(&data);
                    return Ok(n + prefix);
                }
                if state.slaves_closed() {
                    return Err(Errno::EIO);
                }
            }
            if nonblock {
                return Err(Errno::EAGAIN);
            }
            wait_for_interrupt().await;
        }
    }

    pub async fn write(&self, buf: &[u8], nonblock: bool) -> KResult<usize> {
        let (tty, master) = self.endpoint();
        if buf.is_empty() {
            return Ok(0);
        }
        if !master {
            tty.check_job(false, None).await?;
        }
        // Touch the user's potentially demand-paged buffer outside the IRQ lock.
        let chunk = buf[..buf.len().min(4096)].to_vec();
        loop {
            let mut written = 0;
            {
                let mut state = tty.input.lock();
                if state.hung_up {
                    return Err(Errno::EIO);
                }
                for &ch in &chunk {
                    if state.stopped(master) {
                        break;
                    }
                    if master {
                        if !state.room_for_input() {
                            break;
                        }
                        state.master_input(ch);
                    } else {
                        let cr = ch == b'\n' && state.termios.crlf();
                        if state.output.len() + 1 + cr as usize > MAX_INPUT {
                            break;
                        }
                        if cr {
                            state.output.push_back(b'\r');
                        }
                        state.output.push_back(ch);
                    }
                    written += 1;
                }
                if !master {
                    state.output_events += u64::from(written != 0);
                } else if !state.master_status().write {
                    state.master_full = true;
                }
            }
            if master {
                tty.deliver();
            }
            if written != 0 {
                return Ok(written);
            }
            if nonblock {
                return Err(Errno::EAGAIN);
            }
            wait_for_interrupt().await;
        }
    }
}

impl Input {
    fn master_input(&mut self, ch: u8) {
        self.receive(ch);
        self.output_events += u64::from(!self.echo.is_empty());
        self.output
            .extend(self.echo.drain(..).take(MAX_INPUT - self.output.len()));
    }

    pub(super) fn room_for_input(&self) -> bool {
        self.bytes.len() + self.records.len() < MAX_INPUT
            && (!self.modes().contains(LocalModes::ECHO) || self.output.len() + 2 <= MAX_INPUT)
    }
}

/// The master side. epoll watches the line itself for a slave.
impl EdgeSource for Pty {
    fn edge(&self, mask: u16) -> (u16, u64) {
        let (tty, master) = self.endpoint();
        if !master {
            return tty.edge(mask);
        }
        let mut state = tty.input.lock();
        let status = state.master_status();
        let writable = status.write;
        let ready = poll_mask(mask, status, state.slaves_closed());
        let mut sequence = 0;
        if mask & PollEvents::IN.bits() != 0 {
            sequence = state.output_events;
        }
        if mask & PollEvents::OUT.bits() != 0 {
            if writable && state.master_full {
                state.master_full = false;
                state.master_space_events += 1;
            }
            sequence += state.master_space_events;
        }
        (ready, sequence)
    }

    fn subscribe(&self, events: u16, poller: &Poller) {
        self.endpoint().0.input.subscribe(events, poller);
    }
}
