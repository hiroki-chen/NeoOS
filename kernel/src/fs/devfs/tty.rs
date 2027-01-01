//! Teletypewriter. TTY is a virtual terminal that provides a text-based interface for interacting with the system.

use core::{any::Any, future::Future, pin::Pin, sync::atomic::Ordering, time::Duration};

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use bitflags::bitflags;
use lazy_static::lazy_static;
use rcore_fs::vfs::{make_rdev, FileType, FsError, INode, Metadata, PollStatus, Timespec};

use crate::{
    arch::interrupt::timer::tick_microsecond,
    error::{Errno, KResult},
    fs::INODE_COUNT,
    io::write_serial,
    process::poller::Poller,
    process::scheduler::wait_for_interrupt,
    process::{search_by_group_id, thread::current},
    signal::{send_signal, SigInfo, Signal, SIG_IGN},
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::{poll_mask, PollEvents},
};

mod line;
mod pty;
use line::Line;
pub use pty::{open, Pty, Session};

lazy_static! {
    pub static ref TTY: Arc<TtyInode> = Arc::new(TtyInode::new());
    // MountFS keys /dev/pts by inode. A fixed tty or ptmx number can
    // alias that mount point when the number of CPUs in sysfs changes.
    static ref CONSOLE_INODE: usize = INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize;
    static ref TTY_INODE: usize = INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize;
    static ref PTMX_INODE: usize = INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize;
}

const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TCSETSW: u32 = 0x5403;
const TCSETSF: u32 = 0x5404;
const VINTR: usize = 0;
const TCGETA: u32 = 0x5405;
const TCSETA: u32 = 0x5406;
const TCSETAW: u32 = 0x5407;
const TCSETAF: u32 = 0x5408;
const TCSBRK: u32 = 0x5409;
const TCXONC: u32 = 0x540a;
const TCFLSH: u32 = 0x540b;
const TCSBRKP: u32 = 0x5425;
const TIOCSBRK: u32 = 0x5427;
const TIOCCBRK: u32 = 0x5428;
const TIOCSWINSZ: u32 = 0x5414;
const TIOCGWINSZ: u32 = 0x5413;
const TIOCGPGRP: u32 = 0x540f;
const TIOCSPGRP: u32 = 0x5410;

// c_lflag flag constants.

bitflags! {
    /// <https://elixir.bootlin.com/linux/v6.2/source/include/uapi/asm-generic/termbits.h#L166>
    #[derive(Default)]
    pub struct LocalModes: u32 {
        const ISIG = 0o000001;
        const ICANON = 0o000002;
        const XCASE = 0o000004;
        const ECHO = 0o000010;
        const ECHOE = 0o000020;
        const ECHOK = 0o000040;
        const ECHONL = 0o000100;
        const NOFLSH = 0o000200;
        const TOSTOP = 0o000400;
        const ECHOCTL = 0o001000;
        const ECHOPRT = 0o002000;
        const ECHOKE = 0o004000;
        const FLUSHO = 0o010000;
        const PENDIN = 0o040000;
        const IEXTEN = 0o100000;
        const EXTPROC = 0o200000;
    }

    /// <https://elixir.bootlin.com/linux/v6.2/source/include/uapi/asm-generic/termbits.h#L64>
    #[derive(Default)]
    pub struct InputModes: u32 {
        const IGNBRK = 0x001; /* Ignore break condition */
        const BRKINT = 0x002; /* Signal interrupt on break */
        const IGNPAR = 0x004; /* Ignore characters with parity errors */
        const PARMRK = 0x008; /* Mark parity and framing errors */
        const INPCK = 0x010; /* Enable input parity check */
        const ISTRIP = 0x020; /* Strip 8th bit off characters */
        const INLCR = 0x040; /* Map NL to CR on input */
        const IGNCR = 0x080; /* Ignore CR */
        const ICRNL = 0x100; /* Map CR to NL on input */
        const IXANY = 0x800; /* Any character will restart after stop */
        const IUCLC = 0x0200;
        const IXON = 0x0400;
        const IXOFF = 0x1000;
        const IMAXBEL = 0x2000;
        const IUTF8 = 0x4000;
    }

    /// <https://elixir.bootlin.com/linux/v6.2/source/include/uapi/asm-generic/termbits-common.h#L21>
    #[derive(Default)]
    pub struct OutputModes: u32 {
        const OPOST = 0x01; /* Perform output processing */
        const OCRNL = 0x08;
        const ONOCR = 0x10;
        const ONLRET = 0x20;
        const OFILL = 0x40;
        const OFDEL = 0x80;
        const OLCUC = 0x00002;
        const ONLCR = 0x00004;
        const NLDLY = 0x00100;
        const NL0 = 0x00000;
        const NL1 = 0x00100;
        const CRDLY = 0x00600;
        const CR0 = 0x00000;
        const CR1 = 0x00200;
        const CR2 = 0x00400;
        const CR3 = 0x00600;
        const TABDLY = 0x01800;
        const TAB0 = 0x00000;
        const TAB1 = 0x00800;
        const TAB2 = 0x01000;
        const TAB3 = 0x01800;
        const XTABS = 0x01800;
        const BSDLY = 0x02000;
        const BS0 = 0x00000;
        const BS1 = 0x02000;
        const VTDLY = 0x04000;
        const VT0 = 0x00000;
        const VT1 = 0x04000;
        const FFDLY = 0x08000;
        const FF0 = 0x00000;
        const FF1 = 0x08000;
    }

    #[derive(Default)]
    pub struct ControlModes: u32 {
        const CBAUD = 0x0000100f;
        const CSIZE = 0x00000030;
        const CS5 = 0x00000000;
        const CS6 = 0x00000010;
        const CS7 = 0x00000020;
        const CS8 = 0x00000030;
        const CSTOPB = 0x00000040;
        const CREAD = 0x00000080;
        const PARENB = 0x00000100;
        const PARODD = 0x00000200;
        const HUPCL = 0x00000400;
        const CLOCAL = 0x00000800;
        const CBAUDEX = 0x00001000;
        const BOTHER = 0x00001000;
        const B57600= 0x00001001;
        const B115200 = 0x00001002;
        const B230400 = 0x00001003;
        const B460800 = 0x00001004;
        const B500000 = 0x00001005;
        const B576000 = 0x00001006;
        const B921600 = 0x00001007;
        const B1000000 = 0x00001008;
        const B1152000 = 0x00001009;
        const B1500000 = 0x0000100a;
        const B2000000 = 0x0000100b;
        const B2500000 = 0x0000100c;
        const B3000000 = 0x0000100d;
        const B3500000 = 0x0000100e;
        const B4000000 = 0x0000100f;
        const CIBAUD = 0x100f0000; /* input baud rate */
    }
}

// Linux indices into c_cc, including noncanonical read parameters.
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSTART: usize = 8;
const VSTOP: usize = 9;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VREPRINT: usize = 12;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;
const VEOL2: usize = 16;

const MAX_CANON: usize = 4096;
const MAX_INPUT: usize = 65536;

#[derive(Default)]
struct Input {
    termios: Termios,
    foreground: u64,
    sid: u64,
    // One volatile timestamp per controlling terminal. A new login or
    // disconnect clears the record even if the tty number is reused.
    sudo_stamp: Option<pty::SudoStamp>,
    locked: bool,
    uid: usize,
    gid: usize,
    mode: u16,
    hung_up: bool,
    slaves: usize,
    opened: bool,
    // Bytes already delivered to the master, separate from transmit flow.
    output: VecDeque<u8>,
    output_stopped: bool,
    master_stopped: bool,
    xoff: bool,
    packet_mode: bool,
    packet_status: u8,
    size: Winsize,
    resize: [u8; 10],
    resize_pos: usize,
    requested_size: bool,
    // Completed canonical records share the byte queue with raw input.
    // A zero-length record represents an EOF at the start of a line.
    bytes: VecDeque<u8>,
    records: VecDeque<usize>,
    // An EPOLLET reader may leave data queued. Track new input even if
    // poll never sees the queue empty between successive arrivals.
    input_events: u64,
    space_events: u64,
    editing: Vec<u8>,
    quoted: bool,
    echo: Vec<u8>,
    signals: VecDeque<(u64, Signal)>,
}

impl Input {
    fn modes(&self) -> LocalModes {
        LocalModes::from_bits_truncate(self.termios.c_lflag)
    }

    fn flush(&mut self) {
        self.bytes.clear();
        self.records.clear();
        self.editing.clear();
        self.quoted = false;
    }

    fn stopped(&self, master: bool) -> bool {
        if master {
            self.master_stopped
        } else {
            self.output_stopped || self.xoff
        }
    }

    fn set_flow(&mut self, master: bool, manual: bool, stop: bool) {
        if master {
            self.master_stopped = stop;
            return;
        }
        let before = self.stopped(false);
        if manual {
            self.output_stopped = stop;
            if !stop {
                self.xoff = false;
            }
        } else {
            self.xoff = stop;
        }
        let after = self.stopped(false);
        if before && !after {
            self.space_events = self.space_events.wrapping_add(1);
        }
        if self.packet_mode && before != after {
            // TIOCPKT_STOP and TIOCPKT_START supersede one another.
            self.packet_status = (self.packet_status & !12) | if after { 4 } else { 8 };
        }
    }

    fn configure(&mut self, next: Termios, flush: bool) {
        let was_readable = self.readable();
        if next.c_iflag & InputModes::IXON.bits() == 0 {
            self.set_flow(false, false, false);
        }
        if self.packet_mode && (self.termios.c_iflag ^ next.c_iflag) & InputModes::IXON.bits() != 0
        {
            self.packet_status = (self.packet_status & !48)
                | if next.c_iflag & InputModes::IXON.bits() == 0 {
                    16
                } else {
                    32
                };
        }
        let old_canon = self.modes().contains(LocalModes::ICANON);
        self.termios = next;
        if flush {
            self.flush();
        } else if old_canon != self.modes().contains(LocalModes::ICANON) {
            self.quoted = false;
            self.records.clear();
            if old_canon {
                self.bytes.extend(self.editing.drain(..));
            } else if !self.bytes.is_empty() {
                // Bytes that were already readable stay readable after tcsetattr.
                self.records.push_back(self.bytes.len());
            }
        }
        if !was_readable && self.readable() {
            self.input_events = self.input_events.wrapping_add(1);
        }
    }

    fn signal(&mut self, signal: Signal) {
        let pending = (self.foreground, signal);
        if self.foreground != 0 && !self.signals.contains(&pending) {
            self.signals.push_back(pending);
        }
    }

    fn set_size(&mut self, size: Winsize) {
        if self.size != size {
            self.size = size;
            self.signal(Signal::SIGWINCH);
        }
    }

    fn echo_byte(&mut self, ch: u8) {
        let local = self.modes();
        if !local.contains(LocalModes::ECHO)
            && !(ch == b'\n' && local.contains(LocalModes::ECHONL | LocalModes::ICANON))
        {
            return;
        }
        if ch == b'\n' && self.termios.crlf() {
            self.echo.push(b'\r');
        }
        if ch.is_ascii_control()
            && !matches!(ch, b'\n' | b'\t')
            && local.contains(LocalModes::ECHOCTL)
        {
            self.echo.extend([b'^', ch ^ 0x40]);
        } else {
            self.echo.push(ch);
        }
    }

    fn erase(&mut self, visible: bool) {
        let Some(mut ch) = self.editing.pop() else {
            return;
        };
        if self.termios.c_iflag & InputModes::IUTF8.bits() != 0 {
            while ch & 0xc0 == 0x80 {
                let Some(next) = self.editing.pop() else {
                    break;
                };
                ch = next;
            }
        }
        if visible {
            let width = if ch == b'\t' {
                let col = self.editing.iter().fold(0usize, |col, &c| {
                    if c == b'\t' {
                        (col + 8) & !7
                    } else {
                        col + usize::from(c & 0xc0 != 0x80)
                    }
                });
                8 - col % 8
            } else if ch.is_ascii_control() && self.modes().contains(LocalModes::ECHOCTL) {
                2
            } else {
                1
            };
            for _ in 0..width {
                self.echo.extend_from_slice(b"\x08 \x08");
            }
        }
    }

    fn receive(&mut self, mut ch: u8) {
        let flags = InputModes::from_bits_truncate(self.termios.c_iflag);
        if flags.contains(InputModes::ISTRIP) {
            ch &= 0x7f;
        }
        let local = self.modes();
        let canon = local.contains(LocalModes::ICANON);
        let ext = local.contains(LocalModes::IEXTEN);
        let quoted = core::mem::take(&mut self.quoted);
        if !quoted {
            match ch {
                b'\r' if flags.contains(InputModes::IGNCR) => return,
                b'\r' if flags.contains(InputModes::ICRNL) => ch = b'\n',
                b'\n' if flags.contains(InputModes::INLCR) => ch = b'\r',
                _ => (),
            }
        }
        let cc = self.termios.c_cc;
        let key = |i: usize| !quoted && ch != 0 && ch == cc[i];
        if !quoted && flags.contains(InputModes::IXON) {
            if key(VSTOP) || key(VSTART) {
                self.set_flow(false, false, key(VSTOP));
                return;
            }
            if self.xoff && flags.contains(InputModes::IXANY) {
                self.set_flow(false, false, false);
            }
        }
        if local.contains(LocalModes::ISIG) {
            let signal = if key(VINTR) {
                Some(Signal::SIGINT)
            } else if key(VQUIT) {
                Some(Signal::SIGQUIT)
            } else if key(VSUSP) {
                Some(Signal::SIGTSTP)
            } else {
                None
            };
            if let Some(signal) = signal {
                if !local.contains(LocalModes::NOFLSH) {
                    self.flush();
                }
                self.echo_byte(ch);
                if local.contains(LocalModes::ECHO) {
                    self.echo_byte(b'\n');
                }
                self.signal(signal);
                return;
            }
        }
        if self.bytes.len() + self.records.len() >= MAX_INPUT {
            return;
        }
        if !canon {
            self.echo_byte(ch);
            self.bytes.push_back(ch);
            self.input_events = self.input_events.wrapping_add(1);
            return;
        }
        if ext && key(VLNEXT) {
            self.quoted = true;
            if local.contains(LocalModes::ECHO | LocalModes::ECHOCTL) {
                self.echo.extend_from_slice(b"^\x08");
            }
            return;
        }
        if key(VERASE) || key(VKILL) || (ext && key(VWERASE)) {
            let visible = local.contains(LocalModes::ECHO | LocalModes::ECHOE)
                && (!key(VKILL) || local.contains(LocalModes::ECHOKE));
            if key(VKILL) {
                while !self.editing.is_empty() {
                    self.erase(visible);
                }
            } else if key(VWERASE) && ext {
                while self.editing.last().is_some_and(u8::is_ascii_whitespace) {
                    self.erase(visible);
                }
                while self
                    .editing
                    .last()
                    .is_some_and(|c| !c.is_ascii_whitespace())
                {
                    self.erase(visible);
                }
            } else {
                self.erase(visible);
            }
            if !visible && local.contains(LocalModes::ECHO) {
                self.echo_byte(ch);
                if key(VKILL) && local.contains(LocalModes::ECHOK) {
                    self.echo_byte(b'\n');
                }
            }
            return;
        }
        if ext && key(VREPRINT) {
            if local.contains(LocalModes::ECHO) {
                self.echo_byte(ch);
                self.echo_byte(b'\n');
                for i in 0..self.editing.len() {
                    self.echo_byte(self.editing[i]);
                }
            }
            return;
        }
        let end = (!quoted && ch == b'\n') || key(VEOL) || (ext && key(VEOL2));
        if !key(VEOF) && (end || self.editing.len() < MAX_CANON - 1) {
            self.echo_byte(ch);
            self.editing.push(ch);
        }
        if end || key(VEOF) {
            self.records.push_back(self.editing.len());
            self.bytes.extend(self.editing.drain(..));
            self.input_events = self.input_events.wrapping_add(1);
        }
    }

    fn terminal_status(&self) -> PollStatus {
        PollStatus {
            read: self.hung_up || self.readable(),
            write: !self.stopped(false) && self.output.len() < MAX_INPUT,
            error: self.hung_up,
        }
    }

    fn master_status(&self) -> PollStatus {
        PollStatus {
            read: !self.output.is_empty() || self.packet_status != 0,
            write: !self.stopped(true) && self.room_for_input(),
            error: false,
        }
    }

    fn slaves_closed(&self) -> bool {
        self.opened && self.slaves == 0
    }

    fn readable(&self) -> bool {
        if self.modes().contains(LocalModes::ICANON) {
            !self.records.is_empty()
        } else {
            let cc = self.termios.c_cc;
            let threshold = if cc[VTIME] == 0 { cc[VMIN].max(1) } else { 1 };
            self.bytes.len() >= threshold as usize
        }
    }

    fn read(&mut self, buf: &mut [u8], nonblock: bool, timer: &mut ReadTimer) -> Option<usize> {
        if buf.is_empty() {
            return Some(0);
        }
        let count = if self.modes().contains(LocalModes::ICANON) {
            let line = self.records.front_mut()?;
            let count = (*line).min(buf.len());
            *line -= count;
            if *line == 0 {
                self.records.pop_front();
            }
            count
        } else {
            let cc = self.termios.c_cc;
            let count = buf.len().min(self.bytes.len());
            let min = buf.len().min(cc[VMIN] as usize);
            let timeout = cc[VTIME];
            if nonblock {
                if count == 0 && (min != 0 || timeout != 0) {
                    return None;
                }
            } else if count < min || (count == 0 && timeout != 0) {
                // VMIN=0 starts the timer on entry. VMIN>0 waits indefinitely
                // for the first byte, then restarts the inter-byte timer.
                if timeout == 0 || (min > 0 && count == 0) {
                    timer.deadline = None;
                    return None;
                }
                let now = tick_microsecond();
                if timer.deadline.is_none() || timer.count != count {
                    timer.count = count;
                    timer.deadline = Some(now + Duration::from_millis(timeout as u64 * 100));
                }
                if Some(now) < timer.deadline {
                    return None;
                }
            }
            count
        };
        for dst in &mut buf[..count] {
            *dst = self.bytes.pop_front().unwrap();
        }
        Some(count)
    }
}

#[derive(Default)]
struct ReadTimer {
    deadline: Option<Duration>,
    count: usize,
}

pub struct TtyInode {
    input: Line,
    number: Option<usize>,
}

impl crate::fs::epoll::EdgeSource for TtyInode {
    fn edge(&self, mask: u16) -> (u16, u64) {
        let input = self.input.lock();
        let ready = poll_mask(mask, input.terminal_status(), input.hung_up);
        let mut sequence = 0;
        // Key the sequence to the interest mask. Draining the input must
        // not generate a second EPOLLOUT for a combined IN | OUT watch.
        if mask & PollEvents::IN.bits() != 0 {
            sequence = input.input_events;
        }
        if mask & PollEvents::OUT.bits() != 0 {
            sequence = sequence.wrapping_add(input.space_events);
        }
        (ready, sequence)
    }

    fn subscribe(&self, events: u16, poller: &Poller) {
        self.input.subscribe(events, poller);
    }
}

impl TtyInode {
    pub fn new() -> Self {
        Self {
            input: Line::console(),
            number: None,
        }
    }

    pub fn set_foreground(&self, pgid: u64) {
        self.input.lock().foreground = pgid;
    }
    pub fn foreground(&self) -> u64 {
        self.input.lock().foreground
    }
    pub fn validate_ioctl(&self, cmd: u32, addr: u64) -> KResult<()> {
        use core::mem::size_of;
        let len = match cmd {
            TCGETS | TCSETS | TCSETSW | TCSETSF => size_of::<Termios>(),
            TIOCGWINSZ | TIOCSWINSZ => size_of::<Winsize>(),
            _ => return Err(Errno::ENOTTY),
        };
        if addr == 0 || addr.checked_add(len as u64).is_none() {
            return Err(Errno::EFAULT);
        }
        let thread = current()?;
        let space = thread.vm();
        let vm = space.lock();
        if matches!(cmd, TCGETS | TIOCGWINSZ) {
            vm.get_mut_slice::<u8>(addr, len)
                .map_err(|_| Errno::EFAULT)?;
        } else {
            vm.get_slice::<u8>(addr, len).map_err(|_| Errno::EFAULT)?;
        }
        Ok(())
    }

    /// A background task must stop on input, and optionally on output.
    /// Terminal-setting ioctls have the same rules as writes with TOSTOP.
    pub async fn check_job(&self, read: bool, ioctl: Option<u32>) -> KResult<()> {
        if let Some(cmd) = ioctl {
            if !matches!(
                cmd,
                TCSETS
                    | TCSETA
                    | TCSETAW
                    | TCSETAF
                    | TCSETSW
                    | TCSETSF
                    | TIOCSPGRP
                    | TIOCSWINSZ
                    | TCSBRK
                    | TCSBRKP
                    | TIOCSBRK
                    | TIOCCBRK
                    | TCXONC
                    | TCFLSH
            ) {
                return Ok(());
            }
        } else if !read && !self.input.lock().modes().contains(LocalModes::TOSTOP) {
            return Ok(());
        }
        let thread = current()?;
        {
            let process = thread.parent.lock();
            if process.detached || process.session.id != self.input.lock().sid {
                return Ok(());
            }
        }
        let sig = if read {
            Signal::SIGTTIN
        } else {
            Signal::SIGTTOU
        };
        loop {
            let (group, ignored) = {
                let process = thread.parent.lock();
                (
                    process.process_group_id,
                    process.actions[sig as usize].sa_handler == SIG_IGN,
                )
            };
            if self.foreground() == 0 || group == self.foreground() {
                return Ok(());
            }
            if ignored || thread.inner.lock().sigmask.contains(sig as usize) {
                return if read { Err(Errno::EIO) } else { Ok(()) };
            }
            for process in search_by_group_id(group) {
                send_signal(process, -1, SigInfo::new(sig as i32, 128));
            }
            // Let the syscall wrapper park the interrupted job. Recheck
            // foreground ownership when SIGCONT wakes it.
            wait_for_interrupt().await;
        }
    }

    pub fn receive(&self, bytes: &[u8]) {
        let mut input = self.input.lock();
        for &ch in bytes {
            input.receive(ch);
        }
    }

    // COM2 carries fixed-size little-endian winsize frames from xtask.
    /// For a console that cannot report its size through the log port.
    pub fn fix_size(&self, ws_row: u16, ws_col: u16) {
        let mut input = self.input.lock();
        input.requested_size = true;
        input.set_size(Winsize {
            ws_row,
            ws_col,
            ..Default::default()
        });
    }

    pub fn receive_sizes(&self, bytes: &[u8]) {
        let mut input = self.input.lock();
        for &ch in bytes {
            let pos = input.resize_pos;
            if pos < 2 && ch != b"WS"[pos] {
                input.resize_pos = usize::from(ch == b'W');
                continue;
            }
            input.resize[pos] = ch;
            input.resize_pos += 1;
            if input.resize_pos == input.resize.len() {
                input.resize_pos = 0;
                let field = |i| u16::from_le_bytes([input.resize[i], input.resize[i + 1]]);
                let size = Winsize {
                    ws_row: field(2),
                    ws_col: field(4),
                    ws_xpixel: field(6),
                    ws_ypixel: field(8),
                };
                if size.ws_row != 0 && size.ws_col != 0 {
                    input.set_size(size);
                }
            }
        }
    }

    // No printing or process table locks in the hardware interrupt path.
    pub fn service(&self) {
        pty::service_hangups();
        self.input.notify();
        let mut input = self.input.lock();
        if !input.requested_size {
            input.requested_size = true;
            drop(input);
            write_serial(1, b"\x05");
            input = self.input.lock();
        }
        if input.echo.is_empty() && input.signals.is_empty() {
            return;
        }
        let echo = core::mem::take(&mut input.echo);
        let signals = core::mem::take(&mut input.signals);
        drop(input);
        if !echo.is_empty() {
            write_serial(0, &echo);
        }
        for (group, signal) in signals {
            for process in search_by_group_id(group) {
                send_signal(process, -1, SigInfo::new(signal as i32, 128));
            }
        }
    }

    pub async fn wait_output(&self, nonblock: bool) -> KResult<()> {
        while self.input.lock().stopped(false) {
            if nonblock {
                return Err(Errno::EAGAIN);
            }
            wait_for_interrupt().await;
        }
        Ok(())
    }

    pub async fn read(&self, buf: &mut [u8], nonblock: bool) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut timer = ReadTimer::default();
        let mut data = alloc::vec![0; buf.len().min(MAX_CANON)];
        loop {
            self.check_job(true, None).await?;
            // Finish echoing a complete line before returning it to cat.
            let (n, echo) = {
                let mut input = self.input.lock();
                if input.hung_up {
                    return Ok(0);
                }
                (
                    input.read(&mut data, nonblock, &mut timer),
                    core::mem::take(&mut input.echo),
                )
            };
            if !echo.is_empty() {
                write_serial(0, &echo);
            }
            if let Some(n) = n {
                buf[..n].copy_from_slice(&data[..n]);
                return Ok(n);
            }
            if nonblock {
                return Err(Errno::EAGAIN);
            }
            wait_for_interrupt().await;
        }
    }
}

impl INode for TtyInode {
    fn read_at(&self, _offset: usize, buf: &mut [u8]) -> rcore_fs::vfs::Result<usize> {
        self.input
            .lock()
            .read(buf, true, &mut ReadTimer::default())
            .ok_or(FsError::Again)
    }

    fn io_control(&self, cmd: u32, data: usize) -> rcore_fs::vfs::Result<usize> {
        match cmd {
            TIOCSWINSZ => {
                let size = unsafe { (data as *const Winsize).read_unaligned() };
                self.input.lock().set_size(size);
                Ok(0)
            }
            TIOCGWINSZ => {
                let ptr = data as *mut Winsize;
                unsafe {
                    ptr.write_unaligned(self.input.lock().size);
                }

                Ok(0)
            }

            TCGETS => {
                let ptr = data as *mut Termios;
                unsafe {
                    ptr.write_unaligned(self.input.lock().termios.clone());
                }

                Ok(0)
            }

            TCSETS | TCSETSW | TCSETSF => {
                let termios = unsafe { (data as *const Termios).read_unaligned() };
                self.input.lock().configure(termios, cmd == TCSETSF);
                Ok(0)
            }

            _ => Err(FsError::IOCTLError), // No such command.
        }
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> rcore_fs::vfs::Result<usize> {
        if self.input.lock().termios.crlf() && buf.contains(&b'\n') {
            let mut output = Vec::with_capacity(buf.len());
            for &byte in buf {
                if byte == b'\n' {
                    output.push(b'\r');
                }
                output.push(byte);
            }
            write_serial(0, &output);
        } else {
            write_serial(0, buf);
        }
        Ok(buf.len())
    }

    fn poll(&self) -> rcore_fs::vfs::Result<PollStatus> {
        Ok(self.input.lock().terminal_status())
    }

    fn as_any_ref(&self) -> &dyn Any {
        self
    }

    fn metadata(&self) -> rcore_fs::vfs::Result<Metadata> {
        Ok(Metadata {
            dev: 1,
            inode: *CONSOLE_INODE,
            size: 0,
            blk_size: 0,
            blocks: 0,
            atime: Timespec { sec: 0, nsec: 0 },
            mtime: Timespec { sec: 0, nsec: 0 },
            ctime: Timespec { sec: 0, nsec: 0 },
            type_: FileType::CharDevice,
            mode: 0o600,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: make_rdev(5, 1),
        })
    }

    fn set_metadata(&self, _metadata: &Metadata) -> rcore_fs::vfs::Result<()> {
        Ok(())
    }

    /// Polls something
    fn async_poll<'ctx>(
        &'ctx self,
    ) -> Pin<Box<dyn Future<Output = rcore_fs::vfs::Result<PollStatus>> + Send + Sync + 'ctx>> {
        Box::pin(async move {
            while !self.input.lock().readable() {
                wait_for_interrupt().await;
            }
            self.poll()
        })
    }
}

/// termios is a Unix API for terminal I/O that describes a general terminal interface provided to control asynchronous
/// communication ports. It contains a number of line-control functions that allow more fine-grained control over the
/// serial line in certain special situations. The anatomy of a program performing serial I/O with the help of termios
/// is as follows: Configure communication parameters and other interface properties (line discipline, etc.) with the
/// help of specific termios functions and data structures.
#[derive(Debug, Clone)]
#[repr(C)]
pub struct Termios {
    pub c_iflag: u32,   /* input modes */
    pub c_oflag: u32,   /* output modes */
    pub c_cflag: u32,   /* control modes */
    pub c_lflag: u32,   /* local modes */
    pub c_line: u8,     /* line discipline */
    pub c_cc: [u8; 19], /* special characters */
}

#[derive(Clone, Debug, Copy, PartialEq, Eq)]
#[repr(C)]
struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

impl Default for Winsize {
    fn default() -> Self {
        Self {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

impl Termios {
    fn crlf(&self) -> bool {
        OutputModes::from_bits_truncate(self.c_oflag)
            .contains(OutputModes::OPOST | OutputModes::ONLCR)
    }

    pub fn new() -> Self {
        Self {
            c_iflag: (InputModes::IMAXBEL
                | InputModes::IUTF8
                | InputModes::BRKINT
                | InputModes::ICRNL
                | InputModes::IXON)
                .bits(),
            c_oflag: (OutputModes::OPOST | OutputModes::ONLCR).bits(),
            c_cflag: (ControlModes::HUPCL | ControlModes::CREAD | ControlModes::CSIZE).bits()
                | 0x0000000f,
            c_lflag: (LocalModes::IEXTEN
                | LocalModes::ECHO
                | LocalModes::ECHOCTL
                | LocalModes::ECHOKE
                | LocalModes::ECHOE
                | LocalModes::ECHOK
                | LocalModes::ISIG
                | LocalModes::ICANON)
                .bits(),
            c_line: 0,
            // #define INIT_C_CC {
            //      [VINTR] = 'C'-0x40,
            //      [VQUIT] = '\\'-0x40,
            //      [VERASE] = '\177',
            //      [VKILL] = 'U'-0x40,
            //      [VEOF] = 'D'-0x40,
            //      [VSTART] = 'Q'-0x40,
            //      [VSTOP] = 'S'-0x40,
            //      [VSUSP] = 'Z'-0x40,
            //      [VREPRINT] = 'R'-0x40,
            //      [VDISCARD] = 'O'-0x40,
            //      [VWERASE] = 'W'-0x40,
            //      [VLNEXT] = 'V'-0x40,
            //      INIT_C_CC_VDSUSP_EXTRA
            //      [VMIN] = 1 }
            c_cc: [
                3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0, 0, 0,
            ],
        }
    }
}

impl Default for Termios {
    fn default() -> Self {
        Self::new()
    }
}
