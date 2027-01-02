//! Syscalls that cannot be categorized.

use crate::{
    arch::interrupt::timer::{monotonic, tick_microsecond},
    process::capabilities as cap,
    process::scheduler::wait_for_interrupt,
    signal::pending_action,
};
use alloc::{sync::Arc, vec::Vec};
use core::time::Duration;

use crate::{
    arch::interrupt::SYSCALL_REGS_NUM,
    dummy_impl,
    error::{Errno, KResult},
    logging::{RING_BUFFER, RING_BUF_LEN},
    process::thread::{Thread, ThreadContext},
    sys::{SysInfo, Time, Timespec, Timeval, Timezone, Utsname, NODENAME, UTS_FIELD_LEN},
    time::realtime,
};

/// Linux syslog(2), exposed by libc as klogctl. Boot diagnostics include
/// kernel addresses and process mappings, so even snapshots require root.
pub async fn sys_syslog(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    const CLOSE: i32 = 0;
    const OPEN: i32 = 1;
    const READ: i32 = 2;
    const READ_ALL: i32 = 3;
    const READ_CLEAR: i32 = 4;
    const CLEAR: i32 = 5;
    const CONSOLE_OFF: i32 = 6;
    const CONSOLE_ON: i32 = 7;
    const CONSOLE_LEVEL: i32 = 8;
    const SIZE_UNREAD: i32 = 9;
    const SIZE_BUFFER: i32 = 10;

    if !thread.capable(cap::SYSLOG) {
        return Err(Errno::EPERM);
    }
    let (action, addr, len) = (args[0] as i32, args[1], args[2] as i32);
    match action {
        CLOSE | OPEN => {}
        READ | READ_ALL | READ_CLEAR => {
            if addr == 0 || len < 0 {
                return Err(Errno::EINVAL);
            }
            if len == 0 {
                return Ok(0);
            }
            let size = (len as usize).min(RING_BUF_LEN);
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(size).map_err(|_| Errno::ENOMEM)?;
            bytes.resize(size, 0);
            loop {
                // Validate before consuming. A lazy user page can fault and
                // log again, so copy only after releasing both locks.
                let dst = thread.vm().lock().get_mut_slice::<u8>(addr, size)?;
                let n = if action == READ {
                    RING_BUFFER.lock().read(&mut bytes)
                } else {
                    RING_BUFFER
                        .lock()
                        .read_all(&mut bytes, action == READ_CLEAR)
                };
                if n != 0 || action != READ {
                    dst[..n].copy_from_slice(&bytes[..n]);
                    return Ok(n);
                }
                wait_for_interrupt().await;
            }
        }
        CLEAR => RING_BUFFER.lock().clear(),
        CONSOLE_OFF => RING_BUFFER.lock().console_off(),
        CONSOLE_ON => RING_BUFFER.lock().console_on(),
        CONSOLE_LEVEL if (1..=8).contains(&len) => RING_BUFFER.lock().set_level(len as u8),
        SIZE_UNREAD => return Ok(RING_BUFFER.lock().unread()),
        SIZE_BUFFER => return Ok(RING_BUF_LEN),
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

/// Both Linux random sources are ready before the first user process.
/// GRND_INSECURE is accepted but still gets the same strong bytes.
pub fn sys_getrandom(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    const NONBLOCK: u32 = 1;
    const RANDOM: u32 = 2;
    const INSECURE: u32 = 4;
    let flags = args[2] as u32;
    if flags & !(NONBLOCK | RANDOM | INSECURE) != 0
        || flags & (RANDOM | INSECURE) == (RANDOM | INSECURE)
    {
        return Err(Errno::EINVAL);
    }

    // Short reads bound work between scheduling points for large requests.
    let len = (args[1] as usize).min(32 * 1024);
    let buf = thread.vm().lock().get_mut_slice::<u8>(args[0], len)?;
    crate::random::fill(buf);
    Ok(len)
}

const ARCH_SET_GS: u64 = 0x1001;
const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;
const ARCH_GET_GS: u64 = 0x1004;

/// arch_prctl - set architecture-specific thread state
///
/// ```c
/// int syscall(SYS_arch_prctl, int code, unsigned long addr);
/// int syscall(SYS_arch_prctl, int code, unsigned long *addr);
/// ```
pub fn sys_arch_prctl(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    #[cfg(not(target_arch = "x86_64"))]
    compile_error!("arch_prctl cannot be implemented on other platforms.");

    let code = syscall_registers[0];
    let addr = syscall_registers[1];
    match code {
        ARCH_SET_FS | ARCH_SET_GS if addr >= crate::arch::USER_MEM_TOP => Err(Errno::EPERM),
        ARCH_SET_FS => {
            ctx.get_user_context().regs.fs = addr;
            Ok(0)
        }
        ARCH_SET_GS => {
            ctx.get_user_context().regs.gs = addr;
            Ok(0)
        }
        ARCH_GET_FS => {
            let ptr = thread.vm().lock().get_mut_ptr(addr)?;
            unsafe {
                ptr.write(ctx.get_user_context().regs.fs)?;
            }
            Ok(0)
        }
        ARCH_GET_GS => {
            let ptr = thread.vm().lock().get_mut_ptr(addr)?;
            unsafe {
                ptr.write(ctx.get_user_context().regs.gs)?;
            }
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// uname() returns system information in the structure pointed to by buf.
/// The utsname struct is defined in <sys/utsname.h>.
pub fn sys_uname(thread: &Thread, addr: u64) -> KResult<usize> {
    let mut uts = Utsname::current();
    uts.nodename = thread.parent.lock().creds.hostname();
    super::write_user_record(thread, addr, uts)
}

pub fn sys_sethostname(thread: &Thread, addr: u64, len: u64) -> KResult<usize> {
    let creds = thread.parent.lock().creds.clone();
    if let Some(ns) = &creds.uts_ns {
        if ns.owner != creds.user_namespace_id()
            || thread.inner.lock().caps.effective & cap::SYS_ADMIN == 0
        {
            return Err(Errno::EPERM);
        }
    } else if !thread.capable(cap::SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    if len >= UTS_FIELD_LEN as u64 {
        return Err(Errno::EINVAL);
    }
    // The input is length-delimited. Copy it before taking the global lock
    // so a user page fault cannot block readers or publish a partial name.
    let bytes = thread.vm().lock().get_slice::<u8>(addr, len as usize)?;
    let mut name = [0; UTS_FIELD_LEN];
    name[..bytes.len()].copy_from_slice(bytes);
    if let Some(ns) = creds.uts_ns {
        *ns.hostname.write() = name;
    } else {
        *NODENAME.write() = name;
    }
    Ok(0)
}

/// BusyBox reads RAM and swap from sysinfo and supplements them with
/// MemAvailable and the cache counters from /proc/meminfo.
pub fn sys_sysinfo(thread: &Arc<Thread>, addr: u64) -> KResult<usize> {
    let size = core::mem::size_of::<SysInfo>();
    if addr == 0 || addr.checked_add(size as u64).is_none() {
        return Err(Errno::EFAULT);
    }
    let (total, free) = crate::memory::physical_memory_bytes();
    let procs = crate::process::thread::THREAD_TABLE.read().len();
    let info = SysInfo {
        uptime: tick_microsecond().as_secs() as i64,
        loads: crate::process::usage::load_averages(),
        totalram: total as u64,
        freeram: free as u64,
        sharedram: crate::fs::tmpfs::used() as u64,
        procs: procs.min(u16::MAX as usize) as u16,
        mem_unit: 1,
        ..SysInfo::default()
    };
    let dst = thread
        .vm()
        .lock()
        .get_mut_slice::<u8>(addr, size)
        .map_err(|_| Errno::EFAULT)?;
    // The caller may provide an unaligned buffer.
    unsafe { dst.as_mut_ptr().cast::<SysInfo>().write_unaligned(info) };
    Ok(0)
}

/// The functions gettimeofday() and settimeofday() can get and set the time as well as a timezone.
pub fn sys_gettimeofday(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let tv = syscall_registers[0];
    let tz = syscall_registers[1];

    let time = realtime()?;

    if tz != 0 {
        let ptr = thread.vm().lock().get_mut_ptr(tz)?;
        unsafe {
            ptr.write(Timezone {
                tz_minuteswest: 0,
                tz_dsttime: 0,
            })?;
        }
    }
    if tv != 0 {
        let ptr = thread.vm().lock().get_mut_ptr(tv)?;
        unsafe {
            ptr.write(Timeval {
                tv_sec: time.as_secs() as _,
                tv_usec: time.subsec_micros() as _,
            })?;
        }
    }
    Ok(0)
}

/// time() returns the time as the number of seconds since the Epoch, 1970-01-01 00:00:00 +0000 (UTC).
///
/// If tloc is non-NULL, the return value is also stored in the memory pointed to by tloc.
pub fn sys_time(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let time = realtime()?;

    let tloc = syscall_registers[0];
    if tloc != 0 {
        let p_tloc = thread.vm().lock().get_mut_ptr(tloc)?;
        unsafe {
            p_tloc.write(Time {
                time: time.as_secs() as _,
            })?;
        }
    }

    Ok(time.as_secs() as _)
}

pub fn sys_clock_gettime(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let time = match syscall_registers[0] {
        // CLOCK_PROCESS_CPUTIME_ID and CLOCK_THREAD_CPUTIME_ID.
        2 | 3 => thread.parent.lock().cpu.current().total(),
        id => clock_now(id)?,
    };
    // The copy may fault on either page. Release the VM lock first so
    // demand paging can acquire it while we hold the kernel turn.
    let ptr = thread.vm().lock().get_mut_ptr(syscall_registers[1])?;
    unsafe { ptr.write(timespec(time))? };
    Ok(0)
}

/// Only cache a writable, resident output within one page. The caller
/// discards it before leaving the active set. Faults and split records
/// go through the normal clock_gettime implementation.
pub(super) fn try_monotonic(
    thread: &Thread,
    addr: u64,
    cached: &mut Option<crate::utils::ptr::Ptr<Timespec>>,
) -> Option<u64> {
    use crate::arch::{mm::paging::PageTableBehaviors, PAGE_SIZE};

    if !cached.as_ref().is_some_and(|p| p.as_ptr() as u64 == addr) {
        if addr as usize % PAGE_SIZE > PAGE_SIZE - size_of::<Timespec>() {
            return None;
        }
        let space = thread.vm();
        let mut vm = space.try_lock()?;
        let ptr = vm.get_mut_ptr(addr).ok()?;
        let entry = vm
            .page_table()
            .get_entry(x86_64::VirtAddr::new(addr))
            .ok()?;
        if !entry.present() || !entry.user() || !entry.writable() {
            return None;
        }
        *cached = Some(ptr);
    }
    // The page and its permissions are stable until the CPU acknowledges
    // a quiesce request. Use the same user copy as the full syscall.
    let ptr = cached.as_ref()?;
    let written = unsafe { ptr.write(timespec(monotonic())) };
    Some(match written {
        Ok(()) => 0,
        Err(e) => -(e as i64) as u64,
    })
}

fn timespec(time: Duration) -> Timespec {
    Timespec {
        tv_sec: time.as_secs(),
        tv_nsec: time.subsec_nanos() as u64,
    }
}

// Both coarse clocks advance in steps of one 10 ms scheduler tick.
const COARSE_NS: u64 = 10_000_000;

pub fn sys_clock_getres(thread: &Thread, clock: i32, res: u64) -> KResult<usize> {
    let nanos = match clock {
        // The calibrated TSC supplies nanoseconds, including for CPU time.
        0..=4 | 7 => 1,
        5 | 6 => COARSE_NS,
        _ => return Err(Errno::EINVAL),
    };
    // A null result pointer only probes whether the clock is supported.
    if res == 0 {
        return Ok(0);
    }
    super::write_user_record(thread, res, timespec(Duration::from_nanos(nanos)))
}

fn coarse(time: Duration) -> Duration {
    time - Duration::from_nanos(time.subsec_nanos() as u64 % COARSE_NS)
}

fn clock_now(id: u64) -> KResult<Duration> {
    match id {
        0 => realtime(),
        1 | 4 | 7 => Ok(monotonic()),
        5 => realtime().map(coarse),
        6 => Ok(coarse(monotonic())),
        _ => Err(Errno::EINVAL),
    }
}

/// Relative sleeps use the monotonic scheduler clock even for CLOCK_REALTIME.
pub async fn sys_nanosleep(
    thread: &Arc<Thread>,
    clock: u64,
    flags: u64,
    request: u64,
    remaining: u64,
) -> KResult<usize> {
    if !matches!(clock, 0 | 1 | 7) || flags > 1 {
        return Err(Errno::EINVAL);
    }
    if request == 0 {
        return Err(Errno::EFAULT);
    }
    let request = thread.vm().lock().get_ptr::<Timespec>(request)?;
    let ts = unsafe { request.read()? };
    if ts.tv_sec > i64::MAX as u64 || ts.tv_nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    let duration = Duration::new(ts.tv_sec, ts.tv_nsec as u32);
    let absolute = flags == 1;
    let now = monotonic();
    let delay = if absolute {
        duration.saturating_sub(clock_now(clock)?)
    } else {
        duration
    };
    let deadline = now.saturating_add(delay);
    loop {
        let left = deadline.saturating_sub(monotonic());
        if left.is_zero() {
            return Ok(0);
        }
        if pending_action(thread).is_some() {
            if !absolute && remaining != 0 {
                unsafe {
                    let ptr = thread.vm().lock().get_mut_ptr(remaining)?;
                    ptr.write(timespec(left))?;
                }
            }
            return Err(Errno::EINTR);
        }
        wait_for_interrupt().await;
    }
}

/// Only PID 1 may perform the final machine transition. BusyBox requests
/// it by signaling init, which remains alive to handle a failed sync.
pub async fn sys_reboot(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    use crate::{
        process::{INIT_PID, KERNEL_PROCESS_LIST},
        signal::{send_signal, SigInfo, Signal},
    };
    let privileged = {
        let p = thread.parent.lock();
        p.process_id == INIT_PID && thread.capable(cap::SYS_BOOT)
    };
    if !privileged {
        return Err(Errno::EPERM);
    }
    if args[0] as u32 != 0xfee1dead
        || !matches!(
            args[1] as u32,
            0x28121969 | 0x05121996 | 0x16041998 | 0x20112000
        )
    {
        return Err(Errno::EINVAL);
    }
    let restart = match args[2] as u32 {
        0x01234567 => true,
        0x4321fedc | 0xcdef0123 => false,
        _ => return Err(Errno::EINVAL),
    };
    let others = || {
        let mut processes = KERNEL_PROCESS_LIST
            .read()
            .range((INIT_PID + 1)..)
            .map(|(_, p)| p.clone())
            .collect::<Vec<_>>();
        processes.retain(|p| !p.lock().exited());
        processes
    };
    for sig in [Signal::SIGTERM, Signal::SIGKILL] {
        for p in others() {
            send_signal(p, -1, SigInfo::new(sig as i32, 128));
        }
        let deadline = tick_microsecond() + Duration::from_millis(500);
        while tick_microsecond() < deadline && !others().is_empty() {
            wait_for_interrupt().await;
        }
    }
    if !others().is_empty() {
        return Err(Errno::EBUSY);
    }
    crate::fs::ROOT_INODE.fs().ok_or(Errno::ENODEV)?.sync()?;
    crate::kinfo!("init: filesystem synced, restart={restart}");
    crate::arch::acpi::power_control(restart)?;
    // Hardware can take a moment to complete the request.
    let deadline = tick_microsecond() + Duration::from_secs(1);
    while tick_microsecond() < deadline {
        wait_for_interrupt().await;
    }
    Err(Errno::EIO)
}

/// All three x86-64 entry points use two unsigned 64-bit words, with no padding.
pub fn sys_rlimit(thread: &Thread, syscall: u64, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    use crate::process::{credentials::Ids, thread::THREAD_TABLE, KERNEL_PROCESS_LIST};

    let (pid, resource, input, output) = match syscall {
        super::SYS_GETRLIMIT if args[1] != 0 => (0, args[0], 0, args[1]),
        super::SYS_SETRLIMIT if args[1] != 0 => (0, args[0], args[1], 0),
        super::SYS_PRLIMIT64 => (args[0] as u32 as u64, args[1], args[2], args[3]),
        _ => return Err(Errno::EFAULT),
    };
    // Copy input before writing anything. prlimit64 permits aliased buffers
    // and unaligned addresses. Faults must run outside the VM lock.
    let new = if input != 0 {
        let bytes = thread.vm().lock().get_slice::<[u8; 16]>(input, 1)?;
        let bytes = bytes[0];
        Some([
            u64::from_ne_bytes(bytes[..8].try_into().unwrap()),
            u64::from_ne_bytes(bytes[8..].try_into().unwrap()),
        ])
    } else {
        None
    };
    if output != 0 {
        thread.vm().lock().get_mut_slice::<u8>(output, 16)?;
    }
    let pid = thread.pid_ns.global(pid)?;
    let target = if pid == 0 || pid == thread.id() {
        thread.parent.clone()
    } else {
        let process = KERNEL_PROCESS_LIST.read().get(&pid).cloned();
        process
            .or_else(|| THREAD_TABLE.read().get(&pid).map(|t| t.parent.clone()))
            .ok_or(Errno::ESRCH)?
    };
    // Never hold two process locks or copy user memory under a target lock.
    let caller = thread.parent.lock().creds.clone();
    let old = {
        let mut proc = target.lock();
        if !Arc::ptr_eq(&target, &thread.parent) && !thread.capable(cap::SYS_RESOURCE) {
            let matches = |ids: Ids, real| [ids.real, ids.effective, ids.saved] == [real; 3];
            if !matches(proc.creds.uid, caller.uid.real)
                || !matches(proc.creds.gid, caller.gid.real)
            {
                return Err(Errno::EPERM);
            }
        }
        proc.limits.exchange(
            resource as u32 as usize,
            new,
            thread.capable(cap::SYS_RESOURCE),
        )?
    };
    if output != 0 {
        super::write_user_record(thread, output, old)?;
    }
    Ok(0)
}

// To be implemented. These syscalls are sometimes needed by the application to perform timeout.
dummy_impl!(sys_getitimer, Ok(0));
dummy_impl!(sys_setitimer, Ok(0));

/// Linux x86-64 itimerval is two (seconds, microseconds) pairs. alarm(2)
/// shares the real timer with setitimer(2).
pub fn sys_itimer(thread: &Thread, syscall: u64, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    use crate::process::alarm;
    const SECOND: u64 = 1_000_000;
    fn micros(sec: i64, us: i64) -> KResult<u64> {
        if sec < 0 || !(0..SECOND as i64).contains(&us) {
            return Err(Errno::EINVAL);
        }
        Ok((sec as u64)
            .saturating_mul(SECOND)
            .saturating_add(us as u64))
    }
    if syscall == super::SYS_ALARM {
        let seconds = regs[0] as u32;
        let (_, old) = alarm::exchange(&thread.parent, Some((0, seconds as u64 * SECOND)));
        return Ok(old.div_ceil(SECOND) as usize);
    }
    if regs[0] as i32 != 0 {
        return Err(Errno::EINVAL); // only ITIMER_REAL
    }
    let (new, output) = if syscall == super::SYS_GETITIMER {
        (None, regs[1])
    } else {
        let timer = if regs[1] == 0 {
            (0, 0)
        } else {
            let src = thread.vm().lock().get_slice::<[i64; 4]>(regs[1], 1)?;
            let [a, b, c, d] = src[0];
            (micros(a, b)?, micros(c, d)?)
        };
        (Some(timer), regs[2])
    };
    if output == 0 && new.is_some() {
        alarm::exchange(&thread.parent, new);
    } else {
        let dst = thread.vm().lock().get_mut_slice::<[u64; 4]>(output, 1)?;
        let (interval, left) = alarm::exchange(&thread.parent, new);
        dst[0] = [
            interval / SECOND,
            interval % SECOND,
            left / SECOND,
            left % SECOND,
        ];
    }
    Ok(0)
}
