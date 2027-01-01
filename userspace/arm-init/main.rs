//! PID 1 on AArch64. It keeps an ash session on the console and turns the
//! machine off. Started by hand, it checks what the kernel does differently
//! on this architecture.
#![no_std]
#![no_main]

use core::{
    arch::{asm, global_asm},
    ptr::null,
};

mod checks;

const SYS_IOCTL: usize = 29;
const SYS_FACCESSAT: usize = 48;
const SYS_WRITE: usize = 64;
const SYS_EXIT_GROUP: usize = 94;
const SYS_NANOSLEEP: usize = 101;
const SYS_SIGACTION: usize = 134;
const SYS_SIGPROCMASK: usize = 135;
const SYS_REBOOT: usize = 142;
const SYS_SETPGID: usize = 154;
const SYS_GETPID: usize = 172;
const SYS_CLONE: usize = 220;
const SYS_EXECVE: usize = 221;
const SYS_WAIT4: usize = 260;

const BUSYBOX: &core::ffi::CStr = c"/bin/busybox";

const SIGUSR1: usize = 10;
const SIGUSR2: usize = 12;
const SIGTERM: usize = 15;
const SIGCHLD: usize = 17;
const SIGTTOU: usize = 22;

// The initial stack holds argc, argv, NULL, envp and NULL.
global_asm!(
    ".global _start",
    "_start:",
    "mov x29, xzr",
    "mov x30, xzr",
    "mov x0, sp",
    "b {}",
    sym start
);

unsafe fn syscall(n: usize, args: [usize; 5]) -> isize {
    let [a, b, c, d, e] = args;
    let result;
    asm!("svc 0", in("x8") n, inlateout("x0") a => result,
        in("x1") b, in("x2") c, in("x3") d, in("x4") e, options(nostack));
    result
}

fn exit(status: usize) -> ! {
    loop {
        unsafe { syscall(SYS_EXIT_GROUP, [status, 0, 0, 0, 0]) };
    }
}

fn log(text: &str) {
    unsafe { syscall(SYS_WRITE, [1, text.as_ptr() as usize, text.len(), 0, 0]) };
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    log("init: failed: ");
    if let Some(text) = info.message().as_str() {
        log(text);
    }
    log("\n");
    exit(1)
}

fn sleep(nanos: u64) {
    let time = [nanos / 1_000_000_000, nanos % 1_000_000_000];
    unsafe { syscall(SYS_NANOSLEEP, [time.as_ptr() as usize, 0, 0, 0, 0]) };
}

fn fork() -> isize {
    unsafe { syscall(SYS_CLONE, [SIGCHLD, 0, 0, 0, 0]) }
}

/// Wait for a child, or for any with -1. Returns its PID and status.
fn wait(pid: isize) -> (isize, i32) {
    let mut status = 0;
    let args = [pid as usize, &raw mut status as usize, 0, 0, 0];
    (unsafe { syscall(SYS_WAIT4, args) }, status)
}

fn handle(signal: usize, handler: extern "C" fn(usize)) {
    // Flags, no restorer and a mask. Handlers return through the kernel.
    let action = [handler as *const () as usize, 0, 0, usize::MAX];
    let args = [signal, action.as_ptr() as usize, 0, 8, 0];
    assert!(unsafe { syscall(SYS_SIGACTION, args) } == 0, "sigaction");
}

fn set_mask(mask: u64) {
    const SIG_SETMASK: usize = 2;
    let args = [SIG_SETMASK, &raw const mask as usize, 0, 8, 0];
    unsafe { syscall(SYS_SIGPROCMASK, args) };
}

extern "C" fn power(signal: usize) {
    const RESTART: usize = 0x01234567;
    const POWER_OFF: usize = 0x4321fedc;
    let command = if signal == SIGTERM {
        RESTART
    } else {
        POWER_OFF
    };
    unsafe { syscall(SYS_REBOOT, [0xfee1dead, 0x28121969, command, 0, 0]) };
    log("init: the kernel cannot do this on this machine\n");
}

/// Become ash, either a login shell or one that runs a script.
unsafe fn launch(script: *const u8, envp: *const *const u8) -> ! {
    const TIOCSPGRP: usize = 0x5410;
    // Take the foreground before reading from the terminal.
    let pid = syscall(SYS_GETPID, [0; 5]) as i32;
    syscall(SYS_SETPGID, [0; 5]);
    syscall(SYS_IOCTL, [0, TIOCSPGRP, &raw const pid as usize, 0, 0]);
    set_mask(0);
    let argv = if script.is_null() {
        [c"-ash".as_ptr(), null(), null()]
    } else {
        [c"ash".as_ptr(), script, null()]
    };
    let args = [
        BUSYBOX.as_ptr() as usize,
        argv.as_ptr() as usize,
        envp as usize,
        0,
        0,
    ];
    syscall(SYS_EXECVE, args);
    log("init: cannot start /bin/busybox\n");
    exit(127)
}

unsafe extern "C" fn start(stack: *const usize) -> ! {
    let argc = *stack;
    let argv = stack.add(1) as *const *const u8;
    let envp = argv.add(argc + 1);
    if syscall(SYS_GETPID, [0; 5]) != 1 {
        checks::run();
        exit(0)
    }
    // BusyBox sends USR1 for halt, USR2 for poweroff and TERM for reboot.
    for signal in [SIGUSR1, SIGUSR2, SIGTERM] {
        handle(signal, power);
    }
    let busybox = [0, BUSYBOX.as_ptr() as usize, 0, 0, 0];
    if syscall(SYS_FACCESSAT, busybox) != 0 {
        // The image was built without programs to save space.
        log("init: no BusyBox, running the built-in checks\n");
        if fork() == 0 {
            checks::run();
            exit(0);
        }
        wait(-1);
        loop {
            sleep(3_600_000_000_000);
        }
    }
    // Children take the terminal while this process is in the background.
    set_mask(1 << (SIGTTOU - 1));
    // The kernel command line can name a script to run first. Boot loaders add
    // options for Linux.
    let mut script = null();
    if argc > 1 && **argv.add(1) == b'/' {
        script = *argv.add(1);
    }
    loop {
        let shell = fork();
        if shell == 0 {
            launch(script, envp);
        }
        script = null();
        if shell > 0 {
            // Also reap adopted children.
            const ECHILD: isize = -10;
            while !matches!(wait(-1).0, pid if pid == shell || pid == ECHILD) {}
        }
        sleep(200_000_000);
    }
}
