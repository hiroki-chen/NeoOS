//! NeoOS PID 1. A standalone x86-64 user program using the Linux syscall ABI.
#![no_std]
#![no_main]

use core::{
    arch::{asm, naked_asm},
    ffi::CStr,
};

const SYS_WRITE: usize = 1;
const SYS_SIGACTION: usize = 13;
const SYS_SIGPROCMASK: usize = 14;
const SYS_IOCTL: usize = 16;
const SYS_NANOSLEEP: usize = 35;
const SYS_GETPID: usize = 39;
const SYS_FORK: usize = 57;
const SYS_EXECVE: usize = 59;
const SYS_EXIT: usize = 60;
const SYS_WAIT4: usize = 61;
const SYS_SETPGID: usize = 109;
const SYS_REBOOT: usize = 169;

const SIGUSR1: usize = 10;
const SIGUSR2: usize = 12;
const SIGTERM: usize = 15;
const SIGTTOU: usize = 22;

// Keep startup available even on images made by previous releases.
macro_rules! embedded {
    ($path:literal) => {
        CStr::from_bytes_with_nul(concat!(include_str!($path), "\0").as_bytes()).unwrap()
    };
}

fn syscall(n: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!("syscall", inlateout("rax") n => ret, in("rdi") a, in("rsi") b,
             in("rdx") c, in("r10") d, lateout("rcx") _, lateout("r11") _,
             options(nostack));
    }
    ret
}

fn log(msg: &str) {
    syscall(SYS_WRITE, 2, msg.as_ptr() as usize, msg.len(), 0);
}

fn delay() {
    let ts = [1u64, 0];
    syscall(SYS_NANOSLEEP, ts.as_ptr() as usize, 0, 0, 0);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    log("init: fatal error\n");
    loop {
        delay();
    }
}

#[unsafe(naked)]
#[no_mangle]
unsafe extern "C" fn _start() -> ! {
    // The initial stack contains argc, argv, NULL, then envp.
    naked_asm!("mov rdi, rsp", "and rsp, -16", "call {}", sym init);
}

#[unsafe(naked)]
unsafe extern "C" fn sigreturn() -> ! {
    naked_asm!("mov eax, 15", "syscall", "ud2");
}

extern "C" fn power(sig: usize) {
    const RESTART: usize = 0x01234567;
    const POWER_OFF: usize = 0x4321fedc;
    let command = if sig == SIGTERM { RESTART } else { POWER_OFF };
    syscall(SYS_REBOOT, 0xfee1dead, 0x28121969, command, 0);
    log("init: power request failed\n");
}

fn install_handlers() {
    // BusyBox sends USR1 for halt, USR2 for poweroff and TERM for reboot.
    const SA_RESTORER: usize = 0x04000000;
    let action = [
        power as *const () as usize,
        SA_RESTORER,
        sigreturn as *const () as usize,
        usize::MAX,
    ];
    for sig in [SIGUSR1, SIGUSR2, SIGTERM] {
        if syscall(SYS_SIGACTION, sig, action.as_ptr() as usize, 0, 8) != 0 {
            log("init: cannot install power handler\n");
        }
    }
}

fn set_mask(mask: u64) {
    const SIG_SETMASK: usize = 2;
    syscall(
        SYS_SIGPROCMASK,
        SIG_SETMASK,
        &mask as *const _ as usize,
        0,
        8,
    );
}

fn launch(envp: usize, first: bool) -> ! {
    // Take the foreground in the child before reading from the terminal.
    const TIOCSPGRP: usize = 0x5410;
    let pid = syscall(SYS_GETPID, 0, 0, 0, 0) as i32;
    if syscall(SYS_SETPGID, 0, 0, 0, 0) == 0
        && syscall(SYS_IOCTL, 0, TIOCSPGRP, &pid as *const _ as usize, 0) == 0
    {
        set_mask(0);
        let null = core::ptr::null();
        if first {
            let app = c"/busybox".as_ptr();
            let argv = [
                app,
                c"ash".as_ptr(),
                c"-c".as_ptr(),
                embedded!("startup.sh").as_ptr(),
                c"init".as_ptr(),
                embedded!("passwd").as_ptr(),
                embedded!("group").as_ptr(),
                null,
            ];
            syscall(SYS_EXECVE, app as usize, argv.as_ptr() as usize, envp, 0);
            log("init: cannot launch startup script\n");
        } else {
            // Always authenticate, including after a failed or interrupted
            // login. Never fall back to spawning an interactive root shell.
            let app = c"/sys/neoos/sudo";
            let argv = [c"login".as_ptr(), null];
            syscall(
                SYS_EXECVE,
                app.as_ptr() as usize,
                argv.as_ptr() as usize,
                envp,
                0,
            );
            log("init: cannot launch console login\n");
        }
    }
    syscall(SYS_EXIT, 127, 0, 0, 0);
    loop {
        delay();
    }
}

unsafe extern "C" fn init(stack: *const usize) -> ! {
    let envp = stack.add(*stack + 2) as usize;
    install_handlers();
    // Allow terminal handoff and restoration while in the background.
    set_mask(1 << (SIGTTOU - 1));
    const TCGETS: usize = 0x5401;
    const TCSETSF: usize = 0x5404;
    let mut tty = [0u32; 9];
    let saved = syscall(SYS_IOCTL, 0, TCGETS, tty.as_mut_ptr() as usize, 0) == 0;
    let mut first = true;
    loop {
        let child = syscall(SYS_FORK, 0, 0, 0, 0);
        if child == 0 {
            launch(envp, first);
        }
        if child < 0 {
            log("init: fork failed, retrying\n");
            delay();
            continue;
        }
        // Also reap adopted children. Only console login is restarted.
        let mut status = 0i32;
        loop {
            let pid = syscall(SYS_WAIT4, usize::MAX, &mut status as *mut _ as usize, 0, 0);
            const EINTR: isize = -4;
            const ECHILD: isize = -10;
            if pid == child || pid == ECHILD {
                break;
            }
            if pid < 0 && pid != EINTR {
                log("init: wait failed\n");
                delay();
            }
        }
        first = false;
        if saved {
            syscall(SYS_IOCTL, 0, TCSETSF, tty.as_ptr() as usize, 0);
        }
        if status != 0 {
            delay();
        }
    }
}
