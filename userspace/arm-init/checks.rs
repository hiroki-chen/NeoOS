//! What BusyBox does not exercise: bad user pointers, traps, and registers
//! that must survive signals and other processes.
use super::*;
use core::sync::atomic::{AtomicUsize, Ordering};

const SYS_CLOCK_GETTIME: usize = 113;
const SYS_KILL: usize = 129;

const EINVAL: isize = -22;
const EFAULT: isize = -14;
const ENOSYS: isize = -38;

const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
const SIGBUS: i32 = 7;
const SIGSEGV: i32 = 11;

const MILLISECOND: u64 = 1_000_000;

/// Monotonic time in nanoseconds.
fn now() -> u64 {
    let mut time = [0u64; 2];
    let args = [1, time.as_mut_ptr() as usize, 0, 0, 0];
    assert!(unsafe { syscall(SYS_CLOCK_GETTIME, args) } == 0, "clock");
    time[0] * 1_000_000_000 + time[1]
}

fn check_pointers() {
    let write = |addr, len| unsafe { syscall(SYS_WRITE, [1, addr, len, 0, 0]) };
    assert!(write(0, 1) == EFAULT, "null pointer");
    assert!(write(usize::MAX, 2) == EFAULT, "wrapping range");
    assert!(write(0xffff_8000_4000_0000, 1) == EFAULT, "kernel address");
    let constant = b"read-only memory".as_ptr() as usize;
    unsafe {
        let result = syscall(SYS_CLOCK_GETTIME, [1, constant, 0, 0, 0]);
        assert!(result == EFAULT, "read-only destination");
        assert!(syscall(usize::MAX >> 33, [0; 5]) == ENOSYS, "unknown call");
        let bad = [0, 1_000_000_000u64];
        let result = syscall(SYS_NANOSLEEP, [bad.as_ptr() as usize, 0, 0, 0, 0]);
        assert!(result == EINVAL, "invalid time");
    }
}

/// Keep a pattern in the registers until the time is over. Returns whether it
/// survived all the interrupts and switches to other processes.
fn hold_registers(seed: u64, nanos: u64) -> bool {
    let end = now() + nanos;
    while now() < end {
        let wrong: u64;
        unsafe {
            asm!(
                ".arch_extension simd",
                "fmov d0, {seed}", "mov v0.d[1], {seed}",
                "fmov d9, {seed}", "mov v31.d[1], {seed}",
                "msr fpcr, {mode}",
                "mov {wrong}, xzr",
                "2:",
                "fmov {x}, d0", "eor {x}, {x}, {seed}", "orr {wrong}, {wrong}, {x}",
                "mov {x}, v0.d[1]", "eor {x}, {x}, {seed}", "orr {wrong}, {wrong}, {x}",
                "fmov {x}, d9", "eor {x}, {x}, {seed}", "orr {wrong}, {wrong}, {x}",
                "mov {x}, v31.d[1]", "eor {x}, {x}, {seed}", "orr {wrong}, {wrong}, {x}",
                "mrs {x}, fpcr", "eor {x}, {x}, {mode}", "orr {wrong}, {wrong}, {x}",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "msr fpcr, xzr",
                ".arch_extension nosimd",
                seed = in(reg) seed,
                mode = in(reg) (seed & 3) << 22, // rounding mode
                n = inout(reg) 100_000u64 => _,
                x = out(reg) _,
                wrong = out(reg) wrong,
            );
        }
        if wrong != 0 {
            return false;
        }
    }
    true
}

fn check_registers() {
    let children = [1u64, 2, 3].map(|i| {
        let pid = fork();
        if pid == 0 {
            exit(!hold_registers(i * 0x0123_4567_89ab_cdef, 200 * MILLISECOND) as usize);
        }
        pid
    });
    for pid in children {
        assert!(wait(pid) == (pid, 0), "registers leak between processes");
    }
}

static HANDLED: AtomicUsize = AtomicUsize::new(0);

extern "C" fn count(_signal: usize) {
    HANDLED.fetch_add(1, Ordering::Relaxed);
    // The interrupted code must not see these.
    unsafe {
        asm!(
            ".arch_extension simd",
            "movi v9.2d, #0",
            "movi v31.2d, #0",
            ".arch_extension nosimd",
            "cmp xzr, xzr"
        );
    }
}

fn check_signals() {
    handle(SIGUSR1, count);
    let pid = unsafe { syscall(SYS_GETPID, [0; 5]) };
    for i in 1..=3u64 {
        let (x, v, flags): (u64, u64, u64);
        unsafe {
            asm!(
                ".arch_extension simd",
                "fmov d9, {i}", "mov v31.d[1], {i}", "mov x23, {i}",
                "cmp {i}, #0",      // not equal, carry set
                "svc 0",
                "mrs {flags}, nzcv",
                "fmov {v}, d9", "mov {x}, v31.d[1]", "orr {v}, {v}, {x}",
                "mov {x}, x23",
                ".arch_extension nosimd",
                i = in(reg) i, x = out(reg) x, v = out(reg) v, flags = out(reg) flags,
                in("x8") SYS_KILL, inlateout("x0") pid => _, in("x1") SIGUSR1,
                out("x23") _,
            );
        }
        assert!(HANDLED.load(Ordering::Relaxed) == i as usize, "signal lost");
        assert!(
            x == i && v == i && flags == 2 << 28,
            "signal changed registers"
        );
    }
}

/// Run this in a child and return the signal that stopped it.
fn killed_by(f: unsafe fn()) -> i32 {
    let pid = fork();
    if pid == 0 {
        unsafe { f() };
        exit(0);
    }
    wait(pid).1 & 0x7f
}

fn check_traps() {
    let cases: [(unsafe fn(), i32, &str); 9] = [
        (|| unsafe { asm!("udf #0") }, SIGILL, "udf"),
        (|| unsafe { asm!("brk #0") }, SIGTRAP, "brk"),
        // Privileged registers and instructions.
        (|| unsafe { asm!("msr ttbr0_el1, xzr") }, SIGILL, "msr"),
        (
            || unsafe { asm!("ldr x0, [{}]", in(reg) 0u64, out("x0") _) },
            SIGSEGV,
            "null",
        ),
        (
            || unsafe { asm!("ldr x0, [{}]", in(reg) 0xffff_8000_4000_0000u64, out("x0") _) },
            SIGSEGV,
            "kernel memory",
        ),
        // Not the return of a signal handler.
        (
            || unsafe { asm!("br {}", in(reg) 8u64) },
            SIGSEGV,
            "return address",
        ),
        (
            || unsafe {
                asm!("mov x0, sp", "add sp, x0, #8", "ldr x1, [sp]", "mov sp, x0", out("x0") _, out("x1") _)
            },
            SIGBUS,
            "stack alignment",
        ),
        (|| unsafe { asm!("wfi", "wfe", "yield") }, 0, "wfi"),
        // The counter is the only timer register for programs.
        (
            || unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) _) },
            0,
            "counter",
        ),
    ];
    for (f, signal, name) in cases {
        let got = killed_by(f);
        // QEMU does not emulate the alignment check of the stack pointer.
        if got != signal && (signal, got) != (SIGBUS, 0) {
            log("init: wrong signal for ");
            log(name);
            log("\n");
            exit(1);
        }
    }
}

/// Code that a program writes and then runs, without executable memory that
/// is writable at the same time.
fn check_generated_code() {
    const SYS_MMAP: usize = 222;
    const SYS_MPROTECT: usize = 226;
    const LEN: usize = 16384;
    for value in 1..=3u32 {
        unsafe {
            let code: isize;
            asm!("svc 0", in("x8") SYS_MMAP, inlateout("x0") 0usize => code,
                in("x1") LEN, in("x2") 3, in("x3") 0x22, in("x4") usize::MAX, in("x5") 0);
            assert!(code > 0, "mmap");
            let code = code as *mut u32;
            code.write(0x5280_0000 | value << 5); // mov w0, #value
            code.add(1).write(0xd65f_03c0); // ret
            let args = [code as usize, LEN, 5, 0, 0];
            assert!(syscall(SYS_MPROTECT, args) == 0, "mprotect");
            let f: extern "C" fn() -> u32 = core::mem::transmute(code);
            assert!(f() == value, "stale instructions");
            syscall(215, [code as usize, LEN, 0, 0, 0]);
        }
    }
}

pub fn run() {
    check_pointers();
    let start = now();
    sleep(50 * MILLISECOND);
    assert!(now() - start >= 50 * MILLISECOND, "sleep was too short");
    check_registers();
    check_signals();
    check_traps();
    check_generated_code();
    log("AArch64 checks passed\n");
}
