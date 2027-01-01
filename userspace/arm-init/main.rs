//! First AArch64 userspace process. No allocator, dynamic linker or C runtime.
#![no_std]
#![no_main]

use core::{
    arch::asm,
    fmt::{self, Write},
};

unsafe fn syscall(n: usize, a: usize, b: usize, c: usize) -> isize {
    let result;
    asm!("svc 0", in("x8") n, inlateout("x0") a => result,
        in("x1") b, in("x2") c, options(nostack));
    result
}

fn exit(status: usize) -> ! {
    unsafe {
        syscall(93, status, 0, 0);
        asm!("brk #0", options(noreturn))
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    output(b"init failed\n");
    exit(1)
}

fn output(buf: &[u8]) {
    unsafe {
        syscall(64, 1, buf.as_ptr() as usize, buf.len());
    }
}

struct Console;
impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        output(s.as_bytes());
        Ok(())
    }
}

fn read(fd: usize, buf: &mut [u8]) -> isize {
    unsafe { syscall(63, fd, buf.as_mut_ptr() as usize, buf.len()) }
}

fn cat(path: &[u8]) {
    let mut name = [0; 128];
    name[..path.len()].copy_from_slice(path);
    let fd = unsafe { syscall(56, (-100isize) as usize, name.as_ptr() as usize, 0) };
    if fd < 0 {
        output(b"cannot open file\n");
        return;
    }
    let mut buf = [0; 512];
    loop {
        let n = read(fd as usize, &mut buf);
        if n <= 0 {
            break;
        }
        output(&buf[..n as usize]);
    }
    unsafe {
        syscall(57, fd as usize, 0, 0);
    }
}

/// Monotonic time in nanoseconds.
fn now() -> u64 {
    let mut ts = [0u64; 2];
    assert_eq!(unsafe { syscall(113, 1, ts.as_mut_ptr() as usize, 0) }, 0);
    ts[0] * 1_000_000_000 + ts[1]
}

/// Sleep in the kernel, then spin here long enough to be interrupted. Ticks
/// must not disturb any register of the loop.
fn check_timer() {
    const SPAN: u64 = 50_000_000;
    let start = now();
    let request = [0, SPAN];
    unsafe {
        assert_eq!(syscall(101, request.as_ptr() as usize, 0, 0), 0);
        let bad = [0, 1_000_000_000u64];
        assert_eq!(syscall(101, bad.as_ptr() as usize, 0, 0), -22);
        assert_eq!(syscall(101, 0, 0, 0), -14);
    }
    let middle = now();
    assert!(middle - start >= SPAN);
    while now() - middle < SPAN {
        let left: u64;
        let sum: u64;
        unsafe {
            asm!("2:", "add {sum}, {sum}, {n}", "subs {n}, {n}, #1", "b.ne 2b",
                n = inout(reg) 100_000u64 => left, sum = inout(reg) 0u64 => sum);
        }
        assert!(left == 0 && sum == 5_000_050_000);
    }
}

fn run(line: &[u8]) {
    match line {
        b"" => {}
        b"help" => output(b"help  cat FILE  echo TEXT  uptime  selftest  poweroff\n"),
        b"poweroff" => exit(0),
        b"selftest" => {
            // Crossing EL0/EL1 must not expose arbitrary memory. Check an
            // unmapped page, a wrapping range and a read-only destination.
            unsafe {
                assert_eq!(syscall(64, 1, 0, 1), -14);
                assert_eq!(syscall(64, 1, usize::MAX, 2), -14);
                assert_eq!(
                    syscall(113, 1, b"read-only memory".as_ptr() as usize, 0),
                    -14
                );
                assert_eq!(syscall(usize::MAX, 0, 0, 0), -38);
            }
            output(b"EL0 syscall checks passed\n");
            check_timer();
            output(b"EL0 timer checks passed\n");
        }
        b"uptime" => {
            let millis = now() / 1_000_000;
            let _ = writeln!(Console, "{}.{:03} s", millis / 1000, millis % 1000);
        }
        _ if line.starts_with(b"cat ") => cat(&line[4..]),
        _ if line.starts_with(b"echo ") => {
            output(&line[5..]);
            output(b"\n");
        }
        _ => output(b"unknown command, try help\n"),
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    assert_eq!(unsafe { syscall(172, 0, 0, 0) }, 1);
    output(b"arm-init (PID 1)\n");
    cat(b"/motd");
    loop {
        output(b"neoos> ");
        let mut line = [0; 127];
        let mut n = 0;
        loop {
            let mut byte = [0];
            match read(0, &mut byte) {
                1 => {}
                // No console input on this machine. Check it unattended.
                0 => {
                    output(b"no input, running selftest\n");
                    run(b"uptime");
                    run(b"selftest");
                    exit(0)
                }
                _ => exit(1),
            }
            match byte[0] {
                b'\n' | b'\r' => break,
                8 | 127 if n > 0 => {
                    n -= 1;
                    output(b"\x08 \x08");
                }
                32..=126 if n < line.len() => {
                    line[n] = byte[0];
                    n += 1;
                    output(&byte);
                }
                _ => {}
            }
        }
        output(b"\n");
        run(&line[..n]);
    }
}
