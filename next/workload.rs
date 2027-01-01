//! Guest-only regression workload. ktest transports a single executable,
//! so stage the actual (unmodified) CLI from this binary on the scratch disk.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    sync::{atomic::AtomicU32, Barrier},
    thread,
    time::Instant,
};

unsafe extern "C" {
    fn syscall(nr: i64, ...) -> i64;
}

static WORD: AtomicU32 = AtomicU32::new(0);
const WAIT: i64 = 128;
const WAKE: i64 = 129;

fn futex(op: i64, val: i64, timeout: Option<[i64; 2]>) -> i64 {
    let ts = timeout.as_ref().map_or(std::ptr::null(), |t| t.as_ptr());
    // SAFETY: Both objects stay valid throughout the syscall.
    let n = unsafe { syscall(202, &WORD, op, val, ts, 0_i64, 1_i64) };
    if n < 0 {
        -(io::Error::last_os_error().raw_os_error().unwrap() as i64)
    } else {
        n
    }
}

fn control(device: &str, pid: u64) {
    OpenOptions::new()
        .write(true)
        .open(device)
        .unwrap()
        .write_all(&pid.to_le_bytes())
        .unwrap();
}

fn turns(n: usize) {
    for _ in 0..n {
        // getuid enters the full syscall path.
        unsafe {
            syscall(102);
        }
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("stage") => {
            fs::write("/tmp/nextctl", include_bytes!("build/nextctl")).unwrap();
            fs::set_permissions("/tmp/nextctl", fs::Permissions::from_mode(0o755)).unwrap();
        }
        Some("activity") => {
            control("/dev/activity", std::process::id().into());
            for _ in 0..3 {
                // sched_yield takes no arguments.
                assert_eq!(unsafe { syscall(24) }, 0);
            }
            for _ in 0..7 {
                assert_eq!(futex(WAIT, 1, None), -11);
                assert_eq!(futex(WAKE, 1, None), 0);
            }
            control("/dev/activity", u64::MAX);
        }
        Some("exact") => {
            control("/dev/perf", std::process::id().into());
            for _ in 0..100 {
                assert_eq!(futex(WAIT, 1, None), -11);
                assert_eq!(futex(WAKE, 1, None), 0);
            }
            assert_eq!(futex(WAIT + 9, 1, None), -11);
            assert_eq!(futex(WAKE + 9, 1, None), 0);
            assert_eq!(futex(WAIT, 0, Some([0, 1_000_000])), -110);
            control("/dev/perf", u64::MAX);
        }
        Some("stress") => {
            let barrier = Barrier::new(4);
            control("/dev/perf", std::process::id().into());
            thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        barrier.wait();
                        for _ in 0..1000 {
                            turns(1);
                            assert_eq!(futex(WAIT, 1, None), -11);
                            assert_eq!(futex(WAKE, 1, None), 0);
                        }
                    });
                }
            });
            thread::scope(|scope| {
                let waiter = scope.spawn(|| futex(WAIT, 0, Some([2, 0])));
                let start = Instant::now();
                while futex(WAKE, 1, None) == 0 {
                    assert!(start.elapsed().as_secs() < 2);
                    thread::yield_now();
                }
                assert_eq!(waiter.join().unwrap(), 0);
            });
            control("/dev/perf", u64::MAX);
        }
        Some("bench") => {
            let start = Instant::now();
            for _ in 0..50000 {
                assert_eq!(futex(WAIT, 1, None), -11);
                assert_eq!(futex(WAKE, 1, None), 0);
            }
            let futex_ns = start.elapsed().as_nanos() / 100000;
            let start = Instant::now();
            turns(20000);
            let turn_ns = start.elapsed().as_nanos() / 20000;
            println!("ns/call futex={futex_ns} getuid={turn_ns}");
        }
        _ => panic!("expected stage, activity, exact, stress or bench"),
    }
}
