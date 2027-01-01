use super::{abi::*, *};
use core::mem::MaybeUninit;

fn image() -> [u8; 104] {
    let mut bytes = [0; 104];
    bytes[..4].copy_from_slice(b"NEXT");
    bytes[4..6].copy_from_slice(&ABI.to_le_bytes());
    bytes[6] = 62;
    bytes[8] = bytes.len() as u8;
    bytes[12] = HEADER as u8;
    bytes[16] = 1;
    bytes[20] = 8;
    bytes[24..28].copy_from_slice(b"test");
    bytes[56] = 80;
    bytes[60] = 24;
    // One Elf64_Rela targeting the final eight bytes of the mapped image.
    bytes[80] = 72;
    bytes[88] = 8;
    bytes[96] = 64;
    bytes
}

#[test]
fn prepares_relative_pointers_and_excludes_relocations() {
    let mut bytes = image();
    let module = prepare(&mut bytes, 0x1000).unwrap();
    assert_eq!(module.name, "test");
    assert!(module.character);
    assert_eq!(module.entry, HEADER);
    assert_eq!(module.state_size, 8);
    assert_eq!(module.image.len(), 80);
    assert_eq!(module.image[72..], 0x1040_u64.to_le_bytes());

    let mut bytes = image();
    bytes[8] = 80;
    bytes[16] = 0;
    bytes[60] = 0;
    assert!(!prepare(&mut bytes[..80], 0).unwrap().character);
}

#[test]
fn rejects_truncation_and_invalid_headers() {
    for len in 0..image().len() {
        assert!(prepare(&mut image()[..len], 0).is_none());
    }
    for (byte, invalid) in [
        (0, 0),
        (4, 2),
        (6, 3),
        (12, 63),
        (12, 80),
        (16, 2),
        (21, 17),
        (24, b'.'),
        (25, b'/'),
        (28, 0xff),
        (30, b'x'),
        (56, 81),
        (60, 25),
    ] {
        let mut bytes = image();
        bytes[byte] = invalid;
        assert!(prepare(&mut bytes, 0).is_none(), "byte {byte}");
    }
    let mut bytes = image();
    bytes[24..56].fill(b'x');
    assert!(prepare(&mut bytes, 0).is_none());
    let mut bytes = image();
    bytes[56] = 81;
    bytes[60] = 23;
    assert!(prepare(&mut bytes, 0).is_none());
}

#[test]
fn rejects_external_symbols_and_out_of_bounds_relocations() {
    for (index, value) in [
        (80, 56_u64),
        (80, 73),
        (80, u64::MAX),
        (88, 1),
        (88, (1 << 32) | 8),
        (96, 63),
        (96, 80),
        (96, u64::MAX),
    ] {
        let mut bytes = image();
        bytes[index..index + 8].copy_from_slice(&value.to_le_bytes());
        assert!(prepare(&mut bytes, 0).is_none());
    }
    assert!(prepare(&mut image(), u64::MAX).is_none());
}

struct Counter(u64);

impl Extension for Counter {
    fn start(host: Host) -> Result<Self> {
        Ok(Self(host.monotonic_ns()))
    }
}

#[test]
fn dispatch_validates_requests_and_return_counts() {
    extern "C" fn clock() -> u64 {
        42
    }
    let mut state = MaybeUninit::<u64>::uninit();
    let mut buf = [0_u8; 8];
    let mut req = Request {
        abi: ABI,
        op: START,
        state_capacity: 8,
        state: &mut state,
        data: buf.as_mut_ptr(),
        len: 0,
        offset: 0,
        monotonic_ns: clock,
    };
    // SAFETY: The request has live disjoint buffers. START initializes
    // Counter before any I/O and the buffers outlive all calls.
    unsafe {
        assert_eq!(
            export::dispatch::<Counter>(&req, |_, _, _, _| unreachable!()),
            0
        );
        req.op = READ;
        req.len = 8;
        req.offset = 1;
        let read = |counter: &mut Counter, _, offset: u64, dst: &mut [u8]| {
            dst.copy_from_slice(&(counter.0 + offset).to_le_bytes());
            Ok(8)
        };
        assert_eq!(export::dispatch::<Counter>(&req, read), 8);
        assert_eq!(u64::from_le_bytes(buf), 43);
        assert_eq!(export::dispatch::<Counter>(&req, |_, _, _, _| Ok(9)), -5);
        assert_eq!(
            export::dispatch::<Counter>(&req, |_, _, _, _| Err(Error::NoSpace)),
            -28
        );
        req.state_capacity = 0;
        assert_eq!(export::dispatch::<Counter>(&req, read), -22);
        req.state_capacity = 8;
        req.abi += 1;
        assert_eq!(export::dispatch::<Counter>(&req, read), -22);
    }
}

#[test]
fn trace_manifest_requires_separate_per_cpu_state() {
    let mut bytes = image();
    bytes[16] = 2;
    bytes[20] = 0;
    let manifest = prepare(&mut bytes, 0).unwrap();
    assert!(manifest.trace && !manifest.character);
    bytes[16] = 3;
    assert!(prepare(&mut bytes, 0).is_none());
}

#[test]
fn trace_rows_are_independent_and_saturating() {
    use trace::*;
    struct Waits;
    impl TraceProgram for Waits {
        const POINTS: u32 = FUTEX_WAIT;
        const KEYS: &'static [&'static str] = &["count", "ns"];
        fn observe(e: &Event, map: &mut PerCpuMap) {
            map.add(0, 1);
            map.add(1, e.elapsed_ns);
        }
    }
    let config = Config::for_program::<Waits>();
    assert_eq!(config.points, FUTEX_WAIT);
    assert_eq!(&config.names[0][..6], b"count\0");
    let mut rows = [PerCpuMap::default(); 2];
    let event = Event {
        pid: 5,
        cpu: 1,
        point: FUTEX_WAIT,
        flags: 0,
        elapsed_ns: 9,
        held_ns: 0,
        result: 0,
        reserved: 0,
    };
    let row = &mut rows[1];
    row.add(1, u64::MAX - 1);
    row.add(COUNTERS, 1);
    extern "C" fn clock() -> u64 {
        0
    }
    let req = Request {
        abi: ABI,
        op: TRACE,
        state_capacity: size_of::<PerCpuMap>() as u32,
        state: (&raw mut *row).cast(),
        data: core::ptr::from_ref(&event).cast_mut().cast(),
        len: size_of::<Event>(),
        offset: 0,
        monotonic_ns: clock,
    };
    // SAFETY: The event and the exclusively borrowed CPU row are live.
    assert_eq!(unsafe { trace::dispatch::<Waits>(&req) }, 0);
    assert_eq!(&rows[1].values()[..2], &[1, u64::MAX]);
    assert_eq!(rows[0].values(), &[0; COUNTERS]);
}

#[test]
fn named_trace_subscriptions_are_ordered_and_validated() {
    use trace::*;
    struct Activity;
    impl TraceProgram for Activity {
        const EVENTS: &'static [&'static str] = &["sched_yield", "futex_*"];
        const KEYS: &'static [&'static str] = &["events"];
        fn observe(_: &Event, _: &mut PerCpuMap) {}
    }
    assert!(valid_name("sched:switch", false));
    assert!(valid_name("*", true));
    assert!(valid_name("futex_*", true));
    assert!(!valid_name("futex_*", false));
    assert!(!valid_name("fut*ex", true));
    assert!(!valid_name("a**", true));
    assert!(!valid_name("", true));
    assert!(!valid_name("bad name", false));
    assert!(!valid_name(
        "123456789012345678901234567890123456789012345678",
        false
    ));

    let mut config = Config::default();
    let mut names = Selectors::default();
    extern "C" fn clock() -> u64 {
        0
    }
    let mut req = Request {
        abi: ABI,
        op: START,
        state_capacity: 0,
        state: core::ptr::null_mut(),
        data: (&raw mut config).cast(),
        len: size_of::<Config>(),
        offset: 0,
        monotonic_ns: clock,
    };
    // SAFETY: An older loader provides only Config. A named subscriber
    // must reject that request before touching the absent state buffer.
    assert_eq!(unsafe { trace::dispatch::<Activity>(&req) }, -95);
    req.state = (&raw mut names).cast();
    req.state_capacity = size_of::<Selectors>() as u32;
    // SAFETY: Config and Selectors are live disjoint writable buffers.
    assert_eq!(unsafe { trace::dispatch::<Activity>(&req) }, 0);
    assert_eq!(config.points, 0);
    assert_eq!(&names.0[0][..12], b"sched_yield\0");
    assert_eq!(&names.0[1][..8], b"futex_*\0");
    assert_eq!(names.0[2], [0; 48]);
}
