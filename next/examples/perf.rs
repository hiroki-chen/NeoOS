#![no_std]
#![no_main]

use neoos_next::{
    trace::{BITSET, CONTENDED, FAST},
    tracepoint,
};

tracepoint!(
    "perf",
    keys: [
        "turn_count", "turn_contended", "turn_wait_ns", "turn_held_ns",
        "wait_count", "wait_fast", "wait_woken", "wait_eagain",
        "wait_timeout", "wait_other", "wait_ns", "wait_bitset",
        "wake_count", "wake_fast", "wake_woken", "wake_ns",
    ],
    "kernel_turn" => |e, map| {
        map.add(0, 1);
        map.add(1, u64::from(e.flags & CONTENDED != 0));
        map.add(2, e.elapsed_ns);
        map.add(3, e.held_ns);
    },
    "futex_wait" => |e, map| {
        map.add(4, 1);
        map.add(5, u64::from(e.flags & FAST != 0));
        let outcome = match e.result {
            0 => 6,
            -11 => 7,  // EAGAIN
            -110 => 8, // ETIMEDOUT
            _ => 9,
        };
        map.add(outcome, 1);
        map.add(10, e.elapsed_ns);
        map.add(11, u64::from(e.flags & BITSET != 0));
    },
    "futex_wake" => |e, map| {
        map.add(12, 1);
        map.add(13, u64::from(e.flags & FAST != 0));
        map.add(14, e.result.max(0) as u64);
        map.add(15, e.elapsed_ns);
    },
);
