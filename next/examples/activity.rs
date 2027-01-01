#![no_std]
#![no_main]

use neoos_next::tracepoint;

tracepoint!(
    "activity",
    keys: ["yields", "futex_ops"],
    "sched_yield" => |_, map| map.add(0, 1),
    "futex_*" => |_, map| map.add(1, 1),
);
