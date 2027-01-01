# NeXT Rust extensions for NeoOS

NeXT loads trusted Rust extensions into a running x86-64 NeoOS kernel.
The `neoos-next` SDK is a dependency-free `no_std` crate. Once the kernel
includes the loader, you can build and load a new character driver or
subscribe to existing tracepoints without rebuilding the kernel.

**Load only code you trust.** Extensions run with full kernel privileges.
The loader checks the image format but provides no signature verification,
sandbox or bytecode verifier. A panic can crash the system. Loaded code
stays resident until shutdown. Reboot to replace a loaded extension.

## Build and test

From the repository root, use the pinned Rust toolchain, GNU Make and
`rust-objcopy` from `llvm-tools-preview`.

```sh
make -C next
make -C next check
```

The first command writes `nextctl`, `echo.next`, `boot_time.next`, `perf.next`
and `activity.next` to `next/build/`. The second runs the Rust unit tests,
builds a release kernel under `next/build/esp/efi/boot/` and boots a disposable
guest. It checks permissions, failed initialization, device name collisions,
partial reads, cross-process writes, event discovery, wildcard subscriptions,
exact futex counts and per-CPU totals. See `next/build/ktest-console.log` and
`next/build/ktest-kernel.log` for details.

A Linux host needs `test/busybox`, `mkapfs`, QEMU and KVM. When running
inside NeoOS, the tests use the existing [ktest relay](../tools/ktest.py)
and the guest's `/busybox`. Both use a temporary disk and leave `test/esp`
untouched.

## Load a character driver

Boot a kernel that exposes `/proc/next`. Build the examples in the guest
or copy the binaries into it. Run these commands in the directory containing
the binaries.

```sh
sudo ./nextctl load boot_time.next
sudo ./nextctl load echo.next
./nextctl list
sudo cat /dev/next_echo
echo 'hello NeoOS' | sudo tee /dev/next_echo
sudo cat /dev/next_echo
```

The first read prints `Hello from Rust NeXT!`. The second prints `hello NeoOS`.
The device remembers the most recent write of up to 512 bytes. Each open
file description has its own read offset. The `boot_time` extension records
its load time without creating a device.

`nextctl list` reads `/proc/next`. Each row gives the extension name, kind,
ABI version and image size in bytes.

## Trace Kernel Turn and futex operations

List the events built into the running kernel, load [perf.next](examples/perf.rs)
and collect a sample.

```sh
./nextctl trace list
sudo ./nextctl load perf.next
sudo ./nextctl trace start perf
# Run the workload here.
sudo ./nextctl trace stop perf
sudo ./nextctl map dump perf
```

Loading starts system-wide tracing immediately. Each `trace start` clears
that program's counters and opens a new sampling interval. To follow every
thread of an existing process, use `sudo ./nextctl trace start perf 123`
with its global PID. Child processes have their own PIDs.

You can read a running map, although different CPUs may be sampled at
slightly different times. `trace stop` waits for in-flight callbacks to
finish and freezes the counters. It leaves the program loaded. Operations
that began before the current interval are excluded.

`map dump` shows the total and each CPU with recorded data. Operations are
attributed to the CPU that completed them. Times are cumulative nanoseconds.
Overlapping waits can add up to more than the elapsed wall time.

| Counters | Meaning |
| --- | --- |
| `turn_count`, `turn_contended` | Turns released and the subset that had to queue for a ticket |
| `turn_wait_ns`, `turn_held_ns` | Time acquiring tickets and time holding the turn |
| `wait_count`, `wait_fast`, `wait_bitset` | Completed waits, fast completions and WAIT_BITSET calls |
| `wait_woken`, `wait_eagain`, `wait_timeout`, `wait_other` | Successful waits, changed values, timeouts and other errors |
| `wait_ns` | Time in the completing wait path, including sleep and rescheduling |
| `wake_count`, `wake_fast`, `wake_woken`, `wake_ns` | WAKE and WAKE_BITSET calls, fast completions, threads woken and time spent waking |

Divide `turn_contended` by `turn_count` to estimate the fraction of turns
that queued. Divide `turn_held_ns` by `turn_count` for mean hold time.
Skip both calculations if the count is zero. A blocking syscall can span
several turns. Futex retries count only on the path that finishes the
operation. Early argument errors, cancelled futures, REQUEUE and internal
kernel wakeups are excluded.

To measure tracing overhead, run `make -C next bench`. After three warmups
the guest alternates tracing on and off for seven rounds and reports median
nanoseconds per syscall. Each single-threaded sample alternates 50,000
stale WAIT calls that return EAGAIN with 50,000 WAKE calls that find no
waiters, then runs 20,000 `getuid` calls through the regular syscall path.

## Add a kernel tracepoint

Emit an instantaneous event directly in the kernel at the point of interest.
For example, [sys_sched_yield](../kernel/src/syscall/process.rs) uses one line.

```rust
crate::tracepoint!("sched_yield", pid = thread.execution.pid());
```

The macro declares the site and records it in a linker section. There is
no central event enum to edit. Optional `result = value` and `flags = bits`
arguments carry an `i64` and a `u32`. The macro skips argument evaluation
when no program is listening, so keep side effects out of these expressions.

For an operation with a separate start and finish, declare a reusable site
with `crate::tracepoint!(static WAIT_POINT = "futex_wait");`. Call
`WAIT_POINT.begin()` before the operation. A nonzero return is the starting
TSC value. Pass it to `WAIT_POINT.emit(pid, start, end, held, flags, result)`
after releasing any relevant locks. The kernel converts the elapsed and held
cycles to nanoseconds. See [Kernel Turn](../kernel/src/process/execution.rs)
for an example that dispatches after releasing the ticket.

Rebuild and boot the kernel to add a new site. `nextctl trace list` reads
`/proc/next_tracepoints` and lists each name once, even before the first
event fires. A subscription covers every site with that name. Functions
without instrumentation have no event to subscribe to.

## Subscribe with a Rust macro

The [activity example](examples/activity.rs) combines an exact event name
with a prefix. It uses one counter for all matching futex events.

```rust
#![no_std]
#![no_main]

use neoos_next::tracepoint;

tracepoint!(
    "activity",
    keys: ["yields", "futex_ops"],
    "sched_yield" => |_, map| map.add(0, 1),
    "futex_*" => |_, map| map.add(1, 1),
);
```

The kernel resolves selectors at load time. Dispatch uses a per-site bitmap
and a program-local handler index, so the event path performs no string
matching. Several programs can subscribe to the same site independently.

- Each program can specify up to 16 selectors. Use an exact name, a prefix
  with one trailing `*`, or `*` for all events. Selectors are case-sensitive
  and fit in 47 bytes. Event names accept ASCII letters, digits and `_ - . : /`.
- Each selector must match at least one site. A missing match returns
  `ENOENT`. Two selectors in one program matching the same site return
  `EINVAL`. The kernel validates every selector before activating any.
- Each CPU gets up to 16 saturating `u64` counters. Keys follow index order
  and must be unique. Use 1 to 23 ASCII letters, digits or underscores.
- Callbacks run concurrently on different CPUs, each with exclusive access
  to its own counters. Keep callbacks short and bounded. They must never
  block, allocate, reenter tracing, dereference user addresses or panic.

For a custom dispatcher, implement [TraceProgram](src/trace.rs), set
`EVENTS` and `KEYS`, and export it with `tracepoint!("name", Type);`.
`event.point` contains a single bit corresponding to the matching selector
in declaration order. Earlier v1 programs using the `POINTS` bitmask still
work with the original Kernel Turn and futex events.

## Build an independent Rust driver

Create a binary crate with `cargo new --bin clockdev`. Add the SDK to the
dependencies in its `Cargo.toml`, adjusting the path to your checkout.

```toml
[dependencies]
neoos-next = { path = "/home/neo/NeoOS/next" }
```

Save the following as `src/main.rs`. The read-only device samples the
monotonic clock on each read and returns nanoseconds as a little-endian
64-bit integer.

```rust
#![no_std]
#![no_main]

use neoos_next::{character_device, CharDevice, Extension, Host, Result};

struct Clock(Host);

impl Extension for Clock {
    fn start(host: Host) -> Result<Self> {
        Ok(Self(host))
    }
}

impl CharDevice for Clock {
    fn read(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        let bytes = self.0.monotonic_ns().to_le_bytes();
        let data = bytes.get(offset as usize..).unwrap_or_default();
        let n = data.len().min(dst.len());
        dst[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }
}

character_device!("clockdev", Clock);
```

From the new crate's directory, set `BIN` to the Cargo binary target name.

```sh
SDK=/home/neo/NeoOS/next
make -C "$SDK" driver MANIFEST="$PWD/Cargo.toml" BIN=clockdev
```

The build uses `x86_64-unknown-none`, position-independent code and
[next.ld](next.ld). Load `$SDK/build/clockdev.next` in NeoOS and run
`sudo od -An -tu8 /dev/clockdev`. The same build command works for an
independent trace program.

## Lifecycle and ABI

[`Extension::start`](src/lib.rs) receives a `Host` and returns state that
implements `Send + 'static`. If initialization returns an error, the kernel
reclaims the mapping and leaves the name available. The extension must
undo any external side effects itself.

Use [extension!](examples/boot_time.rs) for initialization alone or implement
`CharDevice` and use [character_device!](examples/echo.rs) for a device.
Each image has one export macro. The SDK generates the metadata, entry
point, ABI conversion and panic handler.

Device reads and writes run synchronously and are serialized per device.
Callbacks receive `&mut self`, an offset and a kernel buffer. Return the
number of bytes handled, or zero at EOF on reads. Unimplemented operations
return `Error::Unsupported`. Device callbacks must never block, reenter the
driver or panic.

| v1 interface | Limit |
| --- | --- |
| Loading | Effective `CAP_SYS_MODULE` in the initial user namespace, via `finit_module(fd, "", 0)` |
| Device or trace program | One root-owned `/dev/<name>` node with mode `0600` |
| Extension name | 1 to 31 ASCII characters, starting with a letter or digit, with `_`, `-` and `.` allowed thereafter |
| Capacity | 32 extensions, up to 64 KiB per image |
| Device or initialization state | Up to 4096 bytes, alignment at most 8 bytes, no writable globals or TLS |
| Device I/O | Up to 4096 bytes per callback, short reads and writes allowed |
| Host services | `monotonic_ns()` only. Bus enumeration, IRQs, DMA, asynchronous waits and block devices are unavailable |

The [shared ABI](src/abi.rs) uses a 64-byte little-endian header and a
versioned `repr(C)` request. Rust trait objects never cross the boundary.
The loader accepts only symbol-free `R_X86_64_RELATIVE` relocations within
the image. It applies them to a private copy before mapping executable code
and constants into supervisor-only, read-only pages. Mutable state lives in
a separate allocation.
