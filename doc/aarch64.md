# AArch64

The ARM port runs the same kernel as x86-64: scheduler, processes, signals,
pipes, terminals, VFS and the Linux system calls. It boots on QEMU's
[Arm virt board](https://www.qemu.org/docs/master/system/arm/virt.html) and is
prepared for [Apple Silicon](apple.md). [PID 1](../userspace/arm-init/main.rs)
starts BusyBox `ash` on the console. The root filesystem is a read-only SFS
image, and `/tmp` is a writable tmpfs.

It uses one CPU. There is no network device and no APFS yet, and it cannot
load NeXT extensions.

## Build and run

Use Rustup with the repository's nightly, rust-src and llvm-tools-preview.
The build uses `aarch64-unknown-none-softfloat` and builds core and alloc
from source so the kernel can relocate itself. On Debian/Ubuntu the only
additional emulator package is `qemu-system-arm`. On macOS use Homebrew's
`qemu`. Run these commands from the repository root.

```sh
cargo x setup --platform aarch64 --check
# Install the emulator if the previous command reports it missing.
cargo x setup --platform aarch64
cargo kcheck --platform aarch64
cargo krun --platform aarch64 --release
```

QEMU runs a single Neoverse N1 with TCG and 512 MiB by default. The kernel
needs a CPU with 16 KiB pages, which rules out Cortex-A72. On an Apple
Silicon Mac, add `--hvf` to run on the host CPU instead. The
`--memory-gib` option changes the guest RAM. A successful boot ends in a
shell:

```text
Welcome to NeoOS on AArch64!
neoos:~#
```

The image contains Alpine's static BusyBox with all its applets. The build
downloads the package once and checks it against
[alpine-aarch64.lock](../xtask/alpine-aarch64.lock). Use `poweroff` or `reboot`
to leave, or Ctrl+] then x to stop QEMU.

```sh
# Build the Image and the root files without making a disk.
cargo kbuild --platform aarch64 --release
# Create a new volume, boot it, type a shell session and power off.
cargo x test-run --platform aarch64 --release --disk smoke.raw
# Boot the staged Image and the same volume again without rebuilding.
cargo x boot --platform aarch64 --disk smoke.raw
# Stop at reset with GDB listening on 127.0.0.1 port 1234.
cargo kdebug --platform aarch64 --release --disk smoke.raw
```

The test types into the console: a command, Ctrl+C, Ctrl+Z, `fg`, end of file
and logout. Then it runs
[selftest.sh](../userspace/arm-init/root/etc/selftest.sh), which covers
pipelines, background jobs, signals, many short processes, FIFOs, links and
files in `/tmp`. The script starts `/init` as a normal program, which runs the
[architecture checks](../userspace/arm-init/checks.rs): bad user pointers,
traps, generated code, and registers across signals and context switches. The
test fails after five minutes if the guest hangs.

A script can also run without any input. PID 1 starts the one that the kernel
command line names before the first shell, for example
`-append /etc/selftest.sh`.

The page table builder also has host tests, including RAM above 1 TiB. So do
the drivers for Apple Silicon.

```sh
rustc --edition=2021 --test tools/arm_tables.rs -o arm-tables && ./arm-tables
rustc --edition=2021 --test tools/mtp.rs -o mtp-test && ./mtp-test
rustc --edition=2021 --test tools/n1.rs -o n1-test && ./n1-test
rustc --edition=2021 --test tools/shutdown.rs -o shutdown-test && ./shutdown-test
```

### Output and disk lifetime

`--work-dir DIR` sets the parent of the platform directories. The default
outputs are `test/aarch64/Image`, `test/aarch64/init` and
`test/aarch64/disk.raw`, a 64 MiB SFS volume made from `test/aarch64/root`.
The [host formatter](../tools/mksfs/main.rs) uses the same SFS implementation
as NeoOS and needs no loop device or privileged mount.

`run`, `debug` and `test-run` create a missing disk and reuse an existing
one. `--reuse-disk` requires an existing disk. The ARM `image` task refuses
to overwrite a file. Use a fresh name after changing PID 1 or the files, for example
`cargo krun --platform aarch64 --release --disk new-init.raw`. Rebuilding
the staged files leaves the copies inside an existing disk unchanged. Only
use trusted SFS images. QEMU attaches them read-only with file locking
disabled for hosts without compatible file locks. Keep them immutable
while a guest is running. The x86 disk and firmware are separate.

## Architecture layer

[hal.rs](../kernel/src/hal.rs) lists what an architecture provides: the traits
for the user context and the page tables, and the modules `abi`, `cpu`,
`interrupt`, `mm`, `power`, `signal` and `debug`. `arch/x86_64` and
`arch/aarch64` implement it. Only a few shared files still check the target,
mostly for programs and drivers that exist on one side only.
[platform](../kernel/src/platform/mod.rs) separates the ARM boards below that.

Programs use the AArch64 system call numbers.
[abi.rs](../kernel/src/arch/aarch64/abi.rs) translates them for the shared
dispatcher at compile time, along with the `stat` layout and the `open` flags
that differ. Seccomp filters see the native numbers.

## Boot path

1. Rust LLD produces a position-independent kernel. LLVM objcopy emits an
   uncompressed [arm64 Image](https://docs.kernel.org/arch/arm64/booting.html).
   QEMU loads it at RAM base + 0x80000 and passes the FDT address in x0.
   [boot.S](../kernel/src/arch/aarch64/boot.S) accepts EL1 or EL2 and selects
   EL1h. It applies the relocations for the load address, calls
   [arm_early](../kernel/src/arch/aarch64/mm.rs) to build the page tables and
   turns on the MMU. It then relocates the image a second time for its high
   address, clears BSS and continues there.
2. The kernel uses 16 KiB pages and 47-bit addresses. TTBR1 maps physical
   address P at 0xffff800000000000 + P, including the image. Text is read-only
   and executable, other pages are never executable. The FDT supplies the RAM
   ranges, and `no-map` reservations stay unmapped. Nothing depends on the
   physical address of RAM. TTBR0 holds the
   [page tables of the process](../kernel/src/arch/aarch64/mm/paging.rs).
   They share ASID 0, so switching processes flushes their translations.
3. [arm_start](../kernel/src/arch/aarch64/boot.rs) sets up the heap, the log,
   the frame allocator and the board. The
   [virt platform](../kernel/src/platform/virt.rs) takes the PL011, the PL031
   clock, the GICv3, the PSCI conduit and the VirtIO-MMIO register banks from
   the FDT. The disk driver polls and keeps up to 8 MiB of what it read.
4. The shared ELF loader starts `/init` from the root filesystem. Static and
   static PIE programs work. Dynamic ones are untested.

User code runs with interrupts enabled. The kernel keeps them masked after
the first entry to EL0, except while it idles. The
[vectors](../kernel/src/arch/aarch64/interrupt/trap.S) save the general
registers on a trap. The kernel itself is built without floating point, so the
SIMD registers only change hands between threads and around signal handlers.
Handlers return through an address that is never mapped: the kernel treats an
instruction fault there as `rt_sigreturn`.

The [interrupt code](../kernel/src/arch/aarch64/interrupt/controller.rs)
talks to a `Controller` trait with an enable, claim and complete operation.
The [GICv3 driver](../kernel/src/platform/gic.rs) implements it for the virt
board. Apple cores deliver their timers as FIQs, which the
[Apple platform](../kernel/src/platform/apple.rs) handles through the same
trait. A guard page below the kernel stack turns an overflow into a panic with
a stack trace on a separate stack.

## Apple Silicon

The same kernel boots on Apple hardware through m1n1. See [apple.md](apple.md).
