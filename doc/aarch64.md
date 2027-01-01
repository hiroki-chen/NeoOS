# AArch64 bring-up

The first target is QEMU's [Arm virt board](https://www.qemu.org/docs/master/system/arm/virt.html).
It boots the NeoOS kernel, mounts a read-only SFS volume and enters a static
[PID 1](../userspace/arm-init/main.rs) at EL0. The prompt runs a few built-in
commands. There is one CPU and one address space for user code. A 100 Hz
timer is the only interrupt source, and both UART and disk I/O use polling.
Scheduling, full Linux
compatibility, the x86 login environment, APFS and networking remain future work.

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
`--memory-gib` option changes the guest RAM. A successful boot includes
these lines, with the address depending on the user binary.

```text
NeoOS: SFS mounted read-only, starting /init
NeoOS: entering EL0 at 0x...
arm-init (PID 1)
Welcome to NeoOS on AArch64!
neoos>
```

Run `help`, `cat /motd`, `echo hello`, `uptime` or `selftest`.
Use `poweroff` for a PSCI shutdown or Ctrl+] then x to exit QEMU.

```sh
# Build the Image and user ELF without making a disk.
cargo kbuild --platform aarch64 --release
# Create a new volume, boot it, check the serial transcript and power off.
cargo x test-run --platform aarch64 --release --disk smoke.raw
# Boot the staged Image and the same volume again without rebuilding.
cargo x boot --platform aarch64 --disk smoke.raw
# Stop at reset with GDB listening on 127.0.0.1 port 1234.
cargo kdebug --platform aarch64 --release --disk smoke.raw
```

The test checks PID 1, console input, a second read of `/motd`, a clock
sample, invalid syscall buffers, an unknown syscall, `nanosleep`, timer
interrupts during user code and clean shutdown.
It fails after 90 seconds if the emulator hangs.

The page table builder also has host tests, including RAM above 1 TiB.

```sh
rustc --edition=2021 --test tools/arm_tables.rs -o arm-tables && ./arm-tables
```

### Output and disk lifetime

`--work-dir DIR` sets the parent of the platform directories. The default
outputs are `test/aarch64/Image`, `test/aarch64/init` and
`test/aarch64/disk.raw`. The raw SFS disk has 10 GiB of logical space.
Hosts without sparse file support can allocate the full 10 GiB.
The [host formatter](../tools/mksfs/main.rs) uses the same SFS implementation
as NeoOS and needs no loop device or privileged mount.

`run`, `debug` and `test-run` create a missing disk and reuse an existing
one. `--reuse-disk` requires an existing disk. The ARM `image` task refuses
to overwrite a file. Use a fresh name after changing PID 1, for example
`cargo krun --platform aarch64 --release --disk new-init.raw`. Rebuilding
the staged ELF leaves the copy inside an existing disk unchanged. Only
use trusted SFS images. QEMU attaches them read-only with file locking
disabled for hosts without compatible file locks. Keep them immutable
while a guest is running. The x86 disk and firmware are separate.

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
   physical address of RAM. TTBR0 only holds user mappings.
   The [virt platform](../kernel/src/platform/aarch64.rs) takes the PL011, the
   PSCI conduit and the VirtIO-MMIO register banks from the FDT as well and
   maps their registers on demand. The driver uses coherent DMA to the direct
   map without an IOMMU.
3. NeoOS opens [SFS](../kernel/src/fs/sfs/mod.rs) and reads the ELF64
   headers through a [shared parser](../kernel/src/elf/headers.rs).
   The ARM loader accepts a static AArch64 executable with disjoint pages
   and an executable entry. Its 2 MiB virtual window starts at 0x200000.
   It has a 128 KiB stack and an unmapped guard page. The kernel uses
   16 KiB pages and rejects writable executable segments.
4. ERET starts PID 1. SVC dispatches a small subset of AArch64 Linux
   calls for serial I/O, one read-only file at a time, monotonic time,
   `nanosleep`, getpid and exit. The kernel checks the entire user range and write
   permissions before copying data. Exiting PID 1 powers off the VM.

Interrupts are enabled in EL0 and while the kernel idles, and masked during
the rest of a syscall. The [dispatcher](../kernel/src/arch/aarch64/irq.rs)
talks to a `Controller` trait with an enable, claim and complete operation.
The [GICv3 driver](../kernel/src/platform/gic.rs) implements it for the virt
board. An Apple AIC driver can implement the same trait, including for the
timers that Apple cores deliver as FIQs.

## Apple Silicon

```sh
cargo kcheck --platform apple
cargo kbuild --platform apple --release
```

`test/apple/Image` shares the entry code, exception diagnostics, FDT reader
and console formatting. The [Apple platform](../kernel/src/platform/apple.rs)
expects a single boot CPU, the MMU off and a loader supplying the arm64
Image handoff with a Linux FDT. A loader such as
[m1n1](https://asahilinux.org/docs/sw/m1n1-user-guide/) is the intended
integration point. Native Apple device trees and iBoot arguments require
translation before entry.

Output goes to the boot framebuffer that m1n1 describes in the
`simple-framebuffer` node under `/chosen`. The console supports the
32-bit `x8r8g8b8` and `x2r10g10b10` formats, scales its font with the panel
width and wraps to the top of a full screen. If `/chosen/stdout-path` names
an initialized `apple,s5l-uart` with a directly addressable physical `reg`
range, the same text goes there as well. The kernel prints the banner,
memory, model and CPU ID registers, then waits. With neither console it
waits silently.

Apple cores implement `HCR_EL2.E2H` as read-as-one. The EL2 entry code
keeps the loader's value and selects the matching system register layout
before it drops to EL1.

The code contains no M5 Pro register addresses. M5 Pro hardware has not
been tested. The interrupt controller, timer, storage and a path to EL0 are
still missing there. The page tables and memory reservations need validation
on hardware.
