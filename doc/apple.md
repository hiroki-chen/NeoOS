# Apple Silicon

The target is the 16-inch MacBook Pro with M5 Pro (J716s, T6050). The kernel
boots through [m1n1](https://asahilinux.org/docs/sw/m1n1-user-guide/), shows
its console on the built-in display, runs `/init` from a RAM disk at EL0 and
checks itself. It has no driver for the SSD, the keyboard or USB.

This has run under an emulated m1n1 handoff in QEMU only. Bare metal is
untested.

## Build

```sh
cargo kbuild --platform apple --release
```

`test/apple` then holds everything m1n1 loads:

| File | Content |
|---|---|
| `Image` | The kernel. It shares the entry code, page tables and EL0 support with the [virt board](aarch64.md). |
| `neoos.dtb` | A [skeleton device tree](../xtask/src/dtb.rs). m1n1 adds the framebuffer, the RAM range and the RAM disk. |
| `initrd` | A 4 MiB SFS volume with `/init` and `/motd`. |

## Install m1n1

m1n1 replaces the kernel of a second macOS installation on the target. This
follows the [Asahi instructions](https://asahilinux.org/docs/sw/m1n1-hypervisor/)
and needs no partitioning. Security settings belong to one system each, so the
main system keeps its own. The second system no longer starts macOS until it
is [restored](#restore-the-second-system). Its files stay.

Back up the Mac first. Keep a second Mac at hand, which can also revive the
target in DFU mode.

m1n1 runs on the firmware of the second system. Its T6050 support was first
tested with macOS 26.2 and 27.0 betas. Before macOS 27.3 the firmware starts
only one core, which is all the kernel uses.

1. Build m1n1 on a Mac. T6050 needs patches from the
   [m5pro-linux](https://github.com/rolotrealanis98/m5pro-linux) project.
   Patch 14 shrinks the image to 4 MiB. Newer firmware was
   [reported](https://github.com/rolotrealanis98/m5pro-linux/blob/main/docs/community-2026-11-05.md)
   to reject the larger unpatched one. The compiler flags are the project's
   workaround for Homebrew's Clang.

   ```sh
   brew install llvm lld make imagemagick
   rustup target add aarch64-unknown-none-softfloat
   git clone https://github.com/rolotrealanis98/m5pro-linux.git
   git clone --recursive https://github.com/AsahiLinux/m1n1.git
   cd m1n1
   git checkout -b t6050 7cde7d1a
   git am ../m5pro-linux/patches/m1n1/000*.patch ../m5pro-linux/patches/m1n1/001[0-4]*.patch
   gmake EXTRA_CFLAGS="-Wstack-usage=2048 -march=armv8.4-a"
   stat -f %z build/m1n1.bin    # expect 4194304
   ```

   The size must be a multiple of 16 KiB in any case.

2. On the target, copy `build/m1n1.bin` to `Users/Shared` on the data volume
   of the second system. Note that system's volume group UUID from
   `diskutil apfs listVolumeGroups`.
3. Select the second system in System Settings > General > Startup Disk. The
   recovery environment has to belong to the system that is changed.
4. Shut down. Hold the power button until the startup options appear, then
   choose Options and open Utilities > Terminal.
5. The first command below must report the one true recoveryOS and that it is
   paired with the UUID. Otherwise stop and repeat step 3. The other commands
   lower the security of this system only and install m1n1. Unlock the data
   volume in Disk Utility if it is not in `/Volumes`.

   ```sh
   bputil -d -v UUID
   bputil -nc -v UUID
   kmutil configure-boot -c "/Volumes/SECOND - Data/Users/Shared/m1n1.bin" \
     --raw --entry-point 2048 --lowest-virtual-address 0 -v "/Volumes/SECOND"
   ```

6. Restart, hold the power button and start the main system. Make it the
   startup disk again. From now on the Mac starts macOS as usual, and m1n1
   only when the second system is picked in the startup options.

## Boot

Connect the target to the second Mac with a USB-C data cable. The m5pro-linux
project uses the target's port next to MagSafe. Power the target on with the
power button held and pick the second system. m1n1 shows its log and waits.
On the second Mac, use the same m1n1 tree:

```sh
cd m1n1/proxyclient
python3 -m venv ../.venv && ../.venv/bin/pip install pyserial construct
ls /dev/cu.usbmodem*    # the name that ends in 1 is the proxy
export M1N1DEVICE=/dev/cu.usbmodem...1
N=/path/to/NeoOS/test/apple
PYTHONPATH=. ../.venv/bin/python tools/linux.py --compression none $N/Image $N/neoos.dtb $N/initrd
```

The display should end with these lines. The numbers vary.

```text
NeoOS: entering EL0 at 0x...
arm-init (PID 1)
Welcome to NeoOS on AArch64!
neoos> no input, running selftest
0.287 s
EL0 syscall checks passed
EL0 timer checks passed
init exited with status 0
NeoOS: 11 timer ticks, 6 from EL0
NeoOS: finished, hold the power button to turn off
```

- If macOS reports that the custom kernel failed to boot, iBoot refused m1n1.
  Start the main system from the startup options.
- If m1n1's text stays on the display, the kernel stopped before it found
  the framebuffer.
- Zero timer ticks mean that the timer FIQ does not arrive. The other checks
  do not depend on it.
- A panic names the exception registers. Photograph it before turning off.

iBoot counts starts that never reach macOS. After several of them it can claim
that macOS on the selected disk needs to be reinstalled. Do not reinstall.
Starting the main system normally resets the counter.

## Restore the second system

Make the second system the startup disk, enter its recovery as above and run
`bputil -f -v UUID`. Full security drops the custom boot object, and the
system starts macOS again.

## Hardware notes

- `HCR_EL2.E2H` reads as one. The EL2 entry code keeps it and selects the
  matching register layout before it drops to EL1. It also clears the trap
  controls, which have no defined reset value.
- Timers reach each core as FIQs outside the interrupt controller. The
  [platform](../kernel/src/platform/apple.rs) identifies them by the timer
  registers. T6050 locks `VM_TMR_FIQ_ENA_EL2` with both EL1 timers enabled,
  and writing it is undefined, so the entry code only writes it if an enable
  is missing.
- Cores from M4 on lose register state in WFI. The kernel polls instead.
- IRQs stay masked until there is a driver for the AIC.
- The console supports the 32-bit `x8r8g8b8` and `x2r10g10b10` formats, scales
  its font with the panel width and wraps to the top of a full screen. An
  initialized `apple,s5l-uart` named by `/chosen/stdout-path` receives the
  same text.
