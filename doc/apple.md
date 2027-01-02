# Apple Silicon

The target is the 16-inch MacBook Pro with M5 Pro (J716s, T6050). The kernel
boots through [m1n1](https://asahilinux.org/docs/sw/m1n1-user-guide/), shows
its console on the built-in display, starts BusyBox from a RAM disk, checks
itself and offers a shell for the built-in keyboard. It can also start the
PCIe link of the wireless chip, but not use the chip yet. It has no driver for
the SSD or USB.

The shell and the keyboard work on this machine. Other models are untested.

## Build

```sh
cargo kbuild --platform apple --release
```

`test/apple` then holds everything m1n1 loads:

| File | Content |
|---|---|
| `Image` | The kernel. It shares the entry code, page tables and EL0 support with the [virt board](aarch64.md). |
| `neoos.dtb` | A [skeleton device tree](../xtask/src/dtb.rs). m1n1 adds the framebuffer, the RAM range and the RAM disk. |
| `initrd` | An SFS volume with `/init`, BusyBox and the [self-test](../userspace/arm-init/root/etc/selftest.sh). It has 6 MiB, or 40 MiB with the [Wi-Fi firmware](#wi-fi-firmware). |
| `initrd-min` | A 2 MiB volume with `/init` only. It runs the [architecture checks](../userspace/arm-init/checks.rs) instead. |

The command line in the device tree selects the self-test. Edit it there to
run something else first.

## Wi-Fi firmware

The N1 wireless chip starts without firmware, and only accepts a file that Apple
has signed. Run this once before the build:

```sh
cargo xtask firmware
```

It downloads two files, 12.6 MB in total, out of the public system image of macOS
27.3.1 and joins them in `test/apple/firmware/j716s-ftab.bin`. The next build puts
the result into `initrd`. The firmware does not have to match the installed macOS,
but the two files must come from the same version. This only works for the
16-inch MacBook Pro with M5 Pro, whose manifest it is. The firmware belongs to
Apple. Do not commit it or share an `initrd` that contains it.

## Build together with m1n1

Our [m1n1 fork](https://github.com/hiroki-chen/m1n1/tree/local-console-j716s)
shows a prompt for the built-in keyboard, so no second Mac is needed. This
command builds it next to the files above and joins both:

```sh
cargo m1n1
```

It clones the branch `local-console-j716s` into `test/apple/m1n1` and updates
the clone on each run. To build another copy of the fork as it is, add
`--m1n1 PATH` or set `M1N1_DIR`. On a Mac this needs `brew install llvm lld`,
on Linux `gcc-aarch64-linux-gnu`. The results are:

- `m1n1-neoos.bin`, the boot object to [install](#install-m1n1) in place of
  `m1n1.bin`. The fork limits it to 5046272 bytes (0x4D0000), because newer
  firmware was reported to refuse more. That only leaves room for the kernel
  and `initrd-min`.
- `Image`, `neoos.dtb` and `initrd`, to copy to a FAT32 volume with the name
  `NEOBOOT` on the built-in SSD. Only these change with NeoOS, and the boot
  object stays installed.

At the prompt, `neoos` starts the files of that volume, `neoos check` only reads
them, and `neoos builtin` starts the system in the boot object, which runs the
architecture checks and has no shell.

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

With our fork, type `neoos` at its prompt. Without it, connect the target to
the second Mac with a USB-C data cable. The m5pro-linux project uses the
target's port next to MagSafe. Power the target on with the power button held
and pick the second system. m1n1 shows its log and waits.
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
ok   awk
ok   removal
ok   read-only root
All self-tests passed
Welcome to NeoOS on AArch64!
neoos:~#
```

With `initrd-min` the last line is `AArch64 checks passed`. There is no shell
then, but the terminal still shows what you type. Hold the power button to turn
the Mac off.

In the shell, `poweroff` and `reboot` do that. After a restart the Mac starts
from its startup disk. Hold the power button if nothing happens within 15
seconds.

- If macOS reports that the custom kernel failed to boot, iBoot refused m1n1.
  Start the main system from the startup options.
- If m1n1's text stays on the display, the kernel stopped before it found
  the framebuffer.
- If the output stops after `ok   machine`, the timer FIQ probably does not
  arrive. The next check is the first one that sleeps.
- The log reports the keyboard twice, with `coprocessor online` and `ready`.
  Anything else that starts with `keyboard:` names the step that failed. If
  `looking for the coprocessor` is the last line, the register addresses in the
  device tree are wrong. Remove the `keyboard` node to boot without it.
- `echo up > /dev/n1` starts the wireless chip, once per boot and only as root.
  The command takes about a second, in which the keyboard does not react. The
  rest happens in the background and can take half a minute. `ifconfig -a` then
  lists `wlan0` with the MAC address of the Mac. `UP` means that the radio
  accepts commands. The interface cannot join a network yet. `dmesg | grep n1:`
  shows all steps:

  ```
  n1: found 106b:1900, the N1 waits for firmware
  n1: loading 30409 KiB of firmware
  n1: answer 0x1, stage 0x0
  n1: answer 0x1, stage 0x4
  n1: the firmware is loaded, starting the link again
  n1: PCIe link is Gen1 x1
  n1: found 106b:1902 (Wi-Fi) and 106b:1903 (Bluetooth)
  n1: the control firmware runs
  n1: the Wi-Fi firmware runs
  n1: wlan0 has the address 00-00-00-00-00-00
  n1: the radio is ready
  ```

  Without the [firmware](#wi-fi-firmware) the last line is
  `there is no /lib/firmware/...`. Any other line names the last step or the
  failure, with the register value in parentheses. Nothing touches the chip
  without this command. Turn the Mac off after a failure, because a restart can
  leave the port as it is.
- `the boot ROM refuses the firmware` means that the signature does not fit.
  `the boot ROM does not answer` usually means that the chip could not read the
  file, and the line before it may name the address that the DART stopped. The
  firmware is loaded at stage 4. The answer can be 0 again by then.
- `no N1 in the device tree` at the start means that `neoos.dtb` on the `NEOBOOT`
  volume is older than `Image`. Copy both.
- `no MAC address in the device tree` means that m1n1 did not find the address.
  `wlan0` then gets a random one.
- A panic names the exception registers. Photograph it before turning off.

- A line that starts with `power:` names the step of `poweroff` or `reboot` that
  failed. `no power control in the device tree` means that `neoos.dtb` on the
  `NEOBOOT` volume is older than `Image`. Copy both.

iBoot counts starts that fail, which includes those that end with a reset by the
watchdog. After several of them it can claim that macOS on the selected disk
needs to be reinstalled. Do not reinstall. Starting the main system normally
resets the counter. NeoOS also resets it whenever it starts, and logs
`iBoot counted 1 failed starts and 0 panics`, so only failures before that line
add up.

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
- The keyboard belongs to a coprocessor, the MTP, whose firmware iBoot loads.
  The [driver](../kernel/src/drivers/apple/mtp.rs) wakes it through a mailbox and
  polls its FIFO on every timer tick. It uses the US layout. Fn with the arrow
  keys and Delete gives Home, End, Page Up, Page Down and forward delete, and
  Option is Meta. The register addresses come from the J716s device tree of the
  m5pro-linux project. The trackpad is not enabled.
- Wi-Fi and Bluetooth are in the N1, behind port 0 of the first PCIe
  controller. The [driver](../kernel/src/drivers/apple/n1.rs) repeats what macOS
  does to start that port. It resets the chip through the SMC, the coprocessor
  that controls power lines, so that the boot ROM of the chip answers. Like
  macOS it does not write the parameters of the PHY, because iBoot has done
  so. The [loader](../kernel/src/drivers/apple/loader.rs) then tells the ROM where
  the firmware is, and the chip fetches it through the
  [DART](../kernel/src/drivers/apple/dart.rs), which only lets it see these pages.
  Afterwards the PCIe link must start again. The chip then has a function each
  for control, Wi-Fi and Bluetooth, and a
  [transport](../kernel/src/drivers/apple/ipc.rs) in shared memory starts their
  firmware. The [radio](../kernel/src/drivers/apple/radio.rs) gets its commands
  through that. Everything after the download has only run in a simulation so
  far. There is no scan and no connection yet.
- Registers of the Mac need the memory type Device-nGnRnE and those of a PCIe
  device Device-nGnRE. The wrong one raises an exception.
- The [driver](../kernel/src/drivers/apple/shutdown.rs) for `poweroff` and
  `reboot` asks the SMC to act. Before that it clears the boot stage in the
  scratch registers of the power chip, where iBoot looks for it, and sets or
  clears the flag that keeps the Mac off. If the SMC does not restart the Mac,
  the watchdog does, which iBoot counts as a failed start. The same registers
  hold the counters of failed starts. Linux uses the same steps on this model.
  NeoOS has only run them in a simulation so far.
- The kernel leaves the first 512 MiB of RAM alone, because coprocessors keep
  writing there, and uses at most 1 GiB behind that.
- The console supports the 32-bit `x8r8g8b8` and `x2r10g10b10` formats and
  ignores colors. It takes the resolution from the device tree and picks the
  largest font that leaves 50 rows and 80 columns. An initialized
  `apple,s5l-uart` named by `/chosen/stdout-path` receives the same text.
