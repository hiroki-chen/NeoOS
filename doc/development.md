# Developing NeoOS

Start with the [quick start](../README.md#boot-in-qemu). Run host commands
from the repository root. `cargo x` is an alias for `cargo xtask`.

## Build and boot

The [toolchain file](../rust-toolchain.toml) pins the compiler and targets.
Building the loader and kernel requires rustup, a native compiler and linker
and NASM. Cargo builds the embedded Rust programs as binary dependencies
for `x86_64-unknown-none`. Run `cargo test -p neoos-userspace --bin auth`
to test account handling on the host. Creating a disk image also requires
an x86-64 musl C compiler for the samples, BusyBox and filesystem tools. Use
`cargo x setup --dry-run` to inspect the planned install commands. On macOS,
setup uses Homebrew and image creation uses `hdiutil`. Apple Silicon is
untested.

| Task | Command |
| --- | --- |
| Stage the UEFI loader, kernel and boot configuration | `cargo kbuild --release` |
| Stage programs with a local static x86-64 BusyBox | `BUSYBOX=/path/to/busybox cargo x samples` |
| Require an existing disk | `cargo krun --release --reuse-disk` |
| Use a separate work directory | `cargo krun --release --work-dir /tmp/neoos-dev` |
| Run without KVM or networking | `cargo krun --release --tcg --no-net` |
| Build the loader with a minimal assembly payload | `cargo x test-run` |
| Check dependencies for an SFS image | `cargo x setup --fs sfs --check` |
| Boot SFS on a separate disk | `cargo krun --release --fs sfs --disk sfs.img` |

Set `UEFI` to override the firmware path. `MUSL_CC` and `MUSL_LIBC` select
the musl compiler and Linux loader. Append `--dry-run` to inspect a command.
The Makefile targets and `python3 x.py` delegate to xtask.

**Back up the stopped VM's QCOW2 disk before replacing it.** The default
work directory is `test`. A normal run refreshes the boot files in
`esp/efi/boot` and keeps the selected disk. `cargo x image` replaces that
disk, including its guest files. `disk.img.backup` is the original raw
image. Use a new disk name to pick up updated sample programs and
[Alpine tools](alpine.md), including Bash.

## Boot entropy

The loader requests 32 bytes from the UEFI RNG protocol. The QEMU command
includes `virtio-rng-pci` even without networking. If the firmware source
is unavailable or returns a repeated word, the kernel tries RDSEED and
then RDRAND with bounded retries. Without a usable seed, boot stops before
networking and init. Check COM1 for the error and `kernel.log` for the
selected source. Use a fresh boot when cloning a VM, since a live memory
snapshot also copies the generator state.

The kernel uses RustCrypto ChaCha20Rng for `getrandom(2)`, the read-only
`/dev/random` and `/dev/urandom` devices, ELF `AT_RANDOM` and the network
interface seed. The generator gets its entropy at boot and replaces its
master key on each request. Applications should handle short reads from
`getrandom` for requests larger than 32 KiB.

## Init and the console

The default `boot.cfg` starts `/init` as PID 1. The kernel build embeds this
small Rust userspace program so existing disks can boot it without an image
rebuild. To boot a different executable from disk, set `first_proc` and
`args` in `boot.cfg`.

On each boot, init installs any missing BusyBox applets on uninitialized
images and runs `/etc/init.d/rcS` with BusyBox ash if the file exists. The
script runs once as root, before login. Put long-running
services in the background or the console will wait for them to exit.
Older disks may need `mkdir -p /etc/init.d` before creating the script.

On new images, interactive logins and `sudo -s` use `/bin/bash`. BusyBox
provides `/bin/sh` for scripts and `/bin/ash` for older disks without Bash.
If Bash becomes available, init upgrades the original root and neo shell
entries once and preserves custom shells.

* `exit` or Ctrl+D in the top-level shell logs out. Init restores terminal
  settings, restarts the login prompt and reaps orphaned processes.
* Use `poweroff` or `halt` for a clean QEMU shutdown and `reboot` to restart
  the guest. These BusyBox commands signal PID 1, which asks the kernel to
  stop other processes and sync the filesystems before the power transition.
  The power controls target QEMU PC and Q35. Ctrl+] then x exits QEMU
  directly and skips guest shutdown.

## Users and groups

The console requires a username and password at every boot. On a new disk
or a stock older image without a password database, the first person at the
console sets the root password. Keep the console private during this step.
Enter the password twice, then enter `root` at `NeoOS login:` and sign in
with the new password. Password entry is hidden. An existing shadow file
disables first-time setup, including when accounts are locked. Keep at least
one working administrator account.

The default unprivileged user `neo` has UID 1000, primary group `neo` (GID
1000), supplementary group `users` (GID 100) and a private home at
`/home/neo`. Root can use `su - neo` without assigning a password. To log in
as `neo` directly, set a password first.

### Enable sudo and su

Boot the updated kernel with `cargo krun --release --reuse-disk` to keep
your files. Init installs `/bin/sudo`, `/bin/su` and `/bin/passwd` if absent,
linked directly to BusyBox or matching the previous stock launcher. It leaves
custom programs alone and creates
an empty `sudo` group if needed. Use `su` directly. The old `busybox su`
applet still requires a set-user-ID BusyBox.

From the guest root shell, set a password for `neo`, grant full root
command access and log out.

```sh
passwd neo
addgroup neo sudo
exit
```

Log in as `neo`. Run `sudo whoami` and enter **neo's password**. It should
print `root`. The next `whoami` should print `neo`. Run `su root` with
**root's password** and type `exit` to return. `su - USER` starts a login
shell in the target home directory. Root can switch accounts without a password.

* `sudo COMMAND` and `sudo -s` check the caller's current membership in
  `/etc/group` and prompt on the controlling terminal each time. `sudo -n`
  fails if authentication is needed. There is no sudoers file or cache.
* As root, run `delgroup neo sudo` to revoke future sudo access. Use
  `passwd -l neo` to discard the password hash and lock password access.
  Only root can set passwords. The mode-0600 `/etc/shadow` file stores
  SHA-512-crypt hashes with fresh random salts. The Rust helper accepts
  existing musl hashes. It reads up to 256 KiB per account file.
* The kernel ignores set-user-ID and set-group-ID bits on disk. Only
  the embedded, immutable `/sys/neoos/sudo` program starts with effective
  UID 0 and the caller's real UID. Copying it to disk grants no privileges.
  Commands run with a fixed environment and only the standard descriptors.

### SSH with Dropbear

Place the compiled x86-64 musl executables `dropbear` and `dropbearkey`
in `build/dropbear/`, or set `NEOOS_DROPBEAR_DIR` to the directory containing
them. The image builder also copies `dbclient` and `scp` if present. Start a
new disk with a loopback port forward on the Linux host.

```sh
cargo krun --release --disk ssh.img --forward 2222:22
```

Set the root password at the guest console, log in as root, and run
`passwd neo`. Connect from a second host terminal with
`ssh -p 2222 neo@127.0.0.1`. SSH access does not require membership in
the sudo group. The startup script disables remote root login and SSH
port forwarding. QEMU only forwards the selected host port on localhost.

The image installs [the startup script](../userspace/init/dropbear.sh)
as `/etc/init.d/rcS`. It generates a per-disk Ed25519 host key on first
boot and logs the server to `/var/log/dropbear.log`. Key and log creation
use a private umask of `077`. SSH sessions inherit init's normal umask
of `022`, so new installation directories are searchable by other users.
Reuse the same disk and port on subsequent boots. On older disks, init
runs the corrected script in memory if `rcS` exactly matches the original
Dropbear script. It leaves the file on disk and customized scripts intact.
Existing file and directory permissions remain unchanged.

### Shared directories

Run these commands as root to create a shared directory. Each `su` starts
a fresh session with the group list from `/etc/group`. Existing processes
keep their current group list.

```sh
addgroup dev
addgroup neo dev
mkdir /home/shared
chgrp dev /home/shared
chmod 2770 /home/shared
su - neo -c 'id; umask 002; echo hello > /home/shared/message'
ls -l /home/shared/message
```

Files created in this directory inherit group `dev`. Use
`adduser -D -s /bin/bash guest` to create another local account. Run
account management commands one at a time because advisory record locks
are not implemented.

To upgrade an existing disk, run `cargo krun --release --reuse-disk`.
On first boot, init upgrades the original account templates and prepares
the home directories and sticky `/tmp`. It preserves customized account
databases apart from adding the sudo group. On a customized disk, create
the desired accounts yourself. Existing images keep their sample binaries.
Use a fresh image to get the new `/bin/credentials_test` program.

## TinyCC

On x86-64 Debian or Ubuntu, install `musl-tools`, `musl-dev`, `make`,
`binutils`, `curl` and `bzip2`. Run the build manually from the repository
root. Use a new disk name to include the compiler on first boot.

```sh
tools/build-tcc.sh
cargo krun --release --disk tcc.img
```

The script verifies the SHA-256 of the [Debian TinyCC source archive](https://deb.debian.org/debian/pool/main/t/tcc/tcc_0.9.27+git20200814.62c30a4a.orig.tar.bz2),
builds a static x86-64 compiler with `musl-gcc`, and checks a static hello
program before publishing `build/tcc/root`. Set `TCC_TARBALL` to a local copy
of that archive for an offline build. To keep multiple builds, export
`NEOOS_TCC_DIR` with a fresh directory path before running both commands.
The image builder copies the prepared installation when present.

In a guest shell, compile the supplied example or rebuild the compiler from
its source as an ordinary user. Each command writes to the current directory.

```sh
tcc -static -o hello /usr/src/tcc/examples/ex1.c
./hello
tcc -static -o tcc2 -I/usr/src/tcc -DONE_SOURCE=1 -DTCC_MUSL -DTCC_TARGET_X86_64 /usr/src/tcc/tcc.c
./tcc2 -static -o hello2 /usr/src/tcc/examples/ex1.c
./hello2
```

For a parallel build from the same source tree, run these commands in
your home directory.

```sh
mkdir tcc-obj && cd tcc-obj
/usr/src/tcc/configure --cc=tcc --prefix=/usr --config-musl \
    --extra-ldflags=-static '--sysincludepaths={B}/include:{B}/../../include' \
    '--libpaths={B}/..' '--crtprefix={B}/..'
make -j"$(nproc)" tcc
./tcc -static -o hello /usr/src/tcc/examples/ex1.c && ./hello
```

GNU Make uses named FIFOs under `/tmp` for its jobserver. The FIFO name and
permissions persist on disk, while buffered data lasts until the last close.
NeoOS supports musl's `posix_spawn` clone flags by suspending the caller
until the child exits or executes a new image. A single-threaded caller
lends its address space to the child until then. Keep code between
`vfork` and `execve` or `_exit` minimal, as writes affect the parent.
Multithreaded callers and ordinary `fork` use a private copy.
After a successful exec the scheduler can place the independent child
on an idle CPU. Threads sharing an address space stay on the same CPU.

### Install on an existing disk

For a running [Dropbear guest](#ssh-with-dropbear) with `scp` installed and
host port 2222 forwarded to SSH, transfer the package from the host.

```sh
scp -O -P 2222 build/tcc/root.tar.gz neo@127.0.0.1:/home/neo/neoos-tcc.tar.gz
```

As an authorized sudo user in the guest, extract your trusted build into
`/usr`. The `-m` flag skips restoring archive timestamps. Root can also run
the same command without `sudo` at the guest console.

```sh
sudo tar -xzmf /home/neo/neoos-tcc.tar.gz -C /
tcc -v
```

## Bootstrap GCC and G++ 9.5.0 inside NeoOS

Start with working GCC and G++ 4.7.4 in `/usr/local/bin`, musl development
files in `/usr`, and static GMP, MPFR and MPC under `~/gcc-bootstrap/deps`.
From the host, run the [bootstrap script](../tools/build-gcc95.sh) as the
ordinary guest user.

```sh
ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-gcc95.sh
```

The script runs up to 36 parallel jobs. Set `JOBS` in the remote command
(`'JOBS=8 bash -s'`) to reduce memory use. After an interruption, repeat
the command to reuse the sources and build directory. Logs are in
`~/gcc-bootstrap/obj-gcc95/build` in the guest.

The first compiler builds GCC 9.5.0. GCC then rebuilds itself twice at
`-O2` and compares the second and third stages. The script installs the
static, single-threaded toolchain under `~/gcc-bootstrap/gcc95` and runs
C11 and C++17 smoke tests. To use it in the current NeoOS shell while
keeping the system compiler installed, run

```sh
export PATH="$HOME/gcc-bootstrap/gcc95/bin:$PATH"
gcc -dumpfullversion
g++ -dumpfullversion
```

### Rebuild GCC 9.5.0 with LTO and POSIX threads

Wait for both smoke tests above to pass. Keep the extracted sources, the
first GCC 9.5.0 installation and its arithmetic libraries. From the host, run

```sh
ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-gcc95-lto.sh
```

The [script](../tools/build-gcc95-lto.sh) uses the first GCC 9.5.0 to build
a compiler with POSIX threads and LTO. Stages 2 and 3 rebuild GCC itself
with `-O2` and LTO. GNU Make compares the stage objects before installation.
Up to 36 build jobs can run, and each LTO link uses up to eight workers.
For a smaller guest use `'JOBS=8 LTO_JOBS=2 bash -s'` in the SSH command.
To follow the build in a second guest shell, run

```sh
tail -f ~/gcc-bootstrap/obj-gcc95-lto/build/bootstrap.log
```

The final tests run a POSIX thread and link a C++17 `std::thread` program
against a static archive containing a C object with only LTO intermediate
code. To use the new toolchain in the guest, run

```sh
export PATH="$HOME/gcc-bootstrap/gcc95-lto/bin:$PATH"
gcc -v
g++ -std=c++17 -O2 -pthread -flto=2 main.cc -o main
```

## Pseudoterminals and local IPC

Opening `/dev/ptmx` allocates a locked slave under `/dev/pts`. Use musl
`openpty` or `forkpty` to open the pair. Each pair has separate termios,
window size, input and output queues. A session created by `setsid` starts
without a controlling terminal. The session leader can acquire a free
slave with `TIOCSCTTY`. Opening `/dev/tty` follows the caller's controlling
terminal. The last master close removes the node and queues a hangup for
its foreground process group.

`select`, `pselect6` and `ppoll` share descriptor readiness with `poll`.
`socketpair(AF_UNIX, ...)` supports unnamed stream, datagram and sequenced
packet pairs. Pathname sockets and descriptor passing are unsupported.

`eventfd` and `eventfd2` support nonblocking counters and semaphore mode.
The Git HTTPS helper uses a counter to wake libcurl. Git also uses musl
threads while receiving a pack. NeoOS implements the shared-process
`clone` flags used by musl, per-thread TLS, and process-local `FUTEX_WAIT`
and `FUTEX_WAKE`. An `execve` with live sibling threads returns `EBUSY`.

## Process time

`wait4`, `getrusage`, `times` and the CPU clocks use the calibrated x86
timestamp counter. Only time spent running a task contributes to its CPU
time. The kernel accounts for reaped descendants once. The process and
thread CPU clocks both report process-wide totals, including sibling threads. Resource
counters other than CPU time are returned as zero.

`alarm`, `getitimer` and `setitimer` share one `ITIMER_REAL` timer per process.
The scheduler delivers `SIGALRM` on expiry and coalesces missed periods.
The virtual and profiling interval timers are unsupported.

## Mapped file writeback

Call `msync` before unmapping a modified `MAP_SHARED` file range. The
start address must be page aligned. NeoOS rounds the length up to a page
and writes only resident dirty pages, stopping at the end of the file.
Closing the descriptor leaves the mapping usable. `MAP_PRIVATE` changes
stay private.

`MS_SYNC` waits for the file's data sync. `MS_ASYNC` and zero flags submit
the changes to the filesystem without requesting a storage barrier. The
filesystem may still block while accepting writes. `MS_INVALIDATE` drops
clean shared pages at overlapping offsets in the caller's address space
so the next access reads the file again. Other processes have independent
page copies. NeoOS does not yet maintain a coherent system-wide page cache
or perform implicit writeback on unmap or exit.

## Process resource limits

`getrlimit`, `setrlimit` and `prlimit64` share 16 soft/hard pairs per
process. Threads share the table, fork copies it, and exec preserves it.
Use `ulimit -a` and `ulimit -Ha` to inspect the two sets of values.

`RLIMIT_NOFILE` starts at 1024 soft and 4096 hard. The kernel checks the
soft limit when allocating descriptors, including pipes, socket pairs and
duplicates. Lowering it leaves existing descriptors usable. Only root can
raise a hard limit, and the system ceiling for descriptors is 4096.
`RLIMIT_STACK` reports the initial 4 MiB stack reservation. The remaining
resources default to unlimited. Changes to limits other than
`RLIMIT_NOFILE` are recorded and inherited but do not change allocations
or trigger signals.

## Read-copy-update

Use `crate::sync::RcuLock<T>` for small tables that change infrequently.
Each `read()` guard pins a snapshot. A handler can nest reads without
allocating, disabling interrupts or taking the writer lock. Keep the guard
short and drop it before sleeping, awaiting a future or waiting on a writer.

In boot or task context, `replace(value)` publishes a complete replacement.
Use `update(|current| ...)` when concurrent writers must preserve one
another's changes. The closure runs under the writer lock and returns the
new value. Keep it nonblocking and avoid recursive updates.

Each write attempts to reclaim retired snapshots. A long-lived reader
can delay reclamation until a later write or an explicit `try_collect()`.
Call `synchronize()` in task context to wait for pre-existing readers of
that lock. Release any lock or resource those readers need first.

The IRQ manager publishes the handler table before unmasking the line.
Dispatch holds one guard across both device-specific and fallback handlers.
Removal waits for in-flight handlers, so a handler must defer its own
removal to task context.

The network driver list uses the same publication scheme. A poll sees a
consistent set of devices. A thread pins its address-space binding just
long enough to clone the handle. A successful vfork child exec replaces
the borrowed binding and releases the old one before waking the parent.
The memory manager still serializes page-table changes. The scheduler
publishes its per-CPU queue array once at boot and only locks the selected
queue.

## Networking

Linux defaults to QEMU user networking. The guest uses `192.168.179.233`
and the host gateway is `192.168.179.1`. QEMU forwards DNS queries through
`192.168.179.3`. New Linux user-network images use this resolver by default.
On existing disks, init creates `/etc/resolv.conf` only when missing. If the
file already exists, check its contents before changing it. TAP users should
configure a resolver reachable from their own network.

When the guest needs the MAC address of either the QEMU resolver or the
gateway, it sends ARP requests for both. This keeps the first packet after
a DNS lookup from waiting for smoltcp's one-second ARP rate limit. The guest
learns both MAC addresses from replies. TAP runs skip the extra request.

The e1000e driver lends up to 64 completed RX descriptors per poll to
smoltcp. It returns consumed pages to the NIC together after the poll.
Active TCP connections reserve 128 KiB for incoming data and each pending
listener keeps 64 KiB. Linux KVM user networking batches outgoing guest
packets for 200 microseconds. TAP and TCG runs skip this filter.

To measure local downloads with Linux user networking, serve a file from
a dedicated host directory with `python3 -m http.server 8080 --bind 127.0.0.1`.
Use the same URL in both guest runs, first with
`wget -O /dev/null http://192.168.179.1:8080/file` and then with
`wget -O /tmp/file http://192.168.179.1:8080/file`. Time the downloads
separately from `fsync /tmp/file` and compare `sha256sum` on both machines.
Check the error and drop counters in `/proc/net/dev` before and after.

To check the guest interface, DNS, and outbound HTTP, boot with
`cargo krun --release` and run these commands in the guest.

```sh
ifconfig
cat /etc/resolv.conf
nslookup example.com
wget -O /dev/null http://example.com/
cat /proc/net/dev
```

Run `ping -c 3 192.168.179.1` as `neo` to test the gateway. Ordinary users
can send IPv4 echo requests and receive matching replies. Other raw sockets
require root. External ping also depends on the host allowing QEMU to open
ICMP echo sockets. Guest sudo cannot change host permissions.

[QEMU user networking](https://www.qemu.org/docs/master/system/devices/net.html)
proxies ICMP. In our tests the virtual NIC received replies with TTL 255
even when the host saw a different TTL. Use the host or a routed TAP network
for hop counts. On Linux with KVM, xtask batches guest traffic to the user
network backend every 0.2 ms to keep TCP acknowledgements moving and
to poll new ICMP sockets promptly. TAP, offline and software emulation
runs skip the filter.

The guest supports IPv4. The read-only interface queries report the current
address, mask, hardware address, link status and traffic counters. With
`--no-net`, `/proc/net/dev` contains only the two header lines.

TCP allocates a 32 KiB send buffer per socket. With 64 KiB of receive
space per preallocated listen slot, the 64-slot backlog limit allows up
to 6 MiB of buffers per listener.

For the TCP regression test, run
`cargo krun --release --forward 18080:8080`, start `/bin/tcp` in the guest
and send `printf ping | nc -w 3 127.0.0.1 18080` from the host. Expect
`pong`. Choose an unused host port if QEMU rejects the forwarding rule.

Use `--tap` only with a preconfigured `tap0` accessible to the QEMU user.
Port forwarding requires user networking. See the [TCP notes](zh/tcp-review.md)
and [sample programs](../sample_programs/README.md) for more tests.

## Logging and terminal controls

QEMU uses COM1 for the interactive console and COM2 for kernel messages and
panic traces. Run `tail -f test/kernel.log` on the host, adapting the path
for `--work-dir`. On Unix, xtask also sends terminal size changes to the
guest. Run `stty size` in the guest to check the dimensions.

QEMU records device diagnostics in `qemu.log` in the same directory. OVMF
may probe the TPM at `0xFED40000` before the bootloader starts, even when
no TPM is configured. QEMU startup errors still go to the terminal.

Use Home, End, Delete or Ctrl+A/E to edit commands in Bash. Ctrl+U clears
the line, Ctrl+W removes a word and Ctrl+L redraws the screen. Ctrl+C
interrupts the foreground job. Ctrl+Z suspends it. Use `jobs`, `bg` and
`fg` to manage suspended jobs. Ctrl+D on an empty line sends EOF.
Press **Ctrl+] then x** to exit QEMU or **Ctrl+] then c** for its monitor.

## Debugging with GDB

To start QEMU paused with a GDB server on the loopback interface, run

```sh
cargo kdebug --reuse-disk --log-level debug
```

In a second terminal, connect GDB to QEMU and load the kernel symbols.

```sh
gdb target/x86_64-unknown-none/debug/kernel -ex 'target remote :1234'
```

## Memory and filesystem counters

Use `free -h` to inspect memory managed by the physical frame allocator.
The total excludes firmware and boot reservations. `MemAvailable` counts
immediately free frames. Swap and reclaimable cache are currently zero.

Use `df -h /` for the root volume and `df -a` to include virtual filesystems.
APFS reports space available to file data after reserving the checkpoint
ring, metadata regions and internal pool. Pending writes count toward
used space. A checkpoint needs free blocks for the changed data until the
new superblock is durable.
Metadata sizes reflect the latest checkpoint. APFS has no fixed inode table,
so `df -i` estimates remaining inodes at one per available block.

On writable APFS images with a redo log, `df -h` also shows `apfs-journal`.
Use `df -h /sys/neoos/apfs-journal` to inspect just the log. This read-only
mount reports space in the separate 1 GiB reservation outside the container.
The two 512-byte commit headers are excluded, leaving 1,048,575 KiB for
records. Used space includes record headers, sector padding and reservations
for buffered writes. It measures space the next append cannot reuse.

File `fsync` makes the log durable. A successful native checkpoint recycles
its records. Try `sync; df -h` to see the result before the next shell prompt.
If the checkpoint is deferred, records remain in use. A log that requires
recovery reports zero available space until remount.

### Measuring pathname lookup

In a release guest, run these commands from the directory containing
lmbench's `lat_syscall`. The file tests require an existing, readable file.

```sh
file=$(mktemp /tmp/lmbench.XXXXXX)
./lat_syscall -N 5 null
./lat_syscall -N 5 read
./lat_syscall -N 5 write
./lat_syscall -N 5 stat "$file"
./lat_syscall -N 5 fstat "$file"
./lat_syscall -N 5 open "$file"
rm -f "$file"
```

`stat` resolves the pathname on each iteration. `fstat` reuses an open
descriptor. The `open` measurement includes `close`. Repeat with a deeper
path to see the cost of walking directories. The one-byte `read` and
`write` tests use `/dev/zero` and `/dev/null`, so they measure device
syscall latency and tell you little about disk throughput.

## APFS persistence on Linux

Linux image creation uses `mkapfs` or `mkfs.apfs` from apfsprogs.
By default, xtask places a ustar archive after the APFS container. The
kernel imports it until the first native checkpoint. Set `NEOOS_APFS_MOUNT=1`
to populate the volume using a writable host APFS driver and `sudo mount`.

NeoOS reads APFS volumes with 4096-byte blocks. The default `apfs_write`
feature uses a 1 GiB redo log after the Linux xtask boot archive. It accepts
the current `NEOLOG01` label and older `NEOTAR01` images with a ustar
archive followed by exactly 1 GiB of space. Plain volumes without a
reservation keep changes in memory and report unsupported sync after edits.

NeoOS groups file and metadata changes into redo log batches. Once a
padded batch reaches 1 MiB the driver writes the whole batch, including
the triggering record, and waits for its data transfers to complete.
It can then release those snapshots. The current mount reads the staged
bytes from disk. Recovery ignores them until publication. Multiple batches
can share one commit header and two flushes. A file sync can yield once
to other runnable tasks before taking the publication lock. The scheduler
attempts writeback every 250 ms and retries when the filesystem is busy.
A crash can lose uncommitted changes even for closed files and batches
whose transfers completed.
Use `fsync`, `fdatasync`, `O_SYNC` or `O_DSYNC` for immediate durability.
The kernel flushes the batch before publishing and flushing its checksummed
log header. If the device reports no space while staging records, the
unpublished prefix can be retried. An I/O error during log publication
blocks further changes and sync calls until remount. A failed file sync
leaves previously acknowledged buffered writes visible to this mount.
If the final flush fails, recovery may find either complete publication.
An ordinary read
only updates the in-memory access time if it predates the modification
time or is at least 24 hours old.
Explicit timestamp changes such as those made by tar enter the journal.

APFS keeps the fixed inode and directory record headers in memory and
allocates only the extended field bytes present on disk. This keeps inode
allocations within the kernel's small-object allocator during bulk removal.
Opening a directory snapshots just the names and inode numbers. To compare
recursive deletion times, start each run from the same disposable disk
image and time both `rm -rf` and the following `sync`. A checkpoint during
a long deletion can leave less work for `sync`.

The APFS block driver caches up to 16 MiB of disk reads in 4 KiB pages
with up to 64 KiB of read-ahead. At boot, the AHCI driver reserves one
contiguous DMA buffer of up to 1 MiB and falls back to smaller sizes
down to 64 KiB on fragmented memory. If a second buffer of the same
size is available and both the controller and disk support NCQ with
two tags, the driver splits transfers of at least 128 KiB across two
independent command tables and DMA buffers. Smaller transfers use DMA EXT.
Set `NEOOS_AHCI_NCQ=0` at build time to force the single-command path,
which can still prepare a second buffer during DMA. Check the boot log
for `NCQ depth 2` or `NCQ depth 0`. A timeout or device error quarantines
the port to prevent reuse of DMA memory still owned by the controller.

Checkpoint reads stream native
extents and journal records through separate buffers outside this cache.
Contiguous checkpoint reads and writes use up to the DMA transfer limit.
Journal and checkpoint writes invalidate overlapping read cache pages.
The cache holds no dirty data.

Each buffered write takes a kernel snapshot before acquiring the file and
journal locks. It computes the CRC of full sectors as it copies each page.
Only the header, short tail and CRC combination need the assigned log
position. Pending reads use that snapshot. During staging the driver
copies the header, payload and zero padding directly into successive AHCI
transfers. The on-disk IEEE CRC-32 still covers all three parts except the
checksum field. On x86-64 the driver uses PCLMULQDQ after per-CPU SSE
initialization. It saves and restores the XMM registers and disables
interrupts for at most one page of folding at a time. The scalar fallback
reuses adjacent identical 512-byte chunks within a page. Replay independently
checks each complete record with the original CRC.

AHCI uses received FIS notifications as hints between register polls.
Following [AHCI 1.3.1](https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/serial-ata-ahci-spec-rev1-3-1.pdf#page=107),
each queued tag matches its slot. Both PxCI and PxSACT must clear for
both tags before the driver can reuse either buffer or issue FLUSH.
The record flush must finish before the commit header is issued. Its
own flush must finish before fsync returns.

For a diagnostic build, set `NEOOS_APFS_IO_STATS=1` on the usual
`cargo kbuild` or `cargo krun` command. Use a separate test image and
keep logging at info level. Run `sync` in the guest after the timed
workload to print up to 128 buffered samples. An `APFS_IO_LOST` message
indicates dropped samples. Run `python3 tools/apfs/io_stats.py test/kernel.log`
for P50 and P95 or add `--csv` for per-publication samples. Use `--min-bytes 1048576` to exclude small publications.
Each `APFS_IO` line reports staging batches, WRITE records, payload bytes,
record CRC time and both barrier latencies in microseconds, and AHCI slot
status polls during staging and publication. Counts may include
unrelated I/O on the same device. A batch can contain multiple files.
Measure wall time separately with diagnostics disabled.

On journaled APFS files, `O_DIRECT` reads bypass this cache and still see
pending writes. Direct writes commit up to 4 MiB per call with a single
publication of the journal header. The driver stages data in kernel
memory so unaligned input works and file-backed buffers can fault safely.
These transfers still use the journal and DMA buffer. Unlinked files and
plain volumes use the existing volatile write path.

On the default Linux image, a filesystem-wide `sync` or clean shutdown
also commits a native APFS checkpoint when there are pending changes.
File and directory sync calls only need the journal. At 75% log usage
the next mutation attempts a checkpoint automatically. NeoOS keeps clean
extents in place and allocates contiguous runs for modified blocks from
the shared data area. Blocks in the published checkpoint remain pinned
even after a truncate or unlink. The kernel stages new data and rebuilt
trees, flushes them, publishes the container superblock in the checkpoint
ring and flushes it before recycling the journal. The next checkpoint can
reuse retired blocks. The layout follows the
[Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf).
On restart, NeoOS loads the latest valid checkpoint and replays only
records for that transaction. Native APFS tools see the last checkpoint.
Log reuse does not shrink the QCOW2 file.

`ln -s` records the link name, owner and target together. A checkpoint
stores its target in the embedded `com.apple.fs.symlink` attribute.
Targets can contain up to 3803 bytes plus the on-disk terminator.

The native writer supports compatible Linux `mkapfs` single-volume
containers from 400 MiB through 20 GiB, starting from an empty volume or a
previous NeoOS checkpoint. It validates the checkpoint rings and all direct
chunk-info blocks before writing. Small checkpoints alternate between two
reserved metadata regions of 7,015 blocks each. Larger checkpoints place
all metadata trees together in a contiguous free run in the data pool.
The previous trees stay allocated until publication succeeds. If the trees
shrink enough to fit a reserved region, the next checkpoint returns the
old run to the data pool.

With metadata in the reserved regions, a 400 MiB container has about
318 MiB for file data and a 20 GiB container has about 19.92 GiB.
The boot archive and 1 GiB journal occupy additional disk space. Increasing
the QCOW2 size alone moves the expected log location and leaves the
container unchanged. Sparse files count at full size. If no contiguous
run fits the new trees, or the layout is unsupported, changes remain in
the redo log. Check the log space separately from the root volume.

When mounting a volume, the driver checks each hashed directory key against
its on-disk length, UTF-8 name, terminator and the volume's case mode.
Native checkpoints use the case-insensitive `mkapfs` profile. If two names
in one directory coincide after normalization and full case folding, or a
name contains a character unavailable in Unicode 9.0, sync retains the
changes in the redo log. Renaming the affected entries and syncing again
allows publication. The [table generator](../tools/apfs/generate_unicode.py)
documents how to reproduce the checked-in Unicode data.

An unlinked file held open defers reclamation until a subsequent sync after
close. A full log returns `ENOSPC`. Check `kernel.log` for replay, commit
and deferral messages. Back up the stopped VM's QCOW2 disk before upgrading.
The kernel accepts earlier journal records and converts legacy two-bank
volumes on the next successful native commit. Older kernels cannot write
checkpoints in the new layout. Avoid downgrading an upgraded disk.

Try `echo saved > /note` and `sync` in the guest, then use `poweroff` and repeat
the same `cargo krun` command. Run `cat /note` to verify the saved data.

To mount APFS read-only, disable the default features and select
`multiprocessor,sfs,mount_apfs,raw_socket` along with the platform features.
Run the APFS data and B-tree tests on the host from the repository root.

```sh
cargo test --manifest-path tools/Cargo.toml -p apfs-tests
```

To include mount, replay and checkpoint fault tests on Linux, create a disposable raw
image with `mkapfs` from `apfsprogs`. The tests open the image read-only.

```sh
export NEOOS_APFS_IMAGE="$(mktemp)"
truncate -s 128M "$NEOOS_APFS_IMAGE"
mkapfs -L untitled "$NEOOS_APFS_IMAGE"
cargo test --manifest-path tools/Cargo.toml -p apfs-tests -- --include-ignored
cargo test --manifest-path tools/Cargo.toml -p apfs-tests --no-default-features -- --include-ignored
apfsck "$NEOOS_APFS_IMAGE"
```

To measure buffered writes and include the cost of the durability barrier,
run the following in a release guest on a disposable disk. Use the same
starting image for each kernel. Compare multiple runs and check the hash
again after restarting the guest.

```sh
dd if=/dev/zero of=/dev/null bs=65536 count=64
dd if=/dev/zero of=/tmp/t_mem bs=65536 count=16
dd if=/dev/zero of=/tmp/t_mem bs=4096 count=256 conv=notrunc
dd if=/dev/zero of=/tmp/t_mem bs=65536 count=16 conv=fsync
sha256sum /tmp/t_mem
```

The expected SHA-256 is
`30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58`.
The host test `sequential_64k_writes_and_fsync_share_one_durable_publication`
checks the device writes and flush order for every write, file sync and
native checkpoint. Run it with the image tests above.

## Regression tests

```sh
cargo test --manifest-path xtask/Cargo.toml
cargo test --manifest-path tools/Cargo.toml --workspace
cargo kcheck --tcg
cargo kcheck --fs sfs
```

On a fresh image, run `/bin/init_test`, `/bin/pipe_test`, `/bin/rlimit_test` and `/bin/sysinfo`
inside the guest. For terminal, signal, TCP and persistence checks, follow
the [guest test guide](../sample_programs/README.md).
