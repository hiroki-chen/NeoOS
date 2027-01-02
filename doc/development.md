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
| Boot the files already staged under `test/esp` with an existing disk, skipping the build | `cargo x boot --disk ssh.img --memory-gib 32 --forward 2222:22` |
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
  `/etc/group` each time. You have three password attempts per invocation.
  A successful password check grants five minutes on that controlling
  terminal. Cached commands leave the original deadline unchanged.
  `sudo -n COMMAND` fails immediately if a prompt would be needed.
  `sudo -k` clears the timestamp early.
* The kernel keeps one timestamp in memory per terminal. It checks the real
  UID and a tag derived from the account name and current shadow entry.
  Logging out of the console, dropping a PTY, or rebooting clears the
  timestamp. A separate SSH terminal needs its own authentication.
  The [sudo timestamp manual](https://www.man7.org/linux/man-pages/man5/sudoers_timestamp.5.html)
  describes the per-terminal model. NeoOS has no sudoers file.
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
`adduser -D -s /bin/bash guest` to create another local account.

To upgrade an existing disk, run `cargo krun --release --reuse-disk`.
On first boot, init upgrades the original account templates and prepares
the home directories. It preserves customized account databases apart from
adding the sudo group. Every boot restores `/tmp` to mode 1777 unless it
is a symbolic link. On a customized disk, create the desired accounts
yourself. Existing images keep their sample binaries.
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
The scheduler looks for an idle CPU at ordinary `fork`, when creating a
thread, and when a `vfork` child replaces the borrowed address space at
exec. A new thread first tries an idle CPU where a sibling exited. The
general idle search rotates its starting CPU between claims. When all
CPUs are busy, new threads join the caller's queue. Use `getcpu` to see
the current CPU. NeoOS reports a single NUMA node.

The default round-robin scheduler rotates user threads on a 10 ms
timer tick. The boot CPU sends a slice interrupt to active secondary
CPUs, including those with just one running thread so that signals can be
delivered. An idle secondary CPU leaves this set until it resumes. At a
slice boundary, a thread with a ready local peer can claim an idle CPU
from a rotating window of up to four candidates. Publication waits for
the old poll to finish and restore the previous address space. Explicit
CPU changes and borrowed vfork address spaces bypass that balancing step.
Kernel futures still yield cooperatively.

Build with `NEOOS_FIFO_SCHEDULER=1 cargo kbuild --release` to select the
FIFO fallback. It retains the original one-tick boot CPU and three-tick
secondary CPU intervals, without migration at slice boundaries.

Each CPU keeps a FIFO of ready tasks and a separate slab of sleeping tasks.
The first wake moves a sleeper to the tail of a ready queue. A wake during a
poll instead records a notification. If the poll returns pending, the
scheduler queues the task on its final CPU, including after a vfork child
changes CPU during exec. Completion discards outstanding notifications.

Remote submissions share one wakeup IPI until the next dequeue. A remote
wake can preempt user code even if the target already has local work.
After draining work from a remote wake, a secondary CPU can poll for a
reply before halting if another task is runnable. It normally polls for
up to 1024 spin iterations. Forwarding a short pipe wake to a halted CPU
when no previous sender is polling allows one window of up to 6144
iterations. This trades some CPU time for fewer interrupts and halt exits.
The CPU checks the queue under its lock before and after polling. A sender
that sees the polling flag can end the wait without sending an IPI.

Both schedulers can reuse a polling CPU during a series of pipe transfers.
If A wakes B and B wakes a reader C on a halted CPU, C can run on A's
CPU while it waits for a reply. This applies only to a reader that blocked
within 40 microseconds of entering its poll, with no other readers waiting
at registration and no borrowed address space. The scheduler rechecks that
the destination is empty and polling under its queue lock. On contention
or timeout it queues the reader on the original CPU.

An APFS checkpoint runs in one poll that can take over a second. It cannot
yield, because a `sync` from another task on the same CPU would spin on
the checkpoint lock. It calls `SCHEDULER.vacate()` first. Until the
returned guard is dropped, ready and newly woken tasks of that CPU run on
others, preferably idle ones. A vfork child stays with its parent until
exec. `sync` and `syncfs` do the same in processes with a single thread.
Siblings of a multithreaded caller stay queued, since on another CPU they
would spin until the caller gives up the kernel turn. With a single CPU
other tasks still have to wait.

Run the scheduler regression tests on the host with
`cargo test --manifest-path tools/net/Cargo.toml --test net`.
These tests simulate CPU IDs and count wakeup requests. Use the
[disposable KVM guest](#test-a-self-hosted-kernel-from-neoos) to measure
handoff latency with real guest interrupts.

To exercise preemption in that guest, compile the following probe. It
requires more CPU-bound workers than logical CPUs to make progress
through eight rounds without voluntarily yielding.

```sh
gcc -O2 -static -pthread sample_programs/tests/fairness.c -o /tmp/fairness
python3 tools/ktest.py run --program /tmp/fairness
```

To compare pipe handoff latency, run the following probe on each kernel
with the same vCPU count. It prints each worker's initial and final CPU
and the median and 95th percentile of round-trip time divided by ring size.

```sh
gcc -O2 -static sample_programs/tests/pipe_handoff.c -o /tmp/pipe_handoff
python3 tools/ktest.py run --no-build --program /tmp/pipe_handoff
```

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

### Build GCC 9.5.0 with POSIX threads in one pass inside NeoOS

Keep the sources in `~/gcc-bootstrap/obj-gcc95/gcc-9.5.0` and the libraries
in `~/gcc-bootstrap/deps`. The script looks for GCC and G++ 9.5.0 under
`~/gcc-bootstrap/gcc95`, `/usr/local/gcc95` and `/usr/local`, in that order.
It asks G++ for the musl sysroot. For a custom installation, set
`GCC95_PREFIX` to the absolute path containing `bin/` in the remote command.
From the host, send the script to the guest. All compilation, installation
and testing run inside NeoOS.

```sh
ssh -p 2222 neo@127.0.0.1 'GCC_BUILD=posix JOBS=16 bash -s' < tools/build-gcc95-lto.sh
```

This mode uses the existing compiler to build GCC, G++ and their runtime
libraries at `-O2` with `--enable-threads=posix`. It skips LTO and the
three-stage bootstrap comparison. It checks the installed paths and runs
tests for pthreads, four C++ threads, a mutex and thread-local storage.
Repeat the command after an interruption to reuse the build directory.
Follow progress from another guest shell with

```sh
tail -f ~/gcc-bootstrap/obj-gcc95-posix/build/build.log
```

After the tests pass, activate the new toolchain in the guest shell.
The original compiler stays in its current location.

```sh
export PATH="$HOME/gcc-bootstrap/gcc95-posix/bin:$PATH"
hash -r
g++ -v 2>&1 | grep 'Thread model'
```

### Build a dynamically linked GCC 9.5.0 for /usr/local/gcc95

Use the same GCC source tree and arithmetic libraries as the POSIX build.
If the guest has only the installed compiler and libraries, restore the
sources and dependency links as `neo` in a fresh build directory.

```bash
(
  set -eu
  umask 022
  mkdir -p ~/gcc-bootstrap
  cd ~/gcc-bootstrap
  mkdir obj-gcc95 deps
  mkdir deps/include deps/lib
  for name in gmp mpfr mpc; do
    ln -s "/usr/local/include/$name.h" deps/include/
    ln -s "/usr/local/lib/lib$name.a" deps/lib/
  done
  archive=gcc-9.5.0.tar.xz
  curl -qfLSs --retry 3 --proto '=https' -o "$archive" \
    "https://gcc.gnu.org/pub/gcc/releases/gcc-9.5.0/$archive"
  echo "27769f64ef1d4cd5e2be8682c0c93f9887983e6cfd1a927ce5a0a2915a95cf8f  $archive" | sha256sum -c -
  cd obj-gcc95
  /busybox tar -xJf "../$archive" --exclude gcc-9.5.0/gcc/testsuite --exclude gcc-9.5.0/libgo
  /busybox tar -xJf "../$archive" gcc-9.5.0/gcc/testsuite/selftests
  touch source-ready
)
```

Run the build from the host. The guest builds both compilers once at
`-O2` with POSIX threads, LTO support, and shared and static libraries.
It uses the guest's musl loader for `libc.so`. For PIE, provide `Scrt1.o`
in the seed sysroot, `/usr/lib`, or `MUSL_CRT_DIR` (default
`~/musl/obj/crt`). The build only overrides the seed's forced `-static`
flag for its own compiler invocations.

```sh
ssh -p 2222 neo@127.0.0.1 'GCC_BUILD=dynamic GCC95_PREFIX=/usr/local/gcc95 JOBS=16 bash -s' < tools/build-gcc95-lto.sh
```

The build and install logs are in `~/gcc-bootstrap/obj-gcc95-dynamic/build`.
The staged prefix is `~/gcc-bootstrap/obj-gcc95-dynamic/stage/usr/local/gcc95`.
Repeat the build command to resume. Wait for all smoke tests before switching.

For an existing `/usr/local/gcc95` owned by `neo`, with the system compiler
links already pointing into it, stop other builds and run the following
command on the host. The installer checks that `/etc/ld-musl-x86_64.path`
includes `/usr/local/gcc95/lib64` and `/usr/local/gcc95/lib`. It saves the
previous subdirectories, switches the compiler, and tests the system paths
without `LD_LIBRARY_PATH`. It restores the old installation if a test fails.
The switch spans multiple renames. Keep the guest running until it finishes.

```sh
ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/install-gcc95-dynamic.sh
```

After installation, plain `gcc` and `g++` link dynamically. Use `-static`
to request a static executable. Inspect dependencies with `readelf -d`.
The standalone musl loader can list dependencies and run both PIE and
fixed-address executables.

```sh
g++ -O2 -std=c++17 -pthread -no-pie main.cc -o main
/lib/ld-musl-x86_64.so.1 --list ./main
/lib/ld-musl-x86_64.so.1 ./main
```

On older TinyCC images, `/usr/lib` can contain `libc.a` alone. Passing
`-L/usr/lib` before GCC's sysroot can link a second copy of musl into a
shared library. Check `readelf -dW` for a dependency on shared musl and
`readelf --dyn-syms -W` for unexpected definitions of `malloc` or
`__tls_get_addr`. Remove the explicit `-L/usr/lib` from the build flags
or put `-L"$(gcc -print-sysroot)/usr/lib"` first, then relink both the
shared library and its executable. New images with TinyCC include the
guest's shared musl as `/usr/lib/libc.so` alongside the static archive.

### Use an existing GCC 9.5.0 POSIX build

If the host already has the NeoOS archive under `build/gcc95-lto`, you can
skip the rebuild below. From the repository root, verify the local artifact
and unpack the entire toolchain alongside the first build. The `mkdir` guard
prevents overwriting an existing installation.

```sh
(
  cd build/gcc95-lto &&
  sha256sum -c SHA256SUMS &&
  ssh -p 2222 neo@127.0.0.1 'cd ~/gcc-bootstrap && mkdir gcc95-lto && /busybox tar -xzf -' < gcc-9.5.0-lto-neoos.tar.gz
)
```

If `~/gcc-bootstrap/gcc95-lto` already contains the toolchain, start here
in the guest. Keep the compiler, C++ headers, runtime libraries and sysroot
together. LTO is optional for applications.

```sh
export PATH="$HOME/gcc-bootstrap/gcc95-lto/bin:$PATH"
hash -r
g++ -v 2>&1 | grep 'Thread model'
g++ -std=c++17 -O2 -pthread main.cc -o main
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

## Rust builds inside the guest

On x86-64, a dynamically linked musl `rustc` can spend much of a parallel
LLVM build contending for the allocator. The optional Cargo wrapper below
preloads mimalloc for the compiler process. It leaves Cargo, linkers, build
scripts and installed binaries on their usual allocators.

Run these commands on the Linux host with `musl-gcc` installed. The build
script checks the crate archive against a pinned SHA-256 digest, using the
local Cargo cache if available. The archive includes mimalloc's license.

```sh
tools/build-rustc-mimalloc.sh
ssh -p 2222 neo@127.0.0.1 'mkdir -p ~/.local/lib && tar -xzf - -C ~/.local/lib' \
  < build/rustc-mimalloc.tar.gz
```

In the guest, use the wrapper for a single build. The example assumes
the x86-64 musl Rust toolchain and a working C linker are already installed.

```sh
RUSTC_WRAPPER="$HOME/.local/lib/rustc-mimalloc/runner" \
  cargo install bottom --version '=0.16.1' --timings -j16 \
  --config 'profile.release.lto="off"' \
  --config profile.release.package.bottom.codegen-units=16
```

Omit `RUSTC_WRAPPER` to use the default allocator again. Avoid this wrapper
with a static or glibc compiler. The two `--config` options reproduce the
test profile. The wrapper itself leaves all build settings unchanged. When comparing hosts, match the toolchain,
allocator, linker, build profile, job count and dependency cache state.

### Test a self-hosted kernel from NeoOS

Use [ktest.py](../tools/ktest.py) to build inside a running NeoOS guest
and boot the result in a disposable second VM. The development guest
stays up. The host needs KVM, QEMU, OVMF, `mkapfs` and SSH access to the
guest. Both machines need Python 3.9 or later and the same test script.
The guest needs BusyBox at `/busybox` and the tools for `cargo kbuild`.

Start the worker on the Linux host once per development session. The
default SSH target is `neo@127.0.0.1` on port 2222 with a known host key.
The remote script path is relative to the SSH user's home directory.

```sh
python3 tools/ktest.py serve --guest-tool NeoOS/tools/ktest.py
```

From the project root in **NeoOS**, run any of the following commands.

```sh
# Build a Release kernel, boot it and test procfs, APFS and a shell pipeline.
python3 tools/ktest.py run

# Reuse test/esp and run a static test binary compiled inside NeoOS.
gcc -static -O2 sample_programs/tests/events.c -o test/events
python3 tools/ktest.py run --no-build --program test/events

# A custom BusyBox shell script can invoke the binary at /probe.
printf '%s\n' '/busybox uname -a' '/probe' > test/check.sh
python3 tools/ktest.py run --no-build --program test/events --script test/check.sh
```

The worker uses one SSH connection and a user-private Unix socket in the
guest. It creates a temporary EFI directory and a fresh APFS disk for
each run. The test VM defaults to four vCPUs. Set `--cpus N` on the host's
`serve` command to select 1 to 64 vCPUs. After rebooting the development
guest, restart `serve` to reconnect its SSH relay.
The test VM has 3 GiB of RAM, no network and no
access to the development disk. Inside this VM a small PID 1 shell
runs the test as root with `/busybox sh -eu`. Use `/busybox APPLET` for
external commands. This tests the bootloader, kernel and test program.
It skips the normal login, services and packages on the development disk.

The client returns the test's exit code and saves both serial streams in
`test/ktest-console.log` and `test/ktest-kernel.log`. Use `--work-dir` on
`run` to select a separate ESP and log directory. A boot timeout returns
124. The host defaults to 90 seconds and accepts `--timeout SECONDS`.
Stop the worker with Ctrl+C or use `serve --once` for a single run.

## Python projects with uv

With an x86-64 Linux musl Python and `uv` on the guest's `PATH`, run
these commands in a writable directory.

```sh
export _PYTHON_HOST_PLATFORM="${_PYTHON_HOST_PLATFORM:-linux-x86_64}"
uv python find --offline
uv init testproj
```

NeoOS reports `NeoOS` through `uname -s`. Python's `sysconfig.get_platform()`
can therefore return `neoos-x86_64`, which uv 0.14.0 rejects with
`Unknown operating system: neoos`. The export sets Python's platform tag
for this shell and its children. It preserves an existing cross-build
override and leaves the kernel name unchanged.

To keep the setting for one Zsh user, add the export line to that user's
`~/.zshenv`. Open a new shell or run `source ~/.zshenv`. Check the tag with
`python3 -c 'import sysconfig; print(sysconfig.get_platform())'`.

## Pseudoterminals and local IPC

Opening `/dev/ptmx` allocates a locked slave under `/dev/pts`. Use musl
`openpty` or `forkpty` to open the pair. Each pair has separate termios,
window size, input and output queues. A session created by `setsid` starts
without a controlling terminal. The session leader can acquire a free
slave with `TIOCSCTTY`. Opening `/dev/tty` follows the caller's controlling
terminal. The last master close removes the node and queues a hangup for
its foreground process group.

`select`, `pselect6` and `ppoll` share descriptor readiness with `poll`.
Together with `epoll_wait` they sleep until a watched object changes. Before
sleeping, a call registers with each object and then checks all of them once
more. Pipes, FIFOs, eventfd, signalfd, terminals, Unix sockets, TCP and UDP
wake the registered calls directly. Blocking socket and eventfd calls wait in
the same way. Timeouts use a separate queue, which the boot CPU checks on
every 10 ms timer tick, so a timeout can still end up to one tick late.

Raw and netlink sockets and other device files do not announce changes. A
call that watches one of them checks again after each device interrupt or
timer tick. This also applies to edge-triggered epoll watches on signalfd
and nested epoll sets, whose events can be consumed by calls that do not
rearm the watch. A new type of descriptor starts with this fallback until
it implements `subscribe`.

Other objects implement `EdgeSource`. They count arrivals and return the
count together with their readiness, under one lock. An edge-triggered
watch reports an event if the count has changed since its last report. Do
not derive this from readiness after the I/O call. New data can arrive
between the read that drained the object and the check, and the watch would
then wait for an event that it has already missed. Network sockets use the
smoltcp wakers as the counter. Space counts only after a write has filled
the buffer, so acknowledgements alone do not report `EPOLLOUT`.

The following test measures the median latency from an event to the return
of each call, and the CPU time used by 200 idle pollers. It fails if a
wakeup is lost.

```sh
gcc -O2 -static -pthread sample_programs/tests/wakeups.c -o /tmp/wakeups
python3 tools/ktest.py run --program /tmp/wakeups
```

`socketpair(AF_UNIX, ...)` supports unnamed stream, datagram and sequenced
packet pairs. Pathname sockets and descriptor passing are unsupported.

`eventfd` and `eventfd2` support nonblocking counters and semaphore mode.
An edge-triggered epoll watch receives a new read notification on a
successful write even if the counter is still readable. This lets uv's
async runtime wake its event loop repeatedly without draining the counter.
Multiple writes before a wait can share one notification.

The Git HTTPS helper uses a counter to wake libcurl. Git also uses musl
threads while receiving a pack. NeoOS implements the shared-process
`clone` flags used by musl, per-thread TLS, and process-local futex queues.
`FUTEX_WAIT` takes a relative timeout. `FUTEX_WAIT_BITSET` takes an absolute
monotonic deadline or a real-time deadline with `FUTEX_CLOCK_REALTIME`.
`FUTEX_WAKE_BITSET` selects waiters whose mask intersects the wake mask.
Ordinary waits and wakes match all bits. Both operations share one queue
per address within the process.

`FUTEX_REQUEUE` and `FUTEX_CMP_REQUEUE` wake a specified number of
waiters and transfer the next waiters to a second address. The transfer
preserves the waiter's bit mask and deadline. musl uses this operation
when a condition variable hands waiting threads over to its mutex.
Node.js exercises this path during worker pool shutdown.

`pthread_getschedparam` can query the calling thread or another live TID
in the caller's PID namespace. NeoOS reports its normal scheduling class
as `SCHED_OTHER` with static priority zero.

Any thread can call `execve`. When multiple threads are alive, NeoOS
loads the executable and its interpreter in a separate address space.
A load error leaves the old image and all threads intact. On success
the caller keeps the process PID, takes it as its TID, and runs alone.
The kernel cancels the other threads' pending system calls before the
new program starts. The caller keeps its signal mask and pending signals.
Both exec and group exit stop remote users, mark the other threads for
retirement, and wait for any running scheduler polls to finish. They
release the process locks before dropping pending system calls.

### Threads and page tables

Threads in one process can run user code, resolve page faults and handle
short system calls on different CPUs. The scheduler serializes the rest
of their kernel work with a per-process ticket lock. A thread releases
the lock when it enters user mode or suspends a system call. A blocked
thread holds no ticket.

`getpid`, `gettid`, `getppid`, `getpgrp`, `getpgid(0)`, `getsid(0)`,
high-resolution monotonic clock reads, futex wakes and untimed futex waits
that find a changed word can complete without reacquiring the ticket.
This includes `FUTEX_WAKE_BITSET` and
`FUTEX_WAIT_BITSET` with a nonzero mask. Clock output must fit in one
resident, writable user page. Timed waits, waits that need to sleep
and pending signals use the regular syscall path. The fast paths are also
disabled for filtered threads and isolated PID namespaces.

Each process has an independently locked descriptor table. Siblings
share it. Fork copies the slots and retains the open descriptions. Read,
write and socket lookup pin the target before releasing the table lock.
Descriptor allocation, procfs bookkeeping and record locks still use
the process lock. When both locks are needed, take the process lock
first. A dup2 replacement publishes the new slot and advances the table
generation before releasing the write lock. Last-close cleanup runs
after the table write lock is released.

Ready anonymous pipe transfers of up to 32 bytes and eight-byte eventfd
operations can complete in the active set. The whole buffer must fit in
one resident page. Each direction caches one validated prefix and a weak
endpoint reference. A hit pins the endpoint and rechecks the descriptor
generation. This keeps the cache from delaying EOF and detects descriptor
reuse even if another descriptor keeps the old endpoint alive. On a miss
the kernel tries the table and VM locks separately. It releases both
before trying the endpoint lock. Fast transfers share the ordinary edge
counters. Pipe operations that need to block, allocate, signal a broken
pipe or wake multiple waiters fall back before changing the queue. So do
transfers that would wake a call in `poll`, `select` or `epoll_wait`.

A plain private anonymous mmap can finish in the active set. The VM
lock protects placement. File mappings finish validation before choosing
an address under the same lock. After an untouched munmap succeeds under
the ticket, the next active run can reserve an unhinted private anonymous
range. The address space tracks up to eight disjoint reservations. Each
one stays clear of the VMA tree and the other reservations even while
vacant. The owner can unmap its exact range and remap it with the same
rounded length and permissions using one atomic operation per call.

Every ordinary VM lock acquisition revokes the reservations and inserts
the live ones into the tree before exposing it. This includes user buffer
validation, first faults, /proc, fixed mappings and fork. An edit racing
revocation either takes effect before the swap or retries on the normal
path. A stale handle can never reactivate a revoked range. Losing the
local handle on a trap leaves the mapping owned by the address space.
Under the ticket, removing an untouched range entirely within a tree VMA
can leave disjoint reservations alone. A failed refill retries the VM
lock for at most 128 pauses before leaving the active set.

Other unmaps still take the ticket. Only scalar values survive the trip
through the queue. A suspended syscall gives up its ticket, so code
that keeps a user slice across an await still needs a separate lifetime
audit before allowing more calls to run concurrently. Exec, group exit,
fork snapshots and changes to live translations retain their existing
coordination and active CPU acknowledgements.

At user entry the thread snapshots the process IDs and a generation
counter under the process lock. Signal delivery, stops, adoption and
changes to the process group or session advance the affected process's
counter. The next syscall observes the change and uses normal dispatch.
Queries with an explicit nonzero target PID always perform a lookup.

To measure ticket contention, run the same probe on a diagnostic build
and on a normal release build with the same CPU count.
Set `NEOOS_SERIAL_SYSCALLS=1` at build time to route every syscall through
the ordinary dispatcher under the kernel turn. Combine it with
`NEOOS_TURN_STATS=1` to check the difference in ticket counts. This
debug setting leaves scheduling, concurrent user execution, demand
paging and ticket release on suspension unchanged.

```sh
gcc -O2 -static -pthread sample_programs/tests/syscall_scaling.c -o /tmp/syscall_scaling
NEOOS_TURN_STATS=1 python3 tools/ktest.py run --program /tmp/syscall_scaling
python3 tools/ktest.py run --program /tmp/syscall_scaling
```

Use the optional `io` argument for separate per-worker anonymous pipes,
eventfd counters and 128 MiB private mappings. A write/read or untouched
mmap/munmap pair counts as two syscalls. Run each build with the same
vCPU count and check for `Seccomp: 0` before comparing fast paths.
Use `vm` to compare the untouched pair with a pair that writes the
first byte before unmapping. The latter includes the cost of a page
fault and of invalidating a live translation.

```sh
printf 'exec /probe io\n' > /tmp/neoos-io.sh
python3 tools/ktest.py run --no-build --program /tmp/syscall_scaling --script /tmp/neoos-io.sh
printf 'exec /probe vm\n' > /tmp/neoos-vm.sh
python3 tools/ktest.py run --no-build --program /tmp/syscall_scaling --script /tmp/neoos-vm.sh
```

The probe reports Seccomp mode, then raw syscall throughput over a shared
500 ms window in batches of 128. P and T denote processes and threads.
The last column samples each worker's CPU at the end of the run.
With `NEOOS_TURN_STATS=1`, `/proc/self/status` also reports the process-wide
number of completed turns (`KernelTurns`), how often the ticket was
initially unavailable (`KernelTurnsContended`), and cumulative time spent
acquiring and holding the ticket (`KernelTurnWaitNs`, `KernelTurnHeldNs`).
The probe reads these counters once per process at each end of the run.
It divides the time deltas by completed turns for the two means.
These approximate counts include the 40 ms warmup, interrupts and the
status reads themselves. Timing adds overhead, so use the normal build
for throughput comparisons. It leaves the counter columns empty.

For an untimed `FUTEX_WAIT`, a thread can recheck the resident word
for up to 12 pause instructions and then try a short handoff on SMP.
When the process ticket queue is busy, only threads whose last regular
untimed wait received a wake try this path. They check for up to 24
pauses and rejoin the FIFO if the word changes. This keeps repeated retries
on a rapidly changing word from crowding the futex queue. The hint
affects only the choice of path. The ticket being served has its own
cache line so that new arrivals do not invalidate the line other CPUs poll.

Each process hashes futex addresses into 16 independently locked FIFO
queues. A wake matches both the full address and the waiter's mask.
Before taking the queue lock, the waiter reads the word to resolve any
page fault. Under the lock it marks the bucket occupied and rechecks
the word before enqueueing. A wake orders the caller's store before
checking that flag. This pairing lets a wake skip an empty bucket
without missing a concurrent wait. Thread exit uses the same queues
when it clears the child TID.

A broadcast can cause several threads to check their next futex page
at the same time. After a successful regular wait, the next ordinary
wait can retry a busy address-space lock up to 16 times, separated by
eight pause instructions. An unavailable mapping still needs the full
syscall.

A short handoff uses the same queue and comparison. The thread stays
on its CPU with interrupts disabled and polls a per-CPU flag without
holding the queue lock. The limit is 256 pauses, or 1,536 after a
successful regular wait. A wake sets the flag under that lock. If the
loop reaches its limit, the thread takes the lock
to check whether a wake selected it. If its entry is still present, it
removes the entry and retries the complete wait under the process ticket.
No temporary entry or user reference survives that transition.

Before removing pages or changing permissions, the kernel sends an IPI
to each active CPU in that address space. A CPU acknowledges by leaving
the active set and discarding any validated user addresses, even if a
syscall or timer beat the IPI. The caller waits
for all acknowledgements before reclaiming frames. Returning threads
check the address-space generation and flush stale translations before
accessing user memory. The next scheduler poll reloads CR3 for a thread
that was asleep.

For missing pages the kernel allocates and initializes frames outside
the VM lock. It rechecks the page table under that lock before publishing
a mapping with its final permissions. When two CPUs fault on the same
page, the first mapping wins. A CPU can reuse a private anonymous VMA
lookup until it leaves the active set.

## File metadata and advisory locks

`statx` reports basic fields in the Linux 256-byte layout. Both `stat` and
`statx` count storage in 512-byte units. Request `STATX_BTIME` for the APFS
creation time and `STATX_MNT_ID` for the mount ID in `/proc/self/mountinfo`.
Check the returned mask before using either field. With `AT_EMPTY_PATH`,
an empty or null pathname selects the open descriptor, including after unlink.

`flock` supports shared and exclusive locks on regular files and directories.
Independent opens contend. Descriptors shared through `dup` or `fork` hold
one lock until explicit unlock or the last close. `LOCK_NB` returns
`EWOULDBLOCK` on contention.

`fcntl` provides independent POSIX byte-range locks on regular files.
`F_GETLK` reports a conflicting lock or `F_UNLCK`. `F_SETLK` returns
`EAGAIN` on conflict and `F_SETLKW` waits. These locks belong to the
process. Closing any descriptor for that inode releases the process's
ranges. A child starts without its parent's record locks. Acquire locks
in a consistent order across processes because `F_SETLKW` currently
does not detect deadlocks.

## Process time

`wait4`, `getrusage`, `times` and the CPU clocks use the calibrated x86
timestamp counter. Only time spent running a task contributes to its CPU
time. Overlapping polls contribute CPU time separately, so the total can
exceed elapsed time. The kernel accounts for reaped descendants once.
The process and thread CPU clocks both report process-wide totals,
including sibling threads.
`RUSAGE_THREAD` also reports process-wide totals.

The same counter drives `CLOCK_MONOTONIC`. At boot all CPUs compare their
counters at once. If no CPU ever reads an earlier value than another has
already published, later clock reads write no shared state. If the counters
disagree, or on hardware without a virtual machine whose counter may follow
the CPU frequency, every read instead updates one shared maximum so that
time cannot run backwards. This limits the whole system to a few million
reads per second. `synchronize_clock` in the kernel log reports the result.

`getrusage` and `wait4` return peak resident memory in KiB and counts of
minor and major faults. A resolved missing-page fault counts as major when
it issues an AHCI read. Faults served from memory, including prefetched
pages, count as minor. The peak across children is the largest individual
peak. Context switches are estimated from scheduler suspensions. Timer and
wakeup IPI preemptions count as involuntary, other suspensions as voluntary.
Untracked fields are zero. Reading RSS via `/proc` uses counters maintained
on map and unmap, so sampling a large sparse mapping avoids a page-table scan.

`alarm`, `getitimer` and `setitimer` share one `ITIMER_REAL` timer per process.
The scheduler delivers `SIGALRM` on expiry and coalesces missed periods.
The virtual and profiling interval timers are unsupported.

## Virtual memory areas

NeoOS indexes non-overlapping, page-aligned mappings by start address.
Locating a boundary takes O(log n). Each insertion checks at most its two
neighbors for merging. Changing permissions or unmapping a range visits
the affected mappings and their boundaries. Updating resident pages can
still require work proportional to the number of pages.

Each private anonymous mapping tracks one interval known to have no
translations, inherited frames or pending faults. A first fault clears
this hint under the VM lock before a CPU can cache the mapping or prepare
a page. Splits retain the hint within each piece. Merges clip it to each
piece and keep the larger interval if the two are separated.

For `munmap` wholly inside this interval the kernel removes the mapping
under the same VM lock, skipping page-table scans and remote interrupts.
This still holds when a previous mapping populated page tables at those
addresses. Unmapping resident pages still requires all active CPUs to
acknowledge the change. The optimization leaves empty page tables in
place for reuse until address-space teardown.

`madvise(MADV_DONTNEED)` discards private anonymous pages while preserving
the mapping and its permissions. Subsequent faults return zeroes. Private
file pages reload from the file. Shared anonymous data and dirty shared
file pages survive the call. NeoOS reclaims `MADV_FREE` pages immediately.

On fork, the kernel stops sibling user access and detaches resident
private anonymous pages from the parent's page table. Both processes
hold the same immutable frames by virtual address. On first access,
including a read, the fault handler reuses the frame if this process is
its last owner. Otherwise it makes a private copy. This keeps a subsequent
write local to the process without replacing a live translation. A child
that immediately calls exec can release untouched pages without copying
them. Nested forks share individual frames. Discard or replacement of a
range drops just that process's references to those pages.

Run the index tests on the host using the repository's nightly toolchain.

```sh
rustc --edition=2021 --test tools/vma.rs -o /tmp/neoos-vma-test
/tmp/neoos-vma-test
```

In a writable guest directory, check mapping boundaries and file offsets
with the sample binaries. For the timed run, install `stress-ng` in the
guest and use a release kernel.

```sh
vma_test && shared_mmap_test && madvise_test && msync_test
stress-ng --mmap 4 --mmap-bytes 1G -t 15s --metrics-brief
```

Check the completed operation count and elapsed time as well as the exit
status. A worker can time out before finishing its first iteration and
still report success.

## Mapped file writeback

Use `msync` to publish a modified `MAP_SHARED` file range while it remains
mapped. The start address must be page aligned. NeoOS rounds the length up to a page
and writes only resident dirty pages, stopping at the end of the file.
Closing the descriptor leaves the mapping usable. `MAP_PRIVATE` changes
stay private.

`MS_SYNC` waits for the file's data sync. `MS_ASYNC` and zero flags submit
the changes to the filesystem without requesting a storage barrier. The
filesystem may still block while accepting writes. `MS_INVALIDATE` has
nothing left to do, since mappings cannot hold stale data.
`munmap` and replacement by `MAP_FIXED` write back dirty shared pages
in the affected range before removing the mappings. They skip holes
and leave the mapping in place if writeback fails. This lets linkers
publish memory-mapped output. Exit and exec write back the pages that the
process has modified, but cannot report a failure. Use `MS_SYNC` for
durability.

All `MAP_SHARED` mappings of a file use the same frames, in any process
and through any open or hard link. A completed `write` or `ftruncate`
updates those frames, and `read` returns stores made through a mapping
before they are written back. Databases such as bbolt depend on this. They
append with `pwrite` and read the result through an existing mapping.
Access beyond the end of the file reads zeros instead of raising `SIGBUS`.

`mm/shared.rs` implements this on top of the inode operations. Call its
`read`, `write` and `resize` for file contents instead of the methods of
the inode. A page is resident while some page table maps it. A fault reads
the inode without a lock and starts over if the file has changed by the
time it publishes the page. Each write and each writeback of a mapped page
holds a lock chosen by the file. Without it, writeback could replace newer
data with an older copy of the page. Private mappings still map clean
blocks straight from the block cache. Shared ones copy them.

File mappings allocate page-table entries on first access. Read-only mappings
can share complete, aligned, unmodified APFS base blocks across processes.
A mapping pins the original frame through cache eviction and disk writes.
`fork` retains these pins and `mprotect` copies pinned pages before granting
write access. Writable pages, partial ELF pages, holes and modified file
ranges use private frames. Changes to the backing file do not automatically
refresh existing mappings.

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
The scheduler publishes its per-CPU queue array once at boot and only locks
the selected queue.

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

On x86-64, `/proc/meminfo`, `sysinfo` and `free -h` report the physical
frame allocator's totals. Firmware, boot storage and the page index are
excluded. `MemFree` and `MemAvailable` count the same free frames. Swap
and reclaimable cache are reported as zero. Each CPU holds up to 64 free
frames. Refills take up to 32 frames and shrink to one near exhaustion.
Frames on the stacks and in the page index count as free.
Only transfers to and from clients change the free count. A double free
can be detected as late as the batch return.

The [kernel heap](heap.md) starts with 16 MiB of boot storage. A run
borrowed from physical memory stays charged while cached in the heap.
When a run returns to the page index its frames count as free again.
The heap keeps up to 32 blocks per class through 32 KiB, capped at 64 KiB
per class per CPU, plus two 64 KiB blocks per CPU. The shared caches
hold up to 4,096 pages and 64 empty 8 KiB blocks. A heap allocation or
a physical frame request that runs short can recover cached storage
from all CPUs, including slots in slabs that still contain live objects.

Use `df -h /` for the root volume and `df -a` to include virtual filesystems.
APFS reports space available to file data after reserving the checkpoint
ring, metadata regions and internal pool. Pending writes count toward
used space. A checkpoint needs free blocks for the changed data until the
new superblock is durable.
Metadata sizes reflect the latest checkpoint. APFS has no fixed inode table,
so `df -i` estimates remaining inodes at one per available block.

APFS counts data blocks at mount and updates the total when a linked
file grows, shrinks or loses its last name. Hard links share one charge.
An open file without a name can still pin blocks until the final close.
`statfs` checks these outstanding handles without walking all the other
files and extents. To check that lookup cost stays low on a populated
volume, run both workloads from a writable directory.

```sh
stress-ng --dentry 1 --dentry-ops 500 --temp-path . -t 10s --metrics-brief
stress-ng --dentry 4 --dentry-ops 2000 --temp-path . -t 15s --metrics-brief
```

Check that the operation totals match and compare the `real time` column.
The completion message can round a subsecond run down to zero.

On writable APFS images with a redo log, `df -h` also shows `apfs-journal`.
Use `df -h /sys/neoos/apfs-journal` to inspect just the log. This read-only
mount reports space in the separate 1 GiB reservation outside the container.
The two 512-byte commit headers are excluded, leaving 1,048,575 KiB for
records. Used space includes record headers, sector padding, reservations
for buffered writes and writes retained across a checkpoint. Each dirty page
reserves room for its own padded record. Adjacent writes can share a single
record at writeback, freeing the excess reservation. The driver
appends to the larger contiguous range on either side of retained records.
Consequently, available space can be smaller than total free space.
If that range fills, `df` can show 100% even with hundreds of MiB free
on the other side. A rename needs a log record too and can return
`ENOSPC` in this state. Check `df -h /` separately for file data space.

File `fsync` makes the log durable. A successful native checkpoint recycles
only the records included in its snapshot. Try `sync; df -h` to see the result.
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

Buffered file data uses a per-volume cache of up to 8 MiB of dirty 4 KiB
pages. All links and open handles of a file see the same pages. Writes
reserve journal space but defer assignment of log offsets until writeback.
Repeated edits of a page share one dirty span. Truncation releases discarded
pages. Removing the last link cancels outstanding page reservations. Open
handles can still read and write the unlinked file in memory. A temporary
file removed before writeback leaves only its metadata in the journal.

When the cache fills, the writer stages enough pages for another write.
Writeback combines adjacent spans into records up to 1 MiB. The driver
stages padded log batches at 1 MiB and waits for DMA before releasing their
memory. A single commit header and two flushes can cover multiple batches.
A file sync checks the journal under a shared lock. If the last publication
completed and there are no pending records or dirty page reservations, the
call returns immediately. Otherwise it can yield once to other runnable
tasks before taking the publication lock. This also applies to a descriptor
whose last link was removed. A pending unlink or writes to other files
still require a commit. The scheduler attempts writeback every 250 ms and
retries when the filesystem is busy. Native APFS block allocation waits
until checkpoint construction.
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
Opening a directory snapshots names, inode numbers and types. A seek to
offset zero with `SEEK_SET` refreshes that snapshot for all descriptors
sharing the open file. See [Files and mounts](vfs.md).

To compare recursive deletion times, start each run from the same disposable disk
image and time both `rm -rf` and the following `sync`. A checkpoint during
a long deletion can leave less work for `sync`.

To check contention between four processes, run the following in a
writable directory on the APFS volume.

```sh
stress-ng --hdd 4 --hdd-bytes 16M --hdd-write-size 4K \
  --hdd-opts fsync,wr-rnd --temp-path . -t 10s --metrics-brief
```

[stress-ng 0.19.03](https://github.com/ColinIanKing/stress-ng/blob/V0.19.03/stress-hdd.c#L815-L862)
unlinks each temporary file before the random writes. NeoOS keeps those
writes in memory until the last close. Compare the total completion time
and the real-time bogo ops/s column with a run using `--hdd-opts wr-rnd`.
To measure durable write IOPS, keep the files linked and count completed
write and sync pairs separately.

The APFS block driver uses a four-way read cache of 4 KiB pages. Its
budget is 1/32 of RAM plus 1/8 of the portion above 4 GiB. The driver
rounds up to 16 MiB increments and clamps the result to 16 MiB through
1 GiB. An 8 GiB machine can cache 768 MiB of compiler code and other
file data. Only the set index is allocated at boot. The driver allocates
frames on demand.
It batches sequential reads and reads around faults in mapped files in
windows up to 64 KiB. A speculative page moves to the front of its set
only when requested. Mappings can keep evicted frames alive beyond the
cache budget.

At boot, the AHCI driver reserves one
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

Each buffered write copies user bytes before taking file and journal locks.
At writeback the driver computes the CRC of the coalesced payload. Only
the header, short tail and CRC combination need the assigned log position.
Reads see outstanding pages and pending records. During staging the driver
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
pending writes. Direct writes order earlier dirty data before up to 4 MiB
of direct data per call with a single publication of the journal header. The driver stages data in kernel
memory so unaligned input works and file-backed buffers can fault safely.
These transfers still use the journal and DMA buffer. Unlinked files and
plain volumes use the existing volatile write path.

On the default Linux image, a filesystem-wide `sync` or clean shutdown
also commits a native APFS checkpoint when there are pending changes.
File and directory sync calls only need the journal. A mutation or periodic
writeback can queue a background checkpoint when any of these limits is
reached. The timer uses the monotonic clock and measures filesystem writes.

- The journal backlog reaches 128 MiB.
- The oldest change reaches five seconds, even under continuous writes.
- One second has passed since the last write and changes are pending.

At 50% of usable journal capacity, new checkpoint tasks take the next
available turn on their target CPU. At 85% or with less than 8 MiB free,
a writer can wait for reclamation. The calculation includes reservations
and retained records. The worker retries a busy checkpoint after four
writeback intervals. Explicit filesystem sync waits for an active
checkpoint and covers changes made since it started.

The writer freezes mutations to capture a consistent snapshot and journal
cursor. It releases the lock while building trees, staging dirty data and
flushing those blocks. New operations can continue appending to the log.
Clean extents stay in place. Blocks in the published checkpoint remain
pinned even after a truncate or unlink.

During publication the writer freezes mutations again. If new records
arrived, it flushes them and prepares a second journal header referencing
just those records and the next transaction ID. The driver publishes and
flushes the container superblock before recycling the earlier records.
After an interruption, the old superblock selects the full log and the
new one selects the retained records. The next checkpoint can reuse
retired blocks. The layout follows the
[Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf).
On restart, NeoOS loads the latest valid checkpoint and replays only
records for that transaction. Native APFS tools see the last checkpoint.
Log reuse does not shrink the QCOW2 file.

`ln -s` records the link name, owner and target together. A checkpoint
stores its target in the embedded `com.apple.fs.symlink` attribute.
Targets can contain up to 3803 bytes plus the on-disk terminator.

The native writer supports compatible Linux `mkapfs` single-volume
containers from 400 MiB through 100 GiB, starting from an empty volume or a
previous NeoOS checkpoint. The first checkpoint after mount validates
the rings, direct chunk-info blocks and allocation bitmaps against the
published catalog. Small checkpoints share two reserved
metadata regions of 7,015 blocks each. Larger checkpoints use the data
pool. Only five header and snapshot blocks must be contiguous. Individual
tree nodes can use separate free blocks.

The first checkpoint after mount captures the full catalog. For small
changes, the writer uses a reverse directory index to capture just the
dirty inodes and all their names while mutations are frozen. The index
stores one extra copy of each persistent name in memory. It also tracks
child counts, excluding the synthetic `.` and `..` entries.

After releasing the lock, the writer merges changes with records borrowed
from the last published catalog and extent reference trees. It still scans
those records and copies the logical extent map. All three trees, including
the volume object map, reuse unchanged nodes where possible. Large changes
can require a full catalog pass. Migration between storage regions and
compaction of sparse trees can rewrite all nodes. Check `trees` and
`suffix` in the commit log for node reuse and retained bytes.

The space manager caches the validated free runs for each 128 MiB chunk.
Small changes update only the bitmaps affected by the changed physical
ranges. A different extent boundary by itself does not change allocation.
Unchanged bitmaps and chunk-info blocks keep their addresses and transaction
IDs. Each changed block uses a slot outside the published generation. The
new in-memory index takes effect only after durable publication. A remount
reconstructs it from disk.

With metadata in the reserved regions, a 400 MiB container has about
318 MiB for file data and a 100 GiB container has about 99.91 GiB.
The boot archive and 1 GiB journal occupy additional disk space. Increasing
the QCOW2 size alone moves the expected log location and leaves the
container unchanged. Sparse files count at full size. If the changed blocks
and metadata cannot fit alongside the live checkpoint, or the layout is
unsupported, changes remain in the redo log. Check the log space separately
from the root volume.

When mounting a volume, the driver checks each hashed directory key against
its on-disk length, UTF-8 name, terminator and the volume's case mode.
NeoOS lookups distinguish case. The writer supports both the default
case-insensitive `mkapfs` profile and the case-sensitive `mkapfs -s` profile.
If case folding would merge two names in a directory, the next checkpoint
switches the whole volume to case-sensitive mode. It recomputes all
directory hashes and publishes the sorted catalog and volume flags together.
This change persists even after one of the names is removed. Older kernels
that only write the default profile cannot checkpoint the converted volume.

For example, some Rust documentation archives contain both
`fn.Q6_P_equals_P.html` and `fn.Q6_p_equals_p.html`. If an older kernel
logged `APFS checkpoint deferred (EOPNOTSUPP)` while extracting the archive,
shut down cleanly, back up the disk and boot the updated kernel with
`--reuse-disk`. Run `sync` and check `df -h /sys/neoos/apfs-journal`.
Recovery can publish the existing log even when its append range is full.
Repeat any extraction that stopped early.

Both profiles still normalize names to NFD. Canonically equivalent names
in one directory or characters unavailable in Unicode 9.0 still defer
publication. The [table generator](../tools/apfs/generate_unicode.py)
documents how to reproduce the checked-in Unicode data.

When the last name of an open file disappears, its descriptors keep
access to the data. The allocator skips its native blocks. Before reusing
the log, the writer packs any still-needed bytes from retiring records into
temporary blocks in the data pool. The open handles reserve these blocks
only on the current mount. Closing the final handle releases them, and
recovery has no orphan to clean up. A shortage of temporary space can
still delay a checkpoint. A full log returns `ENOSPC`. Check `kernel.log`
for replay, commit and deferral messages. Back up the stopped VM's QCOW2 disk before upgrading.
The kernel accepts earlier journal records and converts legacy two-bank
volumes on the next successful native commit. Older kernels cannot replay
split journals or write checkpoints in the new layout. Avoid downgrading
an upgraded disk.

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
