# NeoOS

NeoOS is an educational operating system written in Rust. The x86-64 port
boots through UEFI in QEMU and runs Bash, BusyBox and a selection of
[Alpine Linux programs](doc/alpine.md) using a subset of the Linux syscall ABI.

The kernel supports multicore scheduling, demand paging, signals, pipes and
terminal job control. Its [kernel heap](doc/heap.md) caches blocks per CPU
and shares the physical page index on x86-64. Its
[virtual filesystem](doc/vfs.md) supports APFS, SFS, tmpfs, procfs and
devfs. [smoltcp](https://docs.rs/smoltcp/0.9.1/)
provides TCP, UDP and raw sockets.

NeoOS runs GCC, G++ and `rustc` inside the guest. GCC 9.5.0 has also
[rebuilt itself on NeoOS](#compilers-in-neoos).

## Boot AArch64 in QEMU

The experimental ARM port loads a static PID 1 from a separate 10 GiB
SFS disk. Its serial prompt supports `help`, `cat /motd`, `echo`, `uptime`,
`selftest` and `poweroff`.

```sh
cargo x setup --platform aarch64
cargo krun --platform aarch64 --release
```

See the [ARM boot guide](doc/aarch64.md) for automated tests, the memory
layout and the Apple Silicon early console. The full userspace and
performance results below apply to x86-64.

## Kernel performance tests

The NeoOS kernel passed the `stress-ng` file I/O and SMP scheduling tests.
The figures below describe individual runs. Throughput varies with the
workload and VM configuration.

| Subsystem | Workload | Observed result |
| --- | --- | --- |
| SMP scheduling | `--cpu 8`, `--switch 4`, `--fork 4` | 99.88% CPU utilization across 8 cores, 1.93 million context switches/s and 1,800 forks/s |
| IPC and fault handling | `--pipe 4`, `--fault 4` | 214,000 pipe ops/s and 8,813 fault iterations without a kernel panic |
| Virtual memory | `--vm 4 --verify`, `--mmap` | 112,000 VM ops/s with no verification errors. No leaks observed after unmapping. |
| APFS file I/O | `--hdd --verify`, `--dentry`, `fsync` | Read and write verification passed, including checks with `O_DIRECT`. |
| Networking | `--sock`, `--sockfd` | External connections and SSH worked over `ens5f0`. Local socket tests exposed gaps in loopback, Unix sockets and Netlink support. |
| System calls | Timers, `epoll`, `fcntl` | The runtime libraries and GCC bootstrap worked. Tests exposed gaps in `epoll`, `timer_create` and `fcntl` command 1038. |

In a separate [APFS random-write test](doc/development.md#apfs-persistence-on-linux),
four workers using `fsync` reached a median of 269,287 bogo ops/s over
three 10-second runs on KVM with 36 vCPUs and 4 GiB of RAM. `stress-ng`
unlinks its temporary files before writing, so this measures in-memory
file operations and cannot establish durable disk IOPS.

### What the tests uncovered

- **Memory.** Merging mappings could take O(n²) time. The
  [VMA index](doc/development.md#virtual-memory-areas) now locates the
  insertion point in O(log n) time and checks at most two neighbors for a merge.
- **APFS.** Concurrent `fsync` calls exposed the need for group commit.
  [Directory tests](doc/development.md#memory-and-filesystem-counters) also
  showed high CPU usage during repeated file creation and deletion.
- **Compatibility.** The kernel now includes IPv4 loopback (`127.0.0.1`),
  `AF_UNIX` sockets, read-only `AF_NETLINK` interface and address queries,
  and `F_SET_FILE_RW_HINT` (`fcntl` command 1038).

## Compilers in NeoOS

The [three-stage GCC 9.5.0 bootstrap](doc/development.md#bootstrap-gcc-and-g-950-inside-neoos)
passed the comparison between stages 2 and 3. The resulting GCC and G++
compilers built and ran C11 and C++17 programs on NeoOS.

The [POSIX threads build](doc/development.md#build-gcc-950-with-posix-threads-in-one-pass-inside-neoos)
uses a single pass with `--disable-bootstrap --disable-lto`. The installed
compiler reports the following configuration in the guest.

```console
$ gcc -v 2>&1 | grep -E '^(Target:|Thread model:|gcc version)'
Target: x86_64-unknown-linux-musl
Thread model: posix
gcc version 9.5.0 (GCC)
```

## Boot x86-64 in QEMU

On x86-64 Debian or Ubuntu, start with Rustup and a native C toolchain. Rustup reads
the pinned nightly and targets from [rust-toolchain.toml](rust-toolchain.toml).
Run these commands from the repository root.

```sh
cargo x setup
cargo krun --release
```

Setup uses `sudo apt-get` to install missing tools such as NASM, QEMU, OVMF,
musl and apfsprogs. Use `cargo x setup --check` to inspect dependencies first.
QEMU uses KVM with 32 virtual CPUs and 8 GiB of RAM by default. Use
`--cpus 36 --memory-gib 16` to change both. If KVM is unavailable, run
`cargo krun --release --tcg` for single-core software emulation.

On a new disk, set the root password twice at the console. When you see
`NeoOS login:`, enter `root` and that password. There is no default password.
Try a few commands in the guest.

```sh
nproc
free -h
df -h /
yes | head -n 3
```

The embedded [init](userspace/init/main.rs) runs `/etc/init.d/rcS` once per boot if
present, then prompts for a username and password. As PID 1, it adopts
orphaned processes and reaps exited children. Type `exit` or press Ctrl+D
in the top-level shell to log out and return to the login prompt.

- Press Ctrl+C to interrupt a job or Ctrl+Z to suspend it.
- Use `poweroff` to sync the disk and shut down, or `reboot` to restart.
- Press **Ctrl+] then x** to quit QEMU directly, skipping guest shutdown.

To log in as the unprivileged user, run `passwd neo` as root and log out.
See [passwords and sudo](doc/development.md#enable-sudo-and-su) to grant
administrative access to `neo`.

Use [npkg](doc/alpine.md#install-packages-with-npkg) to query the shared
Alpine indexes and run installed commands. Package changes require root.

```sh
sudo npkg update
npkg index
npkg deps sqlite
npkg check sqlite
sudo npkg install sqlite
npkg check sqlite
sqlite3 :memory: 'select 42'
```

New images also start [Dropbear SSH](doc/development.md#ssh-with-dropbear)
when a local build is available.
To compile C programs inside NeoOS, run [the TinyCC build script](doc/development.md#tinycc)
before creating a disk. It includes the static compiler, the musl development
files and the TinyCC source tree.

## Development

`cargo krun` rebuilds the kernel on each run. It creates the APFS disk
`test/disk.img` on first boot and reuses it on subsequent boots.
To try updated guest programs, choose a new disk name with
`cargo krun --release --disk samples.img`. **`cargo x image` replaces the
selected disk.** Stop QEMU and back up the QCOW2 file before rebuilding it.

| Host command | Purpose |
| --- | --- |
| `cargo kcheck` | Check the UEFI loader and kernel |
| `cargo kbuild` | Stage the boot files under `test/esp/efi/boot` |
| `cargo x npkg --work-dir build/npkg` | Build the portable package manager for existing NeoOS disks |
| `make -C next` | Build the Rust NeXT extension examples and the guest tool `nextctl` |
| `cargo krun --release --forward 18080:8080` | Forward localhost port 18080 to guest TCP port 8080 on Linux |
| `cargo kdebug --reuse-disk` | Pause QEMU for GDB on localhost port 1234 |
| `tail -f test/kernel.log` | Follow kernel messages and panic traces |
| `cargo x --help` | List all build and emulator options |

## Explore the code

Follow the boot path from the [UEFI loader](boot/src/main.rs) through the
[boot header](boot_header/src/lib.rs) to the [kernel entry point](kernel/src/arch/x86_64/boot/mod.rs).
The [system call dispatcher](kernel/src/syscall/mod.rs) connects user programs
to [processes](kernel/src/process/), [filesystems](kernel/src/fs/) and
[networking](kernel/src/net/).
The [Rust userspace](userspace/) includes PID 1, the shared syscall interface
and the console login, sudo, su and passwd implementations.
The [NeXT Rust SDK](next/README.md) supports runtime loading of trusted
kernel extensions, character drivers and trace programs on x86-64.
Use `nextctl trace list` to discover the running kernel's tracepoints.

See the [development guide](doc/development.md) for disk formats, networking,
debugging and tests. The [procfs guide](doc/procfs.md) describes process and
system information. The [sample programs](sample_programs/README.md) include
guest regression tests. The [kernel notes](doc/zh/src/SUMMARY.md) are in Chinese.

Hiroki Chen and [contributors](https://github.com/hiroki-chen/NeoOS/graphs/contributors)
develop NeoOS under the [GNU Affero General Public License v3](LICENSE).
