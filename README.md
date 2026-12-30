# NeoOS

NeoOS is an educational x86-64 operating system written in Rust. It boots
through UEFI in QEMU and runs Bash, BusyBox and a selection of
[Alpine Linux programs](doc/alpine.md) using a subset of the Linux syscall ABI.

The kernel supports multicore scheduling, demand paging, signals, pipes and
terminal job control. Its filesystem layer uses [rCore FS](https://github.com/rcore-os/rcore-fs)
interfaces for APFS and SFS. [smoltcp](https://docs.rs/smoltcp/0.9.1/)
provides TCP, UDP and raw sockets.

## Boot in QEMU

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

See the [development guide](doc/development.md) for disk formats, networking,
debugging and tests. The [procfs guide](doc/procfs.md) describes process and
system information. The [sample programs](sample_programs/README.md) include
guest regression tests. The [kernel notes](doc/zh/src/SUMMARY.md) are in Chinese.

Hiroki Chen and [contributors](https://github.com/hiroki-chen/NeoOS/graphs/contributors)
develop NeoOS under the [GNU Affero General Public License v3](LICENSE).
