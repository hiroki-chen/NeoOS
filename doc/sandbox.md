# Running Codex with bubblewrap

NeoOS supports the subset of the x86-64 Linux ABI exercised by Codex
0.180.0 with its bundled bubblewrap and with system bubblewrap 0.12.0.
Use a disposable VM for untrusted code.
The namespace, filesystem and seccomp implementations are experimental.

## Starting the CLI

Install the full platform package in its own directory, for example
`/opt/codex`. Keep `bin/codex`, `bin/codex-code-mode-host`,
`codex-package.json`, `codex-resources/` and `codex-path/` together.
Keep the user's writable `CODEX_HOME` outside the installation directory.
Allow space for a second copy of the package under `CODEX_HOME/packages`.

New [Alpine images](alpine.md) include [procps-ng](https://pkgs.alpinelinux.org/package/v3.23/main/x86_64/procps-ng)
at `/usr/bin/ps`. On an existing disk, check which `ps` the CLI will find.
Run these commands as the ordinary user inside NeoOS.

```sh
export PATH=/opt/codex/bin:/usr/bin:$PATH
command -v codex
command -v ps
ps -p $$ -o stat= -o lstart=
codex
```

The `ps` command should print the shell's state and start date. Codex
uses both to identify its managed app server. The BusyBox applet in the
test image could not answer this query. The kernel update alone leaves
the contents of an existing disk unchanged.

| Startup error | What to check |
| --- | --- |
| `this CLI has no complete local package` | Install the whole tree and check the path returned by `command -v codex`. |
| `failed to invoke ps for pid-managed app server` | Check the executable, its dynamic loader and shared libraries. |
| `failed to read start time for pid-managed app server` | Run the exact `ps` query above and put procps-ng first in the search path. |

For a partial installation, `codex --no-daemon` remains a fallback.
It skips the managed server and keeps the command sandbox policy in effect.
To test command execution, ask Codex to run each command separately.

```sh
uname -a
printf 'shell-ok\n'
uname -a
```

Check each exit status and output. Reaching the input prompt alone only
tests startup. The offline test used a local Responses fixture to trigger
the three real tool calls through `codex-code-mode-host` over gRPC.
The test used a single virtual CPU with QEMU TCG and an APFS disk.
It did not exercise online sign-in or a remote model.

## Scope of the kernel support

| Area | Implemented behavior and limits |
| --- | --- |
| Capabilities | Per-thread `capget` and `capset` with Linux ABI versions 1–3. `prctl` handles bounding and ambient sets, securebits and no-new-privileges. |
| User namespaces | One UID and one GID map for the creator, with `setgroups` control. The kernel retains the underlying IDs for access checks. |
| Procfs | [Process metadata](procfs.md), ID maps, namespace links, file descriptors, mount information and capability and seccomp status. |
| Mounts | [Mounts](#mounts) in the boot namespace and in private ones, bind and recursive bind, remount, `pivot_root` and `umount2`. Mount tracking uses canonical paths. There is no propagation between namespaces. |
| Files without a name | `memfd_create` with all seals, `execveat` with `AT_EMPTY_PATH`, and [links in `/proc/PID/fd`](procfs.md) that open deleted files again. Huge pages and `O_TMPFILE` are unsupported. |
| Supervision | `signalfd`, `eventfd`, poll and epoll, parent death signals, child subreapers and `wait4`. |
| PID and UTS | A PID namespace created by `clone` has its own PID 1. Nested PID namespaces and `unshare(CLONE_NEWPID)` are unsupported. Hostnames are scoped to the UTS namespace. |
| Network and IPC | A new network namespace has a private loopback stack and abstract Unix socket names. IPC namespaces track identity only. System V IPC and POSIX message queues are unavailable. |
| Control groups | [A cgroup v2 hierarchy](#control-groups) with freezing, killing, CPU time, the `pids` controller, device filters and cgroup namespaces. There are no memory, CPU or I/O limits. |
| Seccomp | A subset of classic BPF for x86-64 with allow, errno and kill actions. Filter synchronization requires a single thread. |

For regression checks, run the [guest tests](../sample_programs/README.md)
in a fresh VM. To check a separately installed bubblewrap as an ordinary
user, run the following command and compare its output to `id` outside
the sandbox.

```sh
bwrap --unshare-user --unshare-pid --ro-bind / / --proc /proc --dev /dev -- /busybox id
```

## Mounts

```sh
mount -t tmpfs -o size=64m,mode=1777 none /mnt
mount -o remount,size=128m /mnt
umount /mnt
```

| Type | Behavior |
| --- | --- |
| `tmpfs` | Files in memory. Options are `size`, `nr_blocks`, `nr_inodes`, `mode`, `uid` and `gid`. Sizes take a suffix `k`, `m`, `g`, `t` or `%`, and 0 means no limit of its own. All instances together can use half of the memory. |
| `devtmpfs`, `devfs` | The tree of `/dev`. All mounts show the same files. Only for the initial user namespace. |
| `devpts` | The terminals of `/dev/ptmx`, or a private instance with `newinstance` or in a user namespace. Options are `gid`, `mode` and `ptmxmode=0666`. |
| `proc`, `sysfs`, `cgroup2` | The view of the caller's PID, network or cgroup namespace. `sysfs` is always read-only. |
| `mqueue` | An empty directory, since message queues are unavailable |

The flags `ro`, `nosuid`, `nodev` and `noexec` are enforced, and access time
flags are ignored. `noexec` applies to programs, script interpreters and
executable mappings. In a user namespace, all new mounts are `nodev`.

`mknod` creates device nodes in tmpfs for callers with global `CAP_MKNOD`.
Opening one works if the kernel has a driver with that number.

`/bin/mounts_test` exercises all of this as root in a disposable guest.

## Control groups

The boot tree mounts one cgroup v2 hierarchy at `/sys/fs/cgroup`. Create a
group with `mkdir`, move a process there by writing its PID to
`cgroup.procs` (`0` for the writer) and remove an empty group with `rmdir`.
Children start in the group of their parent.

```sh
echo +pids > /sys/fs/cgroup/cgroup.subtree_control
mkdir /sys/fs/cgroup/demo
echo 20 > /sys/fs/cgroup/demo/pids.max
echo $$ > /sys/fs/cgroup/demo/cgroup.procs
cat /proc/self/cgroup
```

| File | Behavior |
| --- | --- |
| `cgroup.procs`, `cgroup.threads` | Members of this group alone. Only whole processes can move. |
| `cgroup.controllers`, `cgroup.subtree_control` | `pids` is the only controller. Limits that the kernel cannot enforce are not offered. A group other than the root cannot both have processes and enable `pids` for its children. |
| `cgroup.events` | `populated` for the subtree, and `frozen` once no thread in it can run |
| `cgroup.freeze` | Holds all threads of the subtree. Signals wait until the group continues, except for `SIGKILL`. A frozen thread in userspace runs on until the next timer interrupt. |
| `cgroup.kill` | Kills the subtree, including children of concurrent forks |
| `cgroup.stat`, `cpu.stat` | Number of descendants and CPU time, including processes that have exited or moved away |
| `pids.max`, `pids.current`, `pids.peak`, `pids.events` | Threads in the subtree. A zombie counts as one. Above the limit, `fork` and `clone` return `EAGAIN`. Moving a process is always allowed. |

The control files belong to the user who created the group. To delegate a
group, change the owner of the directory and of its `cgroup.procs`. Moving a
process needs write access to `cgroup.procs` in the closest common ancestor
of both groups. The kernel checks this for the user who opened the file, not
for the one who writes.

`CLONE_NEWCGROUP` makes the current group the root of a cgroup namespace.
Paths in `/proc/PID/cgroup` and new `cgroup2` mounts start there, and its
processes cannot move out.

Global `CAP_SYS_ADMIN` can attach device filters with `bpf(2)`. Only the
program type `BPF_PROG_TYPE_CGROUP_DEVICE` exists, with arithmetic, forward
branches and loads from the context, but no maps, helpers or loops. Opening a
device needs the consent of all filters in the group and its ancestors. Attach
with `BPF_F_ALLOW_MULTI`, optionally with `BPF_F_REPLACE`.

`/bin/cgroup_test` exercises all of this as root in a disposable guest.
