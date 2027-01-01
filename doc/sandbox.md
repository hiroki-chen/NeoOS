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
| Mounts | Private mount trees, bind and recursive bind, read-only remount, proc, devpts, tmpfs, `pivot_root` and `umount2`. Private tmpfs instances share a 16 MiB budget. Mount tracking uses canonical paths and has limited support for concurrent changes. |
| Supervision | `signalfd`, `eventfd`, poll and epoll, parent death signals, child subreapers and `wait4`. |
| PID and UTS | A PID namespace created by `clone` has its own PID 1. Nested PID namespaces and `unshare(CLONE_NEWPID)` are unsupported. Hostnames are scoped to the UTS namespace. |
| Network and IPC | A new network namespace has a private loopback stack and abstract Unix socket names. IPC namespaces track identity only. System V IPC and POSIX message queues are unavailable. |
| Seccomp | A subset of classic BPF for x86-64 with allow, errno and kill actions. Filter synchronization requires a single thread. |

For regression checks, run the [guest tests](../sample_programs/README.md)
in a fresh VM. To check a separately installed bubblewrap as an ordinary
user, run the following command and compare its output to `id` outside
the sandbox.

```sh
bwrap --unshare-user --unshare-pid --ro-bind / / --proc /proc --dev /dev -- /busybox id
```
