# Process and system information

Most procfs files are read-only. Use `/proc/$$` to inspect the
current shell. In `cat /proc/self/status`, `self` refers to `cat`.

```sh
ps
cat /proc/$$/status
cat /proc/self/maps
cat /proc/self/mountinfo
free -h
df -h
```

## Process files

| File under `/proc/PID` | Contents |
| --- | --- |
| `status` | Process state, IDs, groups, memory in KiB, signal masks, capabilities, no-new-privileges, seccomp and available CPUs |
| `stat` | Linux field order, including parent, process group, session, terminal, CPU time and start time in 100 Hz ticks |
| `statm` | Virtual size and resident pages, followed by the sharing, text, library, data and dirty fields |
| `comm`, `cmdline` | Short executable name and the NUL-separated arguments from the last successful exec |
| `auxv` | Binary ELF auxiliary vector from the last exec, including the terminating `AT_NULL` pair |
| `io` | `read_bytes` and `write_bytes` completed by the block driver while this process was running |
| `maps` | Page-aligned ranges, permissions, offsets, devices, inode numbers and mapping names |
| `cwd`, `exe`, `root` | Links to the working directory, the executable and filesystem root |
| `fd/` | Links to open file descriptors, including terminals, pipes and sockets. The mode of a link shows how the descriptor was opened. |
| `mounts`, `mountinfo` | Filesystems visible in the target's mount namespace |
| `ns/{user,mnt,pid,net,ipc,uts,cgroup}` | Namespace links. `stat` follows them to an inode whose number identifies the namespace. |
| `cgroup` | The [control group](sandbox.md#control-groups) as `0::/PATH`, relative to the reader's cgroup namespace |
| `uid_map`, `gid_map`, `setgroups` | Single-ID mappings and the group-change policy |

In a new user namespace the creator can map its own UID and primary GID,
one line per file. An unprivileged writer must write `deny` to `setgroups`
before writing `gid_map`. Successful maps are immutable. Unmapped IDs
appear as 65534. The kernel checks access to the original filesystem using
the underlying IDs. See [sandbox support](sandbox.md) for limitations.

Processes may inspect their own entries. A caller with global `CAP_SYS_PTRACE` may inspect processes visible in its PID namespace.
Other readers can see basic status and timing information. The following
rules apply to both parent and sibling processes.

* NeoOS restricts `cmdline` to callers whose effective UID matches all
  three target UIDs (real, effective and saved). This is more restrictive
  than a default Linux procfs mount.
* Reading `auxv`, `io` or the `exe` link and following `exe` also require
  the caller's effective GID to match all three target GIDs and the
  target to be dumpable.
* `maps`, `cwd`, `root`, `fd` and namespace links require self access or
  global `CAP_SYS_PTRACE`.

Reading a namespace link returns a name such as `mnt:[2]`. Following the
link opens the namespace object directly. Its inode number identifies
the namespace.

The links in `fd` and the `exe` link also lead to the file itself and not to
whatever has its name now. The text of a link ends in ` (deleted)` when the
file has no name any more. Opening the link makes a new file description
with its own offset. It needs the permissions of the file for the requested
access, so a descriptor for reading does not provide one for writing. A pipe
opens at either end without waiting. Sockets, event counters, epoll and
similar descriptors fail with `ENXIO`. `/dev/fd`, `/dev/stdin`, `/dev/stdout`
and `/dev/stderr` use the same links.

Use `prctl(PR_GET_DUMPABLE)` and `prctl(PR_SET_DUMPABLE, 0L)` or
`prctl(PR_SET_DUMPABLE, 1L)` to query or change the inspection flag.
Fork inherits the flag. Changing the effective UID or GID clears it.
An ordinary exec of a readable program with matching real and effective
IDs restores it. The process directory remains until the parent reaps it.

Generated files hold a snapshot for the lifetime of an open file
description. Reopen a file to refresh it. A short read followed by another
read uses the same sample even if the target has exited. Unsupported
counters in fixed-width records such as `stat` are zero.

The same auxiliary vector is available through `prctl(PR_GET_AUXV, buf,
size, 0L, 0L)`. It returns the full length in bytes even if the buffer
is short. The vector includes the page size and `AT_CLKTCK` (100 Hz).
Fork inherits this snapshot and a successful exec replaces it.

Process I/O counts physical transfers, including filesystem metadata.
Cache hits add no bytes. Deferred writes can be charged to a different
process that flushes the data.

## System files

* `meminfo` reports the physical frame pool and the anonymous and
  file-backed resident pages of live address spaces. Available memory is
  the free frame count. NeoOS has no swap or reclaimable page cache.
* `uptime` reports elapsed seconds and aggregate idle seconds. The idle
  count can exceed elapsed time on a multicore machine. `stat` derives
  per-CPU usage from scheduler accounting and treats time outside active
  process polls as idle.
* `cpuinfo` lists the virtual CPUs and their CPUID identification.
* `loadavg` samples running and ready tasks every five seconds. The
  one-, five- and fifteen-minute averages also feed `sysinfo(2)`.
* `mounts` describes the reader's current mount namespace. `filesystems` lists the root
  filesystem selected at build time and the supported pseudo-filesystems.
  With an active APFS redo log, `/sys/neoos/apfs-journal` is a read-only
  mount under sysfs. Its `statfs` counters give `df -h` a separate row for
  the log without exposing log contents.
* `cgroups` lists the available cgroup controllers.
* `diskstats` reports completed reads, writes and 512-byte sectors for
  the first AHCI disk (`sda`). Merge counts and timing fields are zero.
* `net/dev` and `/sys/class/net/IF/statistics/` expose interface counters
  in the caller's network namespace. The interface directory also has
  `mtu` and `operstate`. The guest exposes no temperature sensors.

Run `/bin/sysinfo`, `/bin/credentials_test` and `/bin/usage_test` as root
on a freshly built image to exercise the interfaces and access checks.
