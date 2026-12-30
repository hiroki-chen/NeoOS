# Process and system information

NeoOS mounts a read-only procfs on `/proc`. Use `/proc/$$` to inspect the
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
| `status` | Process state, IDs, groups, memory in KiB, signal masks and available CPUs |
| `stat` | Linux field order, including parent, process group, session, terminal, CPU time and start time in 100 Hz ticks |
| `statm` | Virtual size and resident pages, followed by the sharing, text, library, data and dirty fields |
| `comm`, `cmdline` | Short executable name and the NUL-separated arguments from the last successful exec |
| `maps` | Page-aligned ranges, permissions, offsets, devices, inode numbers and mapping names |
| `cwd`, `exe`, `root` | Links to the working directory, executable path and filesystem root |
| `fd/` | Links to open file descriptors, including terminals, pipes and sockets |
| `fd` | Links for open file descriptors |
| `mounts`, `mountinfo` | Mounted filesystems in the guest's single mount namespace |

An ordinary process may inspect its own mappings, arguments and links.
Inspecting those entries for another process requires root. Basic status
and timing information remain visible to ordinary users. The process
directory remains until its parent reaps it.

Generated files hold a snapshot for the lifetime of an open file
description. Reopen a file to refresh it. A short read followed by another
read uses the same sample even if the target has exited. Unsupported
counters in fixed-width records such as `stat` are zero.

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
* `mounts` describes the live boot mounts. `filesystems` lists the root
  filesystem selected at build time and the supported pseudo-filesystems.
  With an active APFS redo log, `/sys/neoos/apfs-journal` is a read-only
  mount under sysfs. Its `statfs` counters give `df -h` a separate row for
  the log without exposing log contents.
* `net/dev` reports network interface counters.

Run `/bin/sysinfo`, `/bin/credentials_test` and `/bin/usage_test` as root
on a freshly built image to exercise the interfaces and access checks.
