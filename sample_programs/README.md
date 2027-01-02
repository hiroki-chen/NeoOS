# Sample User-Level Programs

Run `cargo xtask samples` at the repository root. The command compiles the C programs with musl, builds the Rust example and stages BusyBox under `test`. Set `BUSYBOX` to a local static x86_64 binary for an offline build. Use `cargo xtask clean-app` to clear those outputs.

* `sample_c`: A simple program written in C and can be compiled using musl libc statically.
* `simple_tcp` contains a server and client for Linux guest address `192.168.179.233` and TCP port 8080.
* `rust`: A collection of Rust programs and its tiny std runtime backed by the NeoOS kernel.
  * `rustlib`: the standard library `std` for NeoOS.
* `nginx`: The optional nginx server, built separately with its own Makefile.
* `tests` contains syscall tests. For new examples, use an unused disk name with `cargo krun --release --disk samples-v2.img`. Existing images retain their original binaries.

Run `/bin/apfs_rw` as root in NeoOS to exercise `linkat` across directory
descriptors, symlink handling, cross-page writes, mapped input, truncation,
explicit timestamps and journal sync. It replaces
`/.neoos-apfs-test`. After the test passes, boot the same disk again
and run `/bin/apfs_rw --verify` to check the saved modification time, length,
hole and tail bytes. Use `sync` or a clean shutdown to also test native
checkpoint publication. Look for `APFS checkpoint` and `redo log recycled`
in the first boot's `kernel.log`.

Run `/bin/sysinfo` to check the memory and filesystem counters used by
BusyBox `free -h` and `df -h`. The test opens a demand-paged path, reads
proc files in seven-byte chunks and compares `statfs` with `fstatfs`. It
also checks `/proc/self/fd` links across close and descriptor reuse.

The default hostname is `neoos`. Use `sudo hostname NAME` to change it
until reboot. Check it with `uname -n` or `cat /proc/sys/kernel/hostname`.
Run `/bin/hostname_test` as root on a test guest to verify length limits,
access controls and visibility to other processes. It restores the old name.

Run `dmesg` as root to read the latest 64 KiB of kernel messages. Use
`dmesg -r` to include priority tags. `dmesg -n LEVEL` changes serial
output while logging continues in memory. The log can contain kernel
addresses and process mappings, so ordinary users need `sudo dmesg`.

Run `/bin/klogctl_test` as root after a fresh boot to check snapshots,
argument validation and access controls. On a disposable image with
the default info log level, `/bin/klogctl_test --clear` also clears the
history, drains the streaming reader, tests signal interruption and
sets the serial log level to 8.

Run `/bin/write_hint_test` to check file write lifetime hints. It verifies
sharing across descriptor duplication and fork, independent opens, reset,
invalid values and unaligned buffers. Hints are advisory and do not change
allocation or synchronization policy.

Run `/bin/flock_test` in a writable directory to check shared and exclusive
locks, nonblocking upgrades, inheritance across fork and release on last close.
It also checks POSIX record lock conflicts, range splitting and release on
close or process exit.

Run `/bin/statx_test` in a writable directory to compare file metadata with
`fstat`, check symlink and empty-path queries, and match the device mount
ID against `/proc/self/mountinfo`.

Run `/bin/security_test` in the guest to check I/O privileges, fault delivery,
`getrandom`, the random character devices and ELF `AT_RANDOM`. The test
expects two child processes to receive SIGSEGV on denied port reads.

Run `/bin/credentials_test` as root to check temporary and permanent ID changes,
supplementary groups, file and directory permissions, sticky directories,
PTY ownership, signal checks, limited ICMP echo sockets, privileged raw sockets,
credentials across exec and procfs access by parents and siblings with
different credentials and dumpable settings.
The child drops privileges. The parent keeps the original console identity.

The following [sandbox checks](../doc/sandbox.md) start as root in a disposable guest.

* `/bin/capabilities_test` checks the Linux capability ABI, per-thread
  drops, bounding and ambient sets, securebits and exec transitions.
* `/bin/namespaces_test` checks ID mapping, parent isolation, PID visibility,
  signal targeting, network and hostname isolation, mount information, read-only
  bind mounts and both forms of `pivot_root` used by bubblewrap. It also
  checks `openat` on a procfs directory descriptor across a root change
  and after the last visible procfs mount is detached.
* `/bin/mounts_test` checks mounts in the boot namespace and in new ones,
  tmpfs limits and memory use, shared mappings, devtmpfs, devpts instances,
  device nodes, `noexec` and lookups during concurrent mounts.
* `/bin/memfd_test` checks `memfd_create`, every seal and sealing during
  concurrent writes. It opens deleted files, directories, pipes and terminals
  again through `/proc/PID/fd`, runs programs and scripts from descriptors,
  and checks that the restrictions of mounts and other users still hold.
* `/bin/cgroup_test` checks the cgroup hierarchy, limits on processes, freezing
  of running, queued and sleeping processes, killing a group that forks,
  CPU time, delegation, cgroup namespaces and device filters.
* `/bin/seccomp_test` verifies filter validation, syscall denials, inheritance
  through fork and exec, and termination with `SIGSYS`.

Run `/bin/init_test` to check orphan adoption and zombie reaping by PID 1.
Run `echo $$ $PPID` in the top-level shell and type `exit`. Check that
`NeoOS login:` returns and a wrong password gives no shell. Sign in again
and repeat the command. The shell PID should change and its parent should
remain 1. Ctrl+D on an empty line should also log out.

Run `/bin/pipe_test` to check anonymous pipes, descriptor flags, blocking
writes, EOF and SIGPIPE. The spawn test waits for EOF on a close-on-exec
pipe while the new program is still alive, then checks failed exec recovery.
In the shell, `yes | head -n 3` should print three
lines and return to the prompt.

Run `/bin/pty_test` to create independent pseudoterminals, attach a session,
and start an interactive BusyBox ash using `forkpty`. It checks canonical
and raw input, Ctrl+C, window changes, hangup, flow control, packet mode,
queue lengths, output draining and cleanup of devpts nodes. It also checks
edge-triggered epoll delivery when new keys arrive after a partial read.

Run `/bin/events_test` to check epoll interest changes, edge and one-shot
delivery, repeated notifications on pipes, Unix sockets and `eventfd`,
writable events after `EAGAIN`, monotonic deadlines, nested epoll,
descriptor lifetime, `epoll_pwait2`, signal mask
restoration, `signalfd`, `close_range`, interval overruns and absolute POSIX timers.

Run `/bin/ipc_test` for thread creation and join, thread-local storage,
relative and absolute futex timeouts, requeue and compare-and-requeue,
masked broadcasts to disjoint sets
of waiters on one address, interoperability between ordinary and bitset
waits, `eventfd` counters and semaphore wakeups across fork,
UNIX socket pairs, descriptor duplication, half-close,
`select`, `pselect` and `ppoll`. It also checks that signal masks are restored
when a pending signal interrupts a wait.

Run `/bin/exec_test` to check long compiler argument lists, inherited
environment variables, and the exact size limits for exec and posix_spawn.

Run `/bin/exec_threads_test` in a writable directory to test `execve` from
the main thread and from a worker, including after the main thread exits.
It checks PID and TID handling, pending signals, blocked pipe and futex
waiters, and whether peers can continue after an invalid ELF is rejected.

Run `/bin/pdeathsig_test` to check `prctl` parent death signals across
fork, exec and credential changes. It checks the sender PID when the
creating thread exits both with and without surviving threads. It also checks
orphan adoption by a child subreaper.

Run `/bin/fast_ids_test` to check parent, process group and session ID
queries during adoption, repeated changes to a child's group and creation
of a new session. The child observes changes without blocking between calls.

Run `/bin/dynamic_test` on a fresh image to check dynamic linking. The PIE
loads `/lib/libneoos_test.so` at startup, checks its constructor and TLS,
and opens Alpine's zlib with `dlopen`. It tries invalid interpreters under
`/tmp`, then spawns the fixed-address `/bin/dynamic_exec` with an alias for
`argv[0]`. The child checks the ELF auxiliary vector and a `PT_INTERP` path
that crosses a page boundary. The test also invokes musl directly to run
the same fixed-address program and check its TLS and constructor.
Expect `dynamic test PASSED`.

Run `/bin/rlimit_test` in a fresh login shell with the default limits.
It checks all 16 resource numbers, unaligned buffers, inheritance, and
descriptor allocation after lowering the soft limit in the test process.

Run `/bin/msync_test` from a writable directory to check dirty page
writeback, invalidation through a second mapping, private mappings and
range validation across protection changes and holes. Dirty shared pages
are checked after `munmap` and `MAP_FIXED` replacement, including when the
original descriptor has been closed. It also checks
`truncate` by path and `syncfs` through a read-only descriptor. The first
part checks that mappings, `pread`, `pwrite` and `ftruncate` agree on the
contents of a file, including across processes and during page faults.

Run `/bin/direction_flag_test` to copy into untouched anonymous pages with
the x86 direction flag set. It checks copied data and restoration of the
user's direction flag across page faults. This covers the interrupted
backward copy used by Vim's regular expression engine.

Run `/bin/madvise_test` in a writable directory to check zero-fill after
`MADV_DONTNEED`, private and shared mappings across fork, file reloads,
and ranges containing unmapped pages. A sparse three-generation fork
checks discard, replacement and protection changes on inherited pages.
It also checks that granting write
access to a private mapping of `/busybox` leaves other mappings unchanged.

Run `/bin/smp_test` to race four threads on their first access to private,
shared anonymous, file-backed and inherited private pages. It checks
that concurrent writes in the child leave the parent unchanged. It passes a token between four
futex waiters and alternates ordinary and masked wakes while a peer
sends a thread-directed signal. It wakes 24 distinct futex addresses in
reverse order to check address and mask matching across hash collisions.
It tests clock output across page boundaries
and after a peer revokes write permission. It also checks that a peer observes
discards, address reuse and write protection, and that a fatal fault stops
a busy sibling. Several threads wait for different children and for the
same one. On an otherwise idle VM with at least four CPUs, use
`/bin/smp_test --require-smp` to require at least two distinct worker CPUs.

Run `/bin/shared_mmap_test` to exercise the 176128-byte anonymous shared
mapping used by stress-ng. It checks visibility across fork, including
pages first written after fork, per-process page protections, replacement
with `MAP_FIXED`, partial unmapping, and zeroing on reuse.

Run `/bin/vma_test` in a writable directory to check local VMA merging
through `/proc/self/maps`. It checks anonymous and file-backed ranges,
address hints, failed fixed replacements, permission changes, holes,
lazy faults, and shared mapping boundaries.

Run `time /bin/usage_test` to check CPU time across sleep, fork, wait and
reaping. Running `time` alone should print BusyBox usage and return status 1.
The test also checks `pthread_getschedparam` on the calling thread and
another live thread, `clock_getres` for all eight supported clocks, sub-tick
monotonic time, first access to a partial page, stack and mapping isolation
after fork, and partial unmapping. It checks that fault counts, peak RSS
and voluntary switches survive child exit and agree across `wait4` and
`getrusage(RUSAGE_CHILDREN)`.

Run `/bin/alarm_test` to check that real-time interval timers survive exec,
start disarmed in forked children, interrupt blocked UDP receives, and stop
after cancellation. It also verifies delivery on an alternate signal stack,
inheritance across fork, and reset on exec. This test works with `--no-net`.

Run `/bin/tty_test` in the foreground. Type `x` at the first prompt and
`xyz` at the second without pressing Enter. It checks terminal resizing,
SIGWINCH, raw input, polling and VMIN/VTIME.

Run `/bin/local_net_test` on an APFS image with or without an Ethernet adapter.
It checks IPv4 loopback, TCP half-close with multiple blocked readers, UDP,
musl `getifaddrs()`, multipart NETLINK_ROUTE dumps, and UNIX stream,
sequenced-packet and datagram sockets. It verifies that `SO_TYPE` excludes
`SOCK_CLOEXEC` and `SOCK_NONBLOCK` and distinguishes raw and datagram ICMP
sockets. It also checks queue lengths, `SO_REUSEADDR`, peer credentials
and file descriptor passing. Pathname sockets require a filesystem that
supports socket nodes. Abstract names and socket pairs work without one.

For a load test, run `stress-ng --sock 1 -t 30s --metrics-brief` and repeat
with `--sock-if lo`. Check for nonzero operations and no worker failure lines
even if the supervisor exits successfully. Use `--sockpair 1` for UNIX IPC.

For a mixed terminal and socket test, use a stress-ng build with both
the PTY and epoll stressors enabled. Some musl packages skip these tests.

```sh
stress-ng --sockfd 4 --sock 2 --pty 4 --pty-max 16 \
    --timer 1 --timer-freq 100 --epoll 1 -t 10s --metrics-brief
```

Expect 12 workers to pass, zero skipped or failed workers and nonzero
operation counts for all five stressors. To check interactive terminal I/O,
attach to a detached tmux or screen session from the console, run
`echo $((21+21))`, confirm that the pane displays `42` and detach again.

For the TCP regression test, boot a fresh Linux image with
`cargo krun --release --forward 18080:8080 --work-dir /tmp/neoos-tcp`.
Run `/bin/tcp` in the guest. After it prints `TCP listening on 8080`, run
`printf ping | nc -w 3 127.0.0.1 18080` on the host. Expect `pong` on the
host and `TCP test PASSED` in the guest.

Run `/bin/sigint` in the foreground and press Ctrl+C when prompted.
Expect `SIGINT test PASSED` after the handler interrupts a blocking read.
To check the default action, run `/busybox sleep 90`, press Ctrl+C, then
run `echo $?` in the shell. The exit status should be `130`.
