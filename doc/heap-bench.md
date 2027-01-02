# Allocator host benchmarks

Run `sh tools/net/heap_bench.sh` and `sh tools/net/frame_bench.sh` from
the repository root. Each builds an offline harness under `target/`
using the kernel sources and the corresponding files at `d7eb64b`.
The worker threads alternate implementations between samples. Each
thread has a CPU number. The IRQ guard saves and restores thread-local
state and counts entries. Hardware interrupt latency is outside this test.

The tables give aggregate millions of allocation/free pairs per second
on a shared 64-CPU NeoOS guest. Each cell gives the median and range
of five 100 ms samples. The ratio divides the worktree median by the
base median. The timed suites took 27.54 and 18.21 seconds respectively,
each with a 60 second limit. Scheduling affects these short runs.

## Heap

Each sample uses a 64 MiB aligned arena. Pointers pass through a compiler
barrier. The harness leaves payloads untouched and excludes physical
growth. Small holds 32 objects of 24–193 bytes, page holds 16 pages,
and stack holds two naturally aligned 32 KiB blocks. Mixed holds 16
objects from 16 to 65,000 bytes. Both largest objects fit in the local
cache. Remote passes 128 objects of 64 bytes between neighbours and
includes barrier time. One thread passes to itself. Burst releases 256
pages per worker in a permutation.

The guard counted two entries per base pair. The worktree recorded
at most 0.000803 entries per pair across the heap samples.

| Workload | Threads | d7eb64b | Heap worktree | Ratio |
| --- | ---: | ---: | ---: | ---: |
| small | 1 | 23.62 (12.05–23.80) | 30.52 (16.94–36.03) | 1.29 |
| small | 4 | 87.23 (50.85–89.70) | 114.27 (88.90–134.49) | 1.31 |
| small | 16 | 319.86 (187.36–337.85) | 439.62 (346.58–452.10) | 1.37 |
| small | 32 | 536.23 (479.98–548.02) | 662.16 (568.61–682.86) | 1.23 |
| page | 1 | 23.26 (12.45–23.73) | 36.38 (17.37–36.54) | 1.56 |
| page | 4 | 46.88 (38.71–56.02) | 85.29 (70.07–133.94) | 1.82 |
| page | 16 | 174.74 (153.00–181.23) | 284.03 (271.09–304.08) | 1.63 |
| page | 32 | 281.83 (265.35–305.31) | 423.72 (388.42–530.20) | 1.50 |
| stack | 1 | 16.08 (8.29–16.12) | 34.81 (17.05–35.02) | 2.17 |
| stack | 4 | 0.57 (0.50–0.60) | 26.49 (25.03–28.23) | 46.24 |
| stack | 16 | 0.41 (0.34–0.42) | 202.65 (159.43–263.06) | 500.16 |
| stack | 32 | 0.32 (0.28–0.33) | 316.48 (268.09–330.79) | 979.19 |
| mixed | 1 | 25.52 (24.46–25.55) | 36.77 (36.61–37.05) | 1.44 |
| mixed | 4 | 1.93 (1.36–2.16) | 92.87 (72.36–106.40) | 48.20 |
| mixed | 16 | 1.31 (1.12–1.35) | 280.72 (226.54–289.08) | 213.47 |
| mixed | 32 | 0.96 (0.94–0.97) | 447.21 (393.23–475.08) | 468.11 |
| remote | 1 | 10.20 (9.73–11.05) | 7.78 (4.28–8.44) | 0.76 |
| remote | 4 | 3.34 (2.70–3.55) | 2.99 (2.36–3.88) | 0.89 |
| remote | 16 | 1.45 (1.42–1.47) | 1.49 (1.43–1.51) | 1.03 |
| remote | 32 | 1.35 (1.24–1.40) | 1.32 (1.22–1.38) | 0.98 |
| burst | 1 | 17.81 (8.73–17.87) | 20.41 (17.85–20.64) | 1.15 |
| burst | 4 | 3.39 (2.97–3.69) | 51.64 (43.85–52.24) | 15.25 |
| burst | 16 | 2.55 (1.93–2.81) | 76.86 (55.29–88.52) | 30.10 |
| burst | 32 | 0.60 (0.47–0.85) | 74.31 (67.18–98.37) | 124.81 |

## Physical frames

Each allocator has an 8 GiB range. A worker allocates a vector of 256
or 4,096 frames, then returns them in allocation order or a fixed shuffle.
The harness checks both free counts after every sample. The worktree
averaged about 0.047 and 0.062 IRQ guards per pair respectively,
compared with 2.047 and 2.062 in the base.

| Workload | Threads | d7eb64b | Heap worktree | Ratio |
| --- | ---: | ---: | ---: | ---: |
| ordered-256 | 1 | 9.12 (3.23–12.81) | 16.24 (10.41–19.40) | 1.78 |
| ordered-256 | 4 | 5.08 (3.71–5.56) | 10.37 (9.83–11.10) | 2.04 |
| ordered-256 | 16 | 3.51 (2.68–3.79) | 8.65 (7.72–9.27) | 2.46 |
| ordered-256 | 32 | 2.15 (2.05–2.30) | 6.78 (6.73–7.24) | 3.16 |
| random-256 | 1 | 12.83 (12.64–12.85) | 17.07 (15.46–17.09) | 1.33 |
| random-256 | 4 | 4.99 (3.74–4.99) | 9.35 (9.03–9.38) | 1.88 |
| random-256 | 16 | 3.53 (2.58–3.61) | 7.38 (7.24–7.45) | 2.09 |
| random-256 | 32 | 2.44 (2.11–2.59) | 6.14 (6.02–6.16) | 2.52 |
| ordered-4096 | 1 | 10.69 (5.21–11.13) | 17.27 (8.55–17.34) | 1.62 |
| ordered-4096 | 4 | 3.52 (3.00–3.85) | 8.27 (7.97–8.53) | 2.35 |
| ordered-4096 | 16 | 2.91 (2.17–2.94) | 7.04 (6.54–7.11) | 2.42 |
| ordered-4096 | 32 | 1.80 (1.74–1.93) | 5.52 (5.11–5.61) | 3.06 |
| random-4096 | 1 | 11.10 (10.14–11.15) | 14.38 (14.11–14.40) | 1.30 |
| random-4096 | 4 | 3.66 (2.95–3.84) | 6.05 (5.63–6.07) | 1.65 |
| random-4096 | 16 | 2.57 (2.02–2.68) | 4.37 (4.21–4.43) | 1.70 |
| random-4096 | 32 | 1.51 (1.40–1.59) | 3.42 (3.37–3.63) | 2.26 |

## Interrupt masking

A separate instrumented frame run read the x86 time stamp counter
immediately before acquiring the spinlock, after acquisition and after
the unlock store. For 4,096 frames the median of five sample means in
TSC ticks per guard was as follows. The probes add overhead and the
clock keeps running when the worker is descheduled.

| Return order | Threads | Acquisition | Critical section |
| --- | ---: | ---: | ---: |
| Ordered | 1 | 96 | 318 |
| Ordered | 32 | 187,118 | 5,077 |
| Shuffled | 1 | 101 | 817 |
| Shuffled | 32 | 329,409 | 9,879 |

## Correctness checks

Run `cargo test --manifest-path tools/Cargo.toml --workspace`. The
allocator tests include the kernel files directly. They check live
ranges and payloads, the last available run, complete recovery,
draining, DMA fits against a flat map and reentry during transfers.
The cache test nests a push or pop at each step and fills the cache
to capacity 1,000 times without a drain.

The [slab model](../tools/net/heap_model.rs) interleaves a single pop,
a two-slot pop with an immediate return, and another producer. It checks
ownership, stale reads, cycles and lost nodes. Exclusive consumption
passed all 2,516 paths. Disabling it produced 86,174 bad paths. This
tests instruction order and leaves weak-memory executions outside
the model.
