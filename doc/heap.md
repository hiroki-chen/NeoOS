# Kernel heap

[Boot storage](../kernel/src/heap.rs) supplies 16 MiB on x86-64 and
8 MiB on AArch64 virt. Apple starts without allocating. The x86-64 heap
can also borrow physical pages. Round the larger of size and alignment
up to a power of two, starting at eight bytes. Reallocation within a
class keeps the pointer. Zeroed allocation clears the requested bytes.

## Three layers

1. **[CPU caches](../kernel/src/sync/irq_alloc.rs).** Free to the
   current CPU. A release CAS publishes an address in an empty cell.
   An acquire exchange takes the current occupant before reading it.
   This also transfers batches of eight pages through 16 shared groups.
   The first page carries the other seven addresses. CPU and position
   are hints. After an interrupt, push skips occupied cells and pop
   skips holes. Both wrap at most once.
2. **Slabs.** Through 2 KiB, use slots in aligned 8 KiB slabs. Clearing
   a permanent bit for the class and address gives one consumer sole
   permission to follow links and take up to 16 slots. Producers prepend
   their own slots by release CAS. A repeated head is safe because they
   never read its successor. The consumer acquires the head on every
   attempt and republishes any remaining chain. On an empty chain the
   first producer publishes. Relaxed search counts increase before bit
   publication and decrease after a claim.
3. **[Page runs](../kernel/src/memory/runs.rs).** Larger blocks and new
   slabs use a tree with one free bit per page in 64-page leaves.
   Parents record the largest aligned order available. A completely
   free subtree lives at its root with zeroed descendants. Split on
   descent and coalesce on return. Search and claim share one lock per
   region, so a miss cannot observe a half-finished edit.

A slab consumer takes a live reference before removing slots. It becomes
the first slot's reference. Charge others before they escape. Cached
slots and producers still publishing also hold references. The final
acquire-release decrement gives up header access. To recycle, claim the
bit again by address and check for zero with an acquiring increment.
Even after reuse this protects the current slab of that class. A nonzero
count means republish and drop the extra reference.

## Frames and pressure

[Frame stacks](../kernel/src/memory/frames.rs) hold 64 frames per CPU
using release and acquire on individual cells. A refill claims 32 frames
in one mask when possible and expands it after unlocking. When at most
32 frames are free it requests one. Overflow returns the two halves
separately. Consecutive returns to the same leaf share one edit.

On shortage, drain all frame stacks and retry. Heap and frame requests
can both drain all heap caches, including slots in live slabs. Visit
every cell outside the run lock. In-flight batches belong to their
claimants. A miss describes one locked index at one instant. Other CPUs
can claim pages during a drain.

## Interrupts and bounds

Only runs use `SpinLockNoInterrupt`. Mask before acquiring, release before
restoring. An IRQ cannot interrupt its own lock holder. Boot and physical
locks never nest. No logging, allocation or callback runs inside.
Uncontended, the guard uses one acquire CAS and one release store.
Waiting with interrupts masked is unbounded if a vCPU pauses while
holding the lock or another CPU repeatedly wins it.

At the 1 TiB limit a path has 22 edges. A leaf summary takes up to six
pair reductions. Each row bounds one lock hold.

| Operation | Work |
| --- | --- |
| Aligned run | One search path and one edit path. A whole tree takes just the root. |
| Frame batch | Up to 32 masks, each with at most 22 steps to find it and 22 to update ancestors. |
| Exact DMA | An aligned search, up to 16 more masks (1,024 page bits), then at most 89 edit nodes along two boundary paths and their siblings. |

Exact DMA may cross aligned boundaries. Between chunks retain the longest
fit and trailing free span per alignment, reserving nothing. Any edit
invalidates all scans. A full pass takes at most 262,144 guards. Edits
can force repeated restarts.

## Memory limits

Per CPU, cache 32 slots per class through 2 KiB, 16 pages, eight 8 KiB,
four 16 KiB, two 32 KiB and two 64 KiB blocks. Shared caches hold 4,096
pages and 64 empty slabs. For 64 CPUs this totals **48.484375 MiB**,
or **184.5 MiB** if each of 288 small slots per CPU pins a different
otherwise empty slab. This excludes live clients, in-flight transfers
and 16 MiB of free frame stacks.

The BSP reserves metadata from the largest conventional range. Round
the physical span including holes up to a power of two. Spans of 8 and
64 GiB cost 493 and 4,557 pages. Boot fails if the range cannot hold
the index. [Memory counters](development.md#memory-and-filesystem-counters)
charge borrowed pages until the heap returns them.

## Host measurements

[Five alternating samples](heap-bench.md) against `d7eb64b` gave
1.30–3.16 times the frame throughput at 1, 4, 16 and 32 threads.
At 16 threads the heap handled 284 million 4 KiB pairs per second and
77 million with scattered returns of 256 pages per worker. The remote
free test lost 24%, 11% and 2% at 1, 4 and 32 threads respectively.
The one-thread case loops back locally.
