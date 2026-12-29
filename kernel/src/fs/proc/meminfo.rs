//! Linux memory counters used by BusyBox free, in KiB.
use alloc::{format, string::String};

pub(super) fn render() -> String {
    let (total, free) = crate::memory::physical_memory_bytes();
    // NeoOS has no swap or reclaimable page cache. Only frames ready for
    // immediate allocation contribute to MemAvailable.
    format!(
        "MemTotal:       {:>10} kB\n\
         MemFree:        {free:>10} kB\n\
         MemAvailable:   {free:>10} kB\n\
         Buffers:                 0 kB\n\
         Cached:                  0 kB\n\
         SwapCached:              0 kB\n\
         SwapTotal:               0 kB\n\
         SwapFree:                0 kB\n\
         Shmem:                   0 kB\n\
         SReclaimable:            0 kB\n",
        total / 1024,
        free = free / 1024,
    )
}
