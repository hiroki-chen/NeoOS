//! Linux memory counters used by BusyBox free, in KiB.
use crate::{arch::PAGE_SIZE, process::thread::THREAD_TABLE};
use alloc::{collections::BTreeMap, format, string::String, sync::Arc};

pub(super) fn render() -> String {
    // Collect each live address space once. Do not hold the thread table
    // or a process lock while inspecting the target page tables.
    let spaces: BTreeMap<_, _> = THREAD_TABLE
        .read()
        .values()
        .map(|thread| {
            let vm = thread.vm();
            (Arc::as_ptr(&vm), vm)
        })
        .collect();
    let (mut anonymous, mut mapped) = (0, 0);
    for space in spaces.into_values() {
        let usage = space.lock().usage();
        anonymous += usage.resident - usage.file_resident;
        mapped += usage.file_resident;
    }
    let (total, free) = crate::memory::physical_memory_bytes();
    // NeoOS has no swap or reclaimable page cache. Only frames ready for
    // immediate allocation contribute to MemAvailable. As in Linux, files
    // in memory count as cached.
    format!(
        "MemTotal:       {:>10} kB\n\
         MemFree:        {free:>10} kB\n\
         MemAvailable:   {free:>10} kB\n\
         Buffers:                 0 kB\n\
         Cached:         {shmem:>10} kB\n\
         SwapCached:              0 kB\n\
         SwapTotal:               0 kB\n\
         SwapFree:                0 kB\n\
         AnonPages:      {anon:>10} kB\n\
         Mapped:         {mapped:>10} kB\n\
         Shmem:          {shmem:>10} kB\n\
         SReclaimable:            0 kB\n",
        total / 1024,
        free = free / 1024,
        shmem = crate::fs::tmpfs::used() / 1024,
        anon = anonymous * (PAGE_SIZE / 1024) as u64,
        mapped = mapped * (PAGE_SIZE / 1024) as u64,
    )
}
