/// External functions that drivers must use
pub trait Provider {
    /// Page size (usually 4K)
    const PAGE_SIZE: usize;

    /// Allocate consequent physical memory for DMA.
    /// Return (`virtual address`, `physical address`).
    /// The address is page aligned.
    fn alloc_dma(size: usize) -> (usize, usize);

    /// Optional larger transfers may fall back to the normal DMA size.
    fn try_alloc_dma(_size: usize) -> Option<(usize, usize)> {
        None
    }

    /// Deallocate DMA
    fn dealloc_dma(vaddr: usize, size: usize);
}
