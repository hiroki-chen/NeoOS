//! AArch64 with 16 KiB pages and 47-bit addresses. One CPU so far. The boards
//! live in crate::platform.
use core::{
    arch::global_asm,
    fmt::{self, Debug, Formatter, LowerHex},
};

pub mod abi;
mod boot;
pub mod cpu;
pub mod debug;
pub mod interrupt;
pub mod mm;
pub(crate) mod mmio;
pub mod power;
pub mod signal;

global_asm!(include_str!("boot.S"));

pub const PAGE_SIZE: usize = mm::PAGE;
pub const PAGE_MASK: usize = !(PAGE_SIZE - 1);
/// The kernel image is a part of the direct map.
pub const KERNEL_BASE: u64 = PHYSICAL_MEMORY_START;
pub const KERNEL_HEAP_SIZE: usize = 0x0100_0000;
pub const PHYSICAL_MEMORY_START: u64 = mm::OFFSET as u64;
/// Exclusive end of the addresses that TTBR0 translates.
pub const USER_MEM_TOP: u64 = 1 << 47;

pub const BYTE_LEN: usize = size_of::<u8>();
pub const WORD_LEN: usize = size_of::<u16>();
pub const DWORD_LEN: usize = size_of::<u32>();
pub const QWORD_LEN: usize = size_of::<u64>();

macro_rules! address {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name(u64);

        impl $name {
            pub const fn new(addr: u64) -> Self {
                Self(addr)
            }

            pub const fn as_u64(self) -> u64 {
                self.0
            }

            pub const fn align_down(self, align: u64) -> Self {
                Self(self.0 & !(align - 1))
            }
        }

        impl Debug for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({:#x})"), self.0)
            }
        }

        impl LowerHex for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                LowerHex::fmt(&self.0, f)
            }
        }
    };
}

address!(
    /// A virtual address in either half of the address space.
    VirtAddr
);
address!(
    /// A physical address. The direct map covers all of them.
    PhysAddr
);
