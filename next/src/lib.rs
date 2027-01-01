//! NeXT v1. Implement [`Extension`] for boot-lifetime state and optionally
//! [`CharDevice`] for a devfs node. Device callbacks are serialized per
//! module. [`trace::TraceProgram`] callbacks can run concurrently on different
//! CPUs. All callbacks run in kernel context and must not block or panic.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[doc(hidden)]
pub mod abi;
pub mod trace;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    Io = 5,
    Invalid = 22,
    NoSpace = 28,
    Unsupported = 95,
}

pub type Result<T> = core::result::Result<T, Error>;

/// Services provided by the running kernel. Can be saved in module state.
#[derive(Clone, Copy)]
pub struct Host {
    clock: extern "C" fn() -> u64,
}

impl Host {
    pub fn monotonic_ns(self) -> u64 {
        (self.clock)()
    }
}

/// The returned value lives in kernel-owned storage until shutdown.
/// State may occupy at most 4096 bytes, with alignment at most 8.
pub trait Extension: Sized + Send + 'static {
    fn start(host: Host) -> Result<Self>;
}

/// One device per module. Each open description maintains its own offset.
/// Return a short count when needed, and zero at end of input.
pub trait CharDevice: Extension {
    fn read(&mut self, _offset: u64, _dst: &mut [u8]) -> Result<usize> {
        Err(Error::Unsupported)
    }

    fn write(&mut self, _offset: u64, _src: &[u8]) -> Result<usize> {
        Err(Error::Unsupported)
    }
}

#[doc(hidden)]
pub mod export {
    use super::*;

    /// # Safety
    /// The kernel supplies the v1 request and valid aligned state storage.
    /// START initializes it exactly once before any I/O. Calls must be
    /// serialized, and data and state must be disjoint for the entire call.
    #[inline(always)]
    pub unsafe fn dispatch<T: Extension>(
        ptr: *const abi::Request,
        io: impl FnOnce(&mut T, u16, u64, &mut [u8]) -> Result<usize>,
    ) -> i64 {
        let req = unsafe { &*ptr };
        if req.abi != abi::ABI
            || req.len > abi::MAX_TRANSFER
            || (req.state_capacity as usize) < core::mem::size_of::<T>()
        {
            return -(Error::Invalid as i64);
        }
        let state = req.state.cast::<T>();
        let result = if req.op == abi::START {
            T::start(Host {
                clock: req.monotonic_ns,
            })
            .map(|value| {
                unsafe { state.write(value) };
                0
            })
        } else {
            let buf = unsafe { core::slice::from_raw_parts_mut(req.data, req.len) };
            io(unsafe { &mut *state }, req.op, req.offset, buf)
        };
        match result {
            Ok(n) if n <= req.len => n as i64,
            Ok(_) => -(Error::Io as i64),
            Err(e) => -(e as i64),
        }
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __next_image {
    ($meta:expr, |$req:ident| $body:block) => {
        #[used]
        #[unsafe(link_section = ".next.meta")]
        static NEXT_META: $crate::abi::Metadata = $meta;

        #[unsafe(no_mangle)]
        unsafe extern "C" fn next_entry($req: *const $crate::abi::Request) -> i64 $body

        #[cfg(target_os = "none")]
        #[panic_handler]
        fn next_panic(_: &core::panic::PanicInfo<'_>) -> ! {
            // Native modules cannot unwind across the kernel ABI.
            unsafe { core::arch::asm!("ud2", options(noreturn, nostack)) }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __next_export {
    ($name:literal, $ty:ty, $character:expr, $io:expr) => {
        $crate::__next_image!(
            $crate::abi::Metadata::new::<$ty>($name, $character),
            |req| {
                let io: fn(&mut $ty, u16, u64, &mut [u8]) -> $crate::Result<usize> = $io;
                unsafe { $crate::export::dispatch::<$ty>(req, io) }
            }
        );
    };
}

/// Register an extension without a device node.
#[macro_export]
macro_rules! extension {
    ($name:literal, $ty:ty) => {
        $crate::__next_export!($name, $ty, false, |_, _, _, _| Err(
            $crate::Error::Unsupported
        ));
    };
}

/// Register a character device at `/dev/<name>`.
#[macro_export]
macro_rules! character_device {
    ($name:literal, $ty:ty) => {
        $crate::__next_export!($name, $ty, true, |state, op, offset, buf| match op {
            $crate::abi::READ => <$ty as $crate::CharDevice>::read(state, offset, buf),
            $crate::abi::WRITE => <$ty as $crate::CharDevice>::write(state, offset, buf),
            _ => Err($crate::Error::Unsupported),
        });
    };
}

#[cfg(test)]
mod tests;
