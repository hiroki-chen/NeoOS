//! A wrapper for raw pointer.

use core::{ffi::CStr, marker::PhantomData};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use crate::{
    error::{Errno, KResult},
    memory::{copy_from_user, copy_to_user},
};

/// A workaround for sending and syncing raw pointers between different threads because compile rejects sending something
/// like `*const c_void` to another thread, although, in fact, it is safe to do so.
///
/// This struct eliminates the annoying compiler error.
///
/// # Examples
///
/// ```
/// let mut v = vec![1, 2, 3];
/// let ptr = Ptr::new(v.as_mut_ptr());
///
/// // You can play with the pointer.
/// let res = some_async_function(ptr).await;
/// ```
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Ptr<T>
where
    T: Sized,
{
    ptr: u64,
    _marker: PhantomData<T>,
}

unsafe impl<T> Send for Ptr<T> {}
unsafe impl<T> Sync for Ptr<T> {}

impl<T> Ptr<T>
where
    T: Sized,
{
    /// Constructs a pointer wrapper from a given address.
    pub fn new(raw_ptr: u64) -> Self {
        Self {
            ptr: raw_ptr,
            _marker: PhantomData,
        }
    }

    /// Returns `true` if the pointer is null.
    ///
    /// Note that unsized types have many possible null pointers, as only the
    /// raw data pointer is considered, not their length, vtable, etc.
    /// Therefore, two pointers that are null may still not compare equal to
    /// each other.
    ///
    /// ## Behavior during const evaluation
    ///
    /// When this function is used during const evaluation, it may return `false` for pointers
    /// that turn out to be null at runtime. Specifically, when a pointer to some memory
    /// is offset beyond its bounds in such a way that the resulting pointer is null,
    /// the function will still return `false`. There is no way for CTFE to know
    /// the absolute position of that memory, so we cannot tell if the pointer is
    /// null or not.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut s = [1, 2, 3];
    /// let ptr = Ptr::new(s.as_mut_ptr());
    /// assert!(!ptr.is_null());
    /// ```
    pub fn is_null(&self) -> bool {
        self.ptr == 0
    }

    pub unsafe fn add(&self, count: usize) -> Self {
        Self {
            ptr: self.ptr + (count * core::mem::size_of::<T>()) as u64,
            _marker: self._marker,
        }
    }

    /// Reads from this pointer. If the pointer is invalid, an error will be reported.
    pub unsafe fn read(&self) -> KResult<T> {
        copy_from_user(self.ptr as _)
    }

    /// Writes to thie pointer.
    pub unsafe fn write(&self, data: T) -> KResult<()> {
        copy_to_user(&data as *const T, self.ptr as _)
    }

    pub fn as_ptr(&self) -> *const T {
        self.ptr as _
    }

    pub fn as_mut_ptr(&self) -> *mut T {
        self.ptr as _
    }

    /// Writes a Rust-style string into the buffer pointed by this pointer. Appends a null byte `\0` to the end
    /// of the target buffer area.
    ///
    /// # Safety
    ///
    /// Similar to other pointer-manipulating functions, this function is unsafe because there is no guarantee that
    /// the buffer pointed by this pointer is valid. Any incautios use of the function can cause undefined behavior.
    /// It is recommended that the caller always check the pointer before use.
    pub unsafe fn write_c_string(&self, src: &str) {
        (self.ptr as *mut u8).copy_from(src.as_ptr(), src.len());
        // Write a null byte to the end of the buffer.
        (self.ptr as *mut u8).add(src.len()).write(0u8);
    }

    /// Writes a byte array to the area pointed by this pointer.
    pub unsafe fn write_slice(&self, src: &[T]) {
        core::ptr::copy(src.as_ptr(), self.ptr as _, src.len());
    }
}

impl Ptr<u8> {
    /// The limit includes the terminating NUL. Never scan beyond the budget
    /// while collecting a string from a potentially unterminated user buffer.
    fn read_c_string(&self, limit: usize) -> KResult<String> {
        let mut bytes = Vec::new();
        for offset in 0..limit {
            let addr = self.as_ptr().wrapping_add(offset);
            let byte = unsafe { copy_from_user(addr) }.map_err(|_| Errno::EFAULT)?;
            if byte == 0 {
                return String::from_utf8(bytes).map_err(|_| Errno::EFAULT);
            }
            bytes.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
            bytes.push(byte);
        }
        Err(Errno::E2BIG)
    }

    /// Charge strings, NULs and their pointer slots to one argv/envp budget.
    pub fn read_c_string_array(
        &self,
        remaining: &mut usize,
        max_string: usize,
    ) -> KResult<Vec<String>> {
        let mut strings = Vec::new();
        if self.is_null() {
            return Ok(strings);
        }
        const WORD: usize = core::mem::size_of::<usize>();
        // Read as bytes so an unaligned user pointer array is valid too.
        let mut cursor = self.as_ptr().cast::<[u8; WORD]>();
        loop {
            let bytes = unsafe { copy_from_user(cursor) }.map_err(|_| Errno::EFAULT)?;
            let addr = usize::from_ne_bytes(bytes);
            if addr == 0 {
                return Ok(strings);
            }
            let available = remaining.checked_sub(WORD).ok_or(Errno::E2BIG)?;
            let s = Ptr::new(addr as u64).read_c_string(available.min(max_string))?;
            *remaining = available - (s.len() + 1);
            strings.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
            strings.push(s);
            cursor = cursor.wrapping_add(1);
        }
    }
}

impl<T> Default for Ptr<T> {
    fn default() -> Self {
        Self {
            ptr: 0,
            _marker: PhantomData,
        }
    }
}

impl ToString for Ptr<u8> {
    /// Implements the `to_string` method for a pointer that points to a byte array. Note however, that this function
    /// assumes the pointer points to a canonical C-char array that ends with a null terminator `\0`.
    ///
    /// This function returns an empty string if the pointer is invalid.
    ///
    /// # Examples
    ///
    ///```
    /// let bytes = [0x41, 0x41, 0x41, 0x41, 0x0, 0x0, 0x0];
    /// let ptr = Ptr::<u8>::new_from_const(bytes.as_ptr());
    /// println!("{}", ptr.to_string());
    ///```
    fn to_string(&self) -> String {
        unsafe {
            CStr::from_ptr(self.ptr as _)
                .to_str()
                .unwrap_or_default()
                .to_string()
        }
    }
}
