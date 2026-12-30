//! This module implements IO related operations. Especially print.

use core::{
    ffi::{c_size_t, c_void},
    fmt::Arguments,
};

use alloc::{string::ToString, sync::Arc, vec::Vec};

use crate::{drivers::SERIAL_DRIVERS, error::KResult, process::thread::Thread};

/// COM1 is the terminal. Keep diagnostics on COM2 even while editing a line.
pub fn writefmt(arg: Arguments) {
    write_serial(1, arg.to_string().as_bytes());
}

pub fn write_serial(port: usize, bytes: &[u8]) {
    let driver = SERIAL_DRIVERS.read().get(port).cloned();
    if let Some(driver) = driver {
        driver.write(bytes);
    }
}

/// IoVec (short for "I/O vector") is a data structure used to describe a block of data to be read or written
/// by an I/O operation. It is similar to the struct iovec used by the writev system call in Unix-like operating
/// systems. One can check the header `sys/iovec.h` for more details.
#[derive(Debug)]
#[repr(C, align(8))]
pub struct IoVec {
    /// pointer to the start of the block of data
    pub iov_base: *const c_void,
    /// size of the block of data in bytes
    pub iov_len: c_size_t,
}

impl IoVec {
    /// Read all the buffers from this IoVec pointer. Note the parameter in the syscall is `struct iovec* iov`.
    /// So IoVec describes a seris of buffers!
    pub fn get_all_iovecs(
        thread: &Arc<Thread>,
        iov_ptr: *const Self,
        iov_count: usize,
    ) -> KResult<Vec<Vec<u8>>> {
        if iov_count == 0 {
            return Ok(Vec::new());
        }
        let io_vectors = thread
            .vm()
            .lock()
            .get_slice::<Self>(iov_ptr as u64, iov_count)?;

        let mut v = Vec::with_capacity(io_vectors.len());
        for iov in io_vectors.iter() {
            if iov.iov_len != 0 {
                let src = thread
                    .vm()
                    .lock()
                    .get_slice::<u8>(iov.iov_base as _, iov.iov_len)?;
                // Dereferencing a lazy user page may take the VM lock again.
                v.push(src.to_vec());
            }
        }

        Ok(v)
    }

    /// Writes all the buffers into the io vectors pointed by `iov_ptr`.
    pub fn write_all_iovecs(
        thread: &Arc<Thread>,
        iov_ptr: *const Self,
        iov_count: usize,
        buf: &[u8],
    ) -> KResult<usize> {
        if buf.is_empty() || iov_count == 0 {
            return Ok(0);
        }
        let io_vectors = thread
            .vm()
            .lock()
            .get_slice::<Self>(iov_ptr as u64, iov_count)?;
        let mut cur = 0usize;
        for iov in io_vectors.iter() {
            if cur == buf.len() {
                break;
            }
            let n = (buf.len() - cur).min(iov.iov_len);
            if n != 0 {
                let dst = thread
                    .vm()
                    .lock()
                    .get_mut_slice::<u8>(iov.iov_base as u64, n)?;
                dst.copy_from_slice(&buf[cur..cur + n]);
                cur += n;
            }
        }

        Ok(cur)
    }
}
