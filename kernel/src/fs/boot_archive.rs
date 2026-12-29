//! Linux hosts without an APFS write driver can place a ustar archive
//! immediately after the container. Only import into a freshly formatted root.
use super::apfs::{AppleFileSystemInode, Device};
use crate::error::{fserror_to_kerror, Errno, KResult};
use alloc::sync::Arc;
use rcore_fs::vfs::{FileType, INode};

fn field(bytes: &[u8]) -> KResult<&str> {
    core::str::from_utf8(bytes.split(|&b| b == 0).next().unwrap()).map_err(|_| Errno::EINVAL)
}

fn octal(bytes: &[u8]) -> KResult<usize> {
    usize::from_str_radix(field(bytes)?.trim(), 8).map_err(|_| Errno::EINVAL)
}

pub fn import(device: &dyn Device, offset: usize, root: &Arc<dyn INode>) -> KResult<()> {
    let mut header = [0; 512];
    if device.read_buf_at(offset, &mut header)? != 512 || &header[..8] != b"NEOTAR01" {
        return Ok(());
    }
    let size = usize::from_le_bytes(header[8..16].try_into().unwrap());
    if size > 64 * 1024 * 1024 {
        return Err(Errno::EINVAL);
    }
    let mut pos = offset.checked_add(512).ok_or(Errno::EOVERFLOW)?;
    let end = pos.checked_add(size).ok_or(Errno::EOVERFLOW)?;
    while end - pos >= 512 {
        if device.read_buf_at(pos, &mut header)? != 512 {
            return Err(Errno::EIO);
        }
        pos += 512;
        if header == [0; 512] {
            return Ok(());
        }
        let checksum: usize = header
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    b as usize
                }
            })
            .sum();
        if &header[257..263] != b"ustar\0"
            || header[345] != 0
            || checksum != octal(&header[148..156])?
        {
            return Err(Errno::EINVAL);
        }
        let len = octal(&header[124..136])?;
        let ty = match header[156] {
            b'0' => FileType::File,
            b'5' if len == 0 => FileType::Dir,
            _ => return Err(Errno::EINVAL),
        };
        if len > end - pos || len.next_multiple_of(512) > end - pos {
            return Err(Errno::EINVAL);
        }
        let path = field(&header[..100])?
            .strip_prefix("./")
            .ok_or(Errno::EINVAL)?
            .trim_end_matches('/');
        if path.is_empty() && ty == FileType::Dir {
            continue;
        }
        let mut parts = path.split('/');
        if parts.clone().any(|p| matches!(p, "" | "." | "..")) {
            return Err(Errno::EINVAL);
        }
        let name = parts.next_back().ok_or(Errno::EINVAL)?;
        let mut parent = root.clone();
        for part in parts {
            parent = parent.find(part).map_err(fserror_to_kerror)?;
        }
        let inode = parent
            .create(name, ty, octal(&header[100..108])? as u32 & 0o777)
            .map_err(fserror_to_kerror)?;
        if path == "busybox" && len <= 2 * 1024 * 1024 {
            // Every applet starts the same program. Keep this one bounded
            // executable hot, especially on the emulated AHCI controller.
            let mut buf = alloc::vec![0; 16 * 1024];
            for offset in (0..len).step_by(buf.len()) {
                let n = (len - offset).min(buf.len());
                if device.read_buf_at(pos + offset, &mut buf[..n])? != n
                    || inode
                        .write_at(offset, &buf[..n])
                        .map_err(fserror_to_kerror)?
                        != n
                {
                    return Err(Errno::EIO);
                }
            }
            pos += len.next_multiple_of(512);
        } else if len > 0 {
            // The archive stays outside the writable area for the entire mount.
            AppleFileSystemInode::map_disk_range(&inode, 0, pos, len).map_err(fserror_to_kerror)?;
            pos += len.next_multiple_of(512);
        }
    }
    Err(Errno::EINVAL)
}
