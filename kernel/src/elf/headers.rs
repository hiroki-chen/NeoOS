//! Bounded ELF64 header reads shared by the demand-paged and early loaders.
use crate::error::{fserror_to_kerror, Errno, KResult};
use alloc::{vec, vec::Vec};
use goblin::{
    container::Ctx,
    elf::{
        header::{EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2LSB, ET_DYN, ET_EXEC},
        Elf, Header, ProgramHeader,
    },
    elf64::{header::SIZEOF_EHDR, program_header::SIZEOF_PHDR},
};
use rcore_fs::vfs::INode;

#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = goblin::elf::header::EM_X86_64;
#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = goblin::elf::header::EM_AARCH64;
const MAX_PHDR_BYTES: usize = 65536;

/// Read only the requested structure, even if it crosses a page or follows
/// a large gap in the file. The caller bounds each allocation independently.
pub(crate) fn read_exact(
    inode: &dyn INode,
    size: u64,
    mut offset: u64,
    mut buf: &mut [u8],
) -> KResult<u64> {
    let end = offset
        .checked_add(buf.len() as u64)
        .filter(|&end| end <= size)
        .ok_or(Errno::ENOEXEC)?;
    while !buf.is_empty() {
        let count = inode
            .read_at(offset as usize, buf)
            .map_err(fserror_to_kerror)?;
        if count == 0 {
            return Err(Errno::ENOEXEC);
        }
        offset += count as u64;
        buf = &mut buf[count..];
    }
    Ok(end)
}

pub(crate) fn read_headers(
    inode: &dyn INode,
    size: u64,
) -> KResult<(Header, Vec<ProgramHeader>, u64)> {
    let mut buf = [0; SIZEOF_EHDR];
    read_exact(inode, size, 0, &mut buf)?;
    let header = Elf::parse_header(&buf).map_err(|_| Errno::ENOEXEC)?;
    let count = header.e_phnum as usize;
    let len = count * SIZEOF_PHDR;
    if header.e_ident[EI_CLASS] != ELFCLASS64
        || header.e_ident[EI_DATA] != ELFDATA2LSB
        || header.e_machine != MACHINE
        || !matches!(header.e_type, ET_EXEC | ET_DYN)
        || header.e_ehsize as usize != SIZEOF_EHDR
        || header.e_phentsize as usize != SIZEOF_PHDR
        || len == 0
        || len > MAX_PHDR_BYTES
    {
        return Err(Errno::ENOEXEC);
    }
    let mut bytes = vec![0; len];
    let phend = read_exact(inode, size, header.e_phoff, &mut bytes)?;
    let program_headers =
        ProgramHeader::parse(&bytes, 0, count, Ctx::default()).map_err(|_| Errno::ENOEXEC)?;
    Ok((header, program_headers, phend))
}
