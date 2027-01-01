//! Linux x86-64 ELF images. Validate both files before replacing the old VM.

use core::{ffi::CStr, ops::Range};

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use goblin::{
    container::Ctx,
    elf::{
        header::{EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2LSB, EM_X86_64, ET_DYN, ET_EXEC},
        program_header::{PT_INTERP, PT_LOAD, PT_PHDR},
        Elf, Header, ProgramHeader,
    },
    elf64::{header::SIZEOF_EHDR, program_header::SIZEOF_PHDR},
};
use rcore_fs::vfs::INode;

use crate::{
    arch::{mm::paging::KernelPageTable, PAGE_SIZE},
    error::{fserror_to_kerror, Errno, KResult},
    memory::{KernelFrameAllocator, ELF_DEFAULT_ENTRY, USER_STACK_START},
    mm::{
        callback::{Backing, FileArenaCallback, FileMapMode},
        Arena, ArenaFlags, ArenaType, MemoryManager,
    },
    process::{
        credentials::Credentials,
        ld::{AT_BASE, AT_CLKTCK, AT_ENTRY, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM},
    },
};

const PAGE: u64 = PAGE_SIZE as u64;
const MAX_PHDR_BYTES: usize = 65536;
const PATH_MAX: u64 = 4096;

#[derive(Clone, Copy, PartialEq)]
pub enum ElfRole {
    Program,
    Interpreter,
}

pub struct ElfFile {
    pub entry: u64,
    program_headers: Vec<ProgramHeader>,
    inode: Arc<dyn INode>,
    phdr: Option<u64>,
    pub interpreter: Option<String>,
    pub bias: u64,
    pub range: Range<u64>,
}

/// Read only the requested structure, even if it crosses a page or follows
/// a large gap in the file. The caller bounds each allocation independently.
fn read_exact(inode: &dyn INode, size: u64, mut offset: u64, mut buf: &mut [u8]) -> KResult<u64> {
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

fn read_headers(inode: &dyn INode, size: u64) -> KResult<(Header, Vec<ProgramHeader>, u64)> {
    let mut buf = [0; SIZEOF_EHDR];
    read_exact(inode, size, 0, &mut buf)?;
    let header = Elf::parse_header(&buf).map_err(|_| Errno::ENOEXEC)?;
    let count = header.e_phnum as usize;
    let len = count * SIZEOF_PHDR;
    if header.e_ident[EI_CLASS] != ELFCLASS64
        || header.e_ident[EI_DATA] != ELFDATA2LSB
        || header.e_machine != EM_X86_64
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

fn read_interpreter(
    inode: &dyn INode,
    size: u64,
    headers: &[ProgramHeader],
    role: ElfRole,
) -> KResult<Option<String>> {
    let mut paths = headers.iter().filter(|ph| ph.p_type == PT_INTERP);
    let Some(ph) = paths.next() else {
        return Ok(None);
    };
    if role == ElfRole::Interpreter {
        return Err(Errno::ELIBBAD);
    }
    if paths.next().is_some() {
        return Err(Errno::EINVAL);
    }
    if !(2..=PATH_MAX).contains(&ph.p_filesz) {
        return Err(Errno::ENOEXEC);
    }
    let mut bytes = vec![0; ph.p_filesz as usize];
    read_exact(inode, size, ph.p_offset, &mut bytes)?;
    let path = CStr::from_bytes_with_nul(&bytes).map_err(|_| Errno::ENOEXEC)?;
    Ok(Some(path.to_str().map_err(|_| Errno::ENOEXEC)?.to_string()))
}

impl ElfFile {
    pub fn load(inode: &Arc<dyn INode>, creds: &Credentials, role: ElfRole) -> KResult<Self> {
        let meta = inode.metadata().map_err(fserror_to_kerror)?;
        creds.check_exec(&meta)?;
        Self::parse(inode, meta.size as u64, role).map_err(|err| match (role, err) {
            (ElfRole::Interpreter, Errno::ENOEXEC) => Errno::ELIBBAD,
            _ => err,
        })
    }

    fn parse(inode: &Arc<dyn INode>, size: u64, role: ElfRole) -> KResult<Self> {
        let (header, program_headers, phend) = read_headers(inode.as_ref(), size)?;
        let interpreter = read_interpreter(inode.as_ref(), size, &program_headers, role)?;
        let mut phdr = None;
        let mut align = PAGE;
        let mut start = u64::MAX;
        let mut end = 0;
        let mut executable_entry = false;
        for ph in program_headers.iter().filter(|ph| ph.p_type == PT_LOAD) {
            let file_end = ph.p_offset.checked_add(ph.p_filesz).ok_or(Errno::ENOEXEC)?;
            if ph.p_filesz > ph.p_memsz
                || (ph.p_filesz != 0 && file_end > size)
                || ph.p_offset.checked_add(ph.p_memsz).is_none()
            {
                return Err(Errno::ENOEXEC);
            }
            if ph.p_memsz == 0 {
                continue;
            }
            let segment_align = ph.p_align.max(PAGE);
            if (ph.p_align > 1 && !ph.p_align.is_power_of_two())
                || ph.p_offset % segment_align != ph.p_vaddr % segment_align
                || ph.p_vaddr < end
            {
                return Err(Errno::ENOEXEC);
            }
            align = align.max(segment_align);
            start = start.min(ph.p_vaddr & !(PAGE - 1));
            let limit = ph.p_vaddr.checked_add(ph.p_memsz).ok_or(Errno::ENOEXEC)?;
            end = limit.checked_next_multiple_of(PAGE).ok_or(Errno::ENOEXEC)?;
            executable_entry |= ph.is_executable() && (ph.p_vaddr..limit).contains(&header.e_entry);

            // AT_PHDR is an address in the main image. The containing LOAD
            // need not start at file offset zero and PT_PHDR is optional.
            if ph.p_offset <= header.e_phoff && phend <= file_end {
                phdr = Some(ph.p_vaddr + (header.e_phoff - ph.p_offset));
            }
        }
        if !executable_entry || (interpreter.is_some() && phdr.is_none()) {
            return Err(Errno::ENOEXEC);
        }
        if let Some(ph) = program_headers.iter().find(|h| h.p_type == PT_PHDR) {
            if phdr != Some(ph.p_vaddr) {
                return Err(Errno::ENOEXEC);
            }
        }

        // When invoked directly, ld-musl is itself an ET_DYN program with
        // no PT_INTERP. Keep the usual ET_EXEC addresses free in both cases.
        let top = USER_STACK_START as u64;
        let bias = match header.e_type {
            ET_DYN if interpreter.is_some() => ELF_DEFAULT_ENTRY.max(align),
            ET_DYN => top.checked_sub(end).ok_or(Errno::ENOMEM)? & !(align - 1),
            _ => 0,
        };
        if end > top || bias > top - end || start + bias == 0 {
            return Err(Errno::ENOMEM);
        }
        Ok(Self {
            entry: bias + header.e_entry,
            program_headers,
            inode: inode.clone(),
            phdr,
            interpreter,
            bias,
            range: start + bias..end + bias,
        })
    }

    /// A standalone loader ends at the stack. Leave space for the program
    /// it will map and for subsequent allocations below the loader.
    pub fn heap_start(&self) -> u64 {
        if self.bias != 0 && self.interpreter.is_none() {
            ELF_DEFAULT_ENTRY
        } else {
            self.range.end
        }
    }

    pub fn get_auxv(&self, interpreter_base: u64) -> BTreeMap<u8, usize> {
        let mut auxv = BTreeMap::from([
            (AT_BASE, interpreter_base as usize),
            (AT_ENTRY, self.entry as usize),
            (AT_PHENT, SIZEOF_PHDR),
            (AT_PHNUM, self.program_headers.len()),
            (AT_PAGESZ, PAGE_SIZE),
            (AT_CLKTCK, 100), // x86-64 USER_HZ, as in /proc/PID/stat.
        ]);
        if let Some(phdr) = self.phdr {
            auxv.insert(AT_PHDR, (self.bias + phdr) as usize);
        }
        auxv
    }

    /// Map both executables and interpreters by file offset. For musl's
    /// writable data segment the physical address differs by a page.
    pub fn map(&self, vm: &mut MemoryManager<KernelPageTable>, name: &str) {
        for ph in &self.program_headers {
            if ph.p_type == PT_LOAD && ph.p_memsz != 0 {
                // A loader may use padding at either end of a mapped page.
                // Keep file_end byte-precise so the BSS tail stays zeroed.
                let start = self.bias + ph.p_vaddr;
                vm.add(Arena {
                    range: start - start % PAGE..(start + ph.p_memsz).next_multiple_of(PAGE),
                    flags: ArenaFlags {
                        writable: ph.is_write(),
                        user_accessible: true,
                        non_executable: !ph.is_executable(),
                        mmio: 0,
                    },
                    backing: Backing::File(Box::new(FileArenaCallback {
                        file: self.inode.clone(),
                        mode: FileMapMode::Private,
                        mem_start: start,
                        file_start: ph.p_offset,
                        file_end: ph.p_offset + ph.p_filesz,
                        frame_allocator: KernelFrameAllocator,
                    })),
                    ty: ArenaType::Elf,
                    name: name.to_string().into(),
                });
            }
        }
    }
}
