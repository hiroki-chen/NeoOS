//! Linux ELF format parsing module.

use core::ffi::CStr;

use alloc::{boxed::Box, collections::BTreeMap, string::ToString, sync::Arc, vec, vec::Vec};
use goblin::{
    container::Ctx,
    elf::{Elf, Header, ProgramHeader},
};
use rcore_fs::vfs::INode;

use crate::{
    arch::{mm::paging::KernelPageTable, PAGE_SIZE},
    error::{fserror_to_kerror, Errno, KResult},
    function, kdebug, kerror,
    memory::KernelFrameAllocator,
    mm::{
        callback::{FileArenaCallback, FileMapMode},
        Arena, ArenaFlags, ArenaType, MemoryManager,
    },
    process::ld::{AT_ENTRY, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM},
};

pub struct ElfFile {
    header: Header,
    program_headers: Vec<ProgramHeader>,
    inode: Arc<dyn INode>,
    raw: Vec<u8>,
}

impl ElfFile {
    /// Loads the elf file from the memory. This only parses the header!
    pub fn load(inode: &Arc<dyn INode>) -> KResult<Self> {
        kdebug!("loading ELF header");

        let mut buf = vec![0u8; PAGE_SIZE];
        let size = inode.read_at(0, &mut buf).map_err(fserror_to_kerror)?;
        buf.truncate(size);
        if size < 64 {
            return Err(Errno::ENOEXEC);
        }

        let header = Elf::parse_header(&buf).map_err(|err| {
            kerror!("elf parsing failed. Error: {}", err.to_string());
            Errno::ENOEXEC
        })?;
        let ctx = Ctx::new(
            header.container().map_err(|_| Errno::ENOEXEC)?,
            header.endianness().map_err(|_| Errno::ENOEXEC)?,
        );

        // Check if the type is correct.
        let elf_type = header.e_type;
        if !matches!(elf_type, 2 | 3) {
            kerror!("unsupported ELF type. Should be shared object or executable. Got {elf_type}.");
            return Err(Errno::ENOEXEC);
        }

        // Check if the target architecture is correct.
        let arch = header.e_machine;
        if arch != 0x3e {
            kerror!("unsupported target architecture. Should be x86_64. Got {arch}.");
            return Err(Errno::ENOEXEC);
        }

        // Iterate all the program headers from the header.
        let program_headers =
            ProgramHeader::parse(&buf, header.e_phoff as _, header.e_phnum as _, ctx).map_err(
                |err| {
                    kerror!("cannot parse program headers. Err: {}", err.to_string());
                    Errno::ENOEXEC
                },
            )?;

        Ok(Self {
            header,
            program_headers,
            inode: inode.clone(),
            raw: buf,
        })
    }

    /// A nonzero PIE load bias keeps the null page unmapped.
    pub fn load_bias(&self) -> u64 {
        if self.header.e_type == goblin::elf::header::ET_DYN {
            0x400000
        } else {
            0
        }
    }

    /// Map both executables and interpreters by file offset. For musl's
    /// writable data segment the physical address differs by a page.
    pub fn map(&self, vm: &mut MemoryManager<KernelPageTable>, name: &str, base: u64) {
        for ph in &self.program_headers {
            if ph.p_type == goblin::elf::program_header::PT_LOAD && ph.p_memsz != 0 {
                // A loader may use padding at either end of a mapped page.
                // Keep file_end byte-precise so the BSS tail stays zeroed.
                let start = base + ph.p_vaddr;
                let page = PAGE_SIZE as u64;
                vm.add(Arena {
                    range: start - start % page..(start + ph.p_memsz).next_multiple_of(page),
                    flags: ArenaFlags {
                        writable: ph.is_write(),
                        user_accessible: true,
                        non_executable: !ph.is_executable(),
                        mmio: 0,
                    },
                    callback: Box::new(FileArenaCallback {
                        file: self.inode.clone(),
                        mode: FileMapMode::Private,
                        mem_start: base + ph.p_vaddr,
                        file_start: ph.p_offset,
                        file_end: ph.p_offset + ph.p_filesz,
                        frame_allocator: KernelFrameAllocator,
                    }),
                    ty: ArenaType::Elf,
                    name: name.into(),
                });
            }
        }
    }

    /// End of all loadable segments relative to the load bias.
    pub fn memsize(&self) -> KResult<u64> {
        let mut end = 0;
        for ph in self
            .program_headers
            .iter()
            .filter(|h| h.p_type == 1 && h.p_memsz != 0)
        {
            if ph.p_filesz > ph.p_memsz
                || ph.p_offset.checked_add(ph.p_filesz).is_none()
                || ph.p_offset % PAGE_SIZE as u64 != ph.p_vaddr % PAGE_SIZE as u64
                || ph.p_vaddr < end
            {
                return Err(Errno::EINVAL);
            }
            end = ph
                .p_vaddr
                .checked_add(ph.p_memsz)
                .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE as u64))
                .ok_or(Errno::EINVAL)?;
        }
        if end == 0 || self.entry_point() >= end {
            return Err(Errno::EINVAL);
        }
        Ok(end)
    }

    pub fn get_interpreter(&self) -> KResult<Option<&str>> {
        let Some(ph) = self.program_headers.iter().find(|h| h.p_type == 3) else {
            return Ok(None);
        };
        let end = ph.p_offset.checked_add(ph.p_filesz).ok_or(Errno::EINVAL)?;
        let bytes = self
            .raw
            .get(ph.p_offset as usize..end as usize)
            .ok_or(Errno::EINVAL)?;
        let path = CStr::from_bytes_with_nul(bytes).map_err(|_| Errno::EINVAL)?;
        Ok(Some(path.to_str().map_err(|_| Errno::EINVAL)?))
    }

    /// Constructs the auxiliary vector map.
    ///
    /// The auxiliary vector (aka auxv) is some memory near the start of a running ELF program's stack. Specifically,
    /// it's a sequence of pairs of either 64 bit or 32 bit unsigned ints. The two components of the pair form a key and
    /// a value.
    pub fn get_auxv(&self, base: u64) -> KResult<BTreeMap<u8, usize>> {
        let mut auxv = BTreeMap::new();
        let program_headers = &self.program_headers;

        match program_headers
            .iter()
            .find(|&program_header| program_header.p_type == 0x6)
        {
            Some(at_phdr) => {
                auxv.insert(AT_PHDR, (base + at_phdr.p_vaddr) as usize);
            }
            None => {
                if let Some(at_phdr) = program_headers.iter().find(|&program_header| {
                    program_header.p_type == 0x1 && program_header.p_offset == 0
                }) {
                    auxv.insert(
                        AT_PHDR,
                        (base + at_phdr.p_vaddr + self.header.e_phoff) as usize,
                    );
                }
            }
        }

        auxv.insert(AT_ENTRY, (base + self.entry_point()) as usize);
        auxv.insert(AT_PHENT, self.header.e_phentsize as usize);
        auxv.insert(AT_PHNUM, self.header.e_phnum as usize);
        auxv.insert(AT_PAGESZ, PAGE_SIZE);

        Ok(auxv)
    }

    /// Gets the entry point.
    #[inline]
    pub fn entry_point(&self) -> u64 {
        self.header.e_entry
    }
}
