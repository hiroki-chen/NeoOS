//! The information is passed on to the user processes by binary loaders which are part of the kernel subsystem
//! itself; either built-in the kernel or a kernel module. Binary loaders convert a binary file, a program, into
//! a process on the system.

use crate::{
    arch::PAGE_SIZE,
    error::{Errno, KResult},
    memory::{USER_STACK_SIZE, USER_STACK_START},
};
use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};

pub const AT_PHDR: u8 = 3;
pub const AT_PHENT: u8 = 4;
pub const AT_PHNUM: u8 = 5;
pub const AT_PAGESZ: u8 = 6;
pub const AT_BASE: u8 = 7;
pub const AT_ENTRY: u8 = 9;
pub const AT_UID: u8 = 11;
pub const AT_EUID: u8 = 12;
pub const AT_GID: u8 = 13;
pub const AT_EGID: u8 = 14;
pub const AT_CLKTCK: u8 = 17;
pub const AT_SECURE: u8 = 23;
pub const AT_RANDOM: u8 = 25;
pub const AT_EXECFN: u8 = 31;

// Keep at least three quarters of the user stack free of argument data.
pub const ARG_MAX: usize = USER_STACK_SIZE / 4;
pub const MAX_ARG_STRLEN: usize = 32 * PAGE_SIZE;
const WORD: usize = core::mem::size_of::<usize>();
const RANDOM_BYTES: usize = 16;
const STACK_TOP: usize = USER_STACK_START + USER_STACK_SIZE;

/// The original exec path is independent of argv[0] and shebang expansion.
pub(crate) struct ExecArgs {
    pub filename: String,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
}

/// A checked x86-64 process entry stack. The same layout determines both
/// the pages to map and the addresses used by the writer.
pub(super) struct InitInfo {
    args: ExecArgs,
    pub(super) auxv: Arc<[u8]>,
    table_words: usize,
    sp: usize,
}

impl InitInfo {
    pub fn new(args: ExecArgs, auxv: BTreeMap<u8, usize>) -> KResult<Self> {
        // Shebang expansion can change the list after copying it from userspace.
        let count = args.argv.len() + args.envp.len();
        let mut bytes = count * WORD;
        for s in args.argv.iter().chain(&args.envp) {
            if s.len() >= MAX_ARG_STRLEN {
                return Err(Errno::E2BIG);
            }
            bytes += s.len() + 1;
            if bytes > ARG_MAX {
                return Err(Errno::E2BIG);
            }
        }

        // argc, both NULL pointers, auxv including AT_RANDOM, AT_EXECFN and AT_NULL.
        let extra_words = 3 + 2 * (auxv.len() + 3);
        let table_words = count + extra_words;
        let size = (bytes + extra_words * WORD + RANDOM_BYTES + args.filename.len() + 1)
            .next_multiple_of(16);
        if size > USER_STACK_SIZE {
            return Err(Errno::E2BIG);
        }
        // Save the same native ELF words we place on the stack. The final
        // two pointers address user storage, never the data stored there.
        let sp = STACK_TOP - size;
        let random = sp + table_words * WORD;
        let execfn = random + RANDOM_BYTES + (bytes - count * WORD);
        let auxv = auxv
            .into_iter()
            .map(|(key, value)| [key as usize, value])
            .chain([
                [AT_RANDOM as usize, random],
                [AT_EXECFN as usize, execfn],
                [0, 0],
            ])
            .flatten()
            .flat_map(usize::to_ne_bytes)
            .collect();
        Ok(Self {
            args,
            auxv,
            table_words,
            sp,
        })
    }

    pub fn stack_pointer(&self) -> usize {
        self.sp
    }

    /// # Safety
    /// The caller must exclusively own the mapped, writable range [sp, STACK_TOP)
    /// in the active address space until the stack has been initialized.
    pub unsafe fn write(&self) {
        let stack =
            unsafe { core::slice::from_raw_parts_mut(self.sp as *mut u8, STACK_TOP - self.sp) };
        let (table, data) = stack.split_at_mut(self.table_words * WORD);
        let (table, auxv) = table.split_at_mut(table.len() - self.auxv.len());
        auxv.copy_from_slice(&self.auxv);
        // sp is 16-byte aligned and the table is an integral number of words.
        let table = unsafe {
            core::slice::from_raw_parts_mut(table.as_mut_ptr().cast::<usize>(), table.len() / WORD)
        };
        table[0] = self.args.argv.len();
        let (argv, envp) = table[1..].split_at_mut(self.args.argv.len() + 1);
        let (random, strings) = data.split_at_mut(RANDOM_BYTES);
        crate::random::fill(random);

        // Write pointers directly into their final slots. No temporary
        // pointer vectors or extra copy of argv[0] are needed.
        let mut pos = 0;
        for (ptrs, list) in [(argv, &self.args.argv), (envp, &self.args.envp)] {
            for (ptr, value) in ptrs.iter_mut().zip(list) {
                *ptr = strings.as_ptr() as usize + pos;
                strings[pos..pos + value.len()].copy_from_slice(value.as_bytes());
                pos += value.len();
                strings[pos] = 0;
                pos += 1;
            }
            ptrs[list.len()] = 0;
        }

        let filename = self.args.filename.as_bytes();
        strings[pos..pos + filename.len()].copy_from_slice(filename);
        strings[pos + filename.len()] = 0;
    }
}
