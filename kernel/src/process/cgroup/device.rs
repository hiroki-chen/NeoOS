//! The eBPF programs that container runtimes attach to a cgroup to decide
//! about access to devices. This covers arithmetic, forward branches and
//! loads from the context. There are no maps, helpers, stack or loops, so a
//! verified program always terminates.
use crate::{
    error::{Errno, KResult},
    process::credentials,
    sync::mutex::SpinLockNoInterrupt as Mutex,
    vfs::{self, FileType, Metadata},
};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};

/// Loaded programs by ID. Later commands look up the filters of a group here.
static PROGRAMS: Mutex<BTreeMap<u32, Weak<Program>>> = Mutex::new(BTreeMap::new());

const BLOCK: u16 = 1;
const CHAR: u16 = 2;
const MKNOD: u16 = 1;
const READ: u16 = 2;
const WRITE: u16 = 4;
pub(crate) const MAX_INSTRUCTIONS: usize = 4096;

#[derive(Clone, Copy)]
pub(crate) struct Access {
    pub kind: u16,
    pub access: u16,
    pub major: u32,
    pub minor: u32,
}

impl Access {
    pub fn new(meta: &Metadata, want: u16) -> Self {
        let mut access = 0;
        if want & credentials::READ != 0 {
            access |= READ;
        }
        if want & credentials::WRITE != 0 {
            access |= WRITE;
        }
        Self {
            access,
            ..Self::mknod(meta.type_ == FileType::BlockDevice, meta.rdev)
        }
    }

    pub fn mknod(block: bool, number: usize) -> Self {
        Self {
            kind: if block { BLOCK } else { CHAR },
            access: MKNOD,
            major: vfs::major(number),
            minor: vfs::minor(number),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Insn {
    code: u8,
    dst: usize,
    src: usize,
    off: i16,
    imm: i32,
}

#[derive(Debug)]
pub(crate) struct Program {
    pub id: u32,
    insns: Box<[Insn]>,
}

const ALU: u8 = 4;
const JMP: u8 = 5;
const JMP32: u8 = 6;
const ALU64: u8 = 7;
const LOAD_WORD: u8 = 0x61; // LDX | MEM | W
const MOV64_REG: u8 = 0xbf;
const JUMP: u8 = 0x05;
const EXIT: u8 = 0x95;

impl Insn {
    fn new(raw: u64) -> Self {
        let [code, regs, o0, o1, i0, i1, i2, i3] = raw.to_le_bytes();
        Self {
            code,
            dst: usize::from(regs & 15),
            src: usize::from(regs >> 4),
            off: i16::from_le_bytes([o0, o1]),
            imm: i32::from_le_bytes([i0, i1, i2, i3]),
        }
    }

    fn class(&self) -> u8 {
        self.code & 7
    }

    fn op(&self) -> u8 {
        self.code & 0xf0
    }

    fn uses_src(&self) -> bool {
        self.code & 8 != 0
    }
}

/// What is known about the registers before an instruction. Each bit stands
/// for a register that is initialized on all paths leading there.
#[derive(Clone, Copy, PartialEq)]
struct Registers {
    scalar: u16,
    context: u16,
}

impl Drop for Program {
    fn drop(&mut self) {
        PROGRAMS.lock().remove(&self.id);
    }
}

impl Program {
    pub fn load(raw: &[u64]) -> KResult<Arc<Self>> {
        let insns = Self::verify(raw).ok_or(Errno::EINVAL)?;
        let mut programs = PROGRAMS.lock();
        let id = programs.last_key_value().map_or(1, |(id, _)| id + 1);
        let program = Arc::new(Self { id, insns });
        programs.insert(id, Arc::downgrade(&program));
        Ok(program)
    }

    pub fn find(id: u32) -> Option<Arc<Self>> {
        PROGRAMS.lock().get(&id)?.upgrade()
    }

    /// Returns None for anything outside of the supported subset.
    fn verify(raw: &[u64]) -> Option<Box<[Insn]>> {
        if raw.is_empty() || raw.len() > MAX_INSTRUCTIONS {
            return None;
        }
        let insns: Vec<_> = raw.iter().copied().map(Insn::new).collect();
        let mut known: Vec<Option<Registers>> = vec![None; insns.len()];
        known[0] = Some(Registers {
            scalar: 0,
            context: 1 << 1,
        });
        // All branches go forward, so one pass sees every predecessor first.
        for (pc, insn) in insns.iter().enumerate() {
            // Like Linux, reject unreachable instructions.
            let mut regs = known[pc]?;
            // R10 would be the stack frame.
            if insn.dst > 9 || insn.src > 9 {
                return None;
            }
            let (dst, src) = (1u16 << insn.dst, 1u16 << insn.src);
            let mut branch = None;
            let mut falls_through = true;
            match insn.class() {
                _ if insn.code == LOAD_WORD => {
                    if regs.context & src == 0 || !matches!(insn.off, 0 | 4 | 8) || insn.imm != 0 {
                        return None;
                    }
                    regs.scalar |= dst;
                    regs.context &= !dst;
                }
                _ if insn.code == EXIT => {
                    if regs.scalar & 1 == 0 || insn.dst != 0 || insn.src != 0 {
                        return None;
                    }
                    falls_through = false;
                }
                _ if insn.code == JUMP => {
                    branch = Some(insn.off);
                    falls_through = false;
                }
                ALU | ALU64 => {
                    let mov = insn.op() == 0xb0;
                    let neg = insn.op() == 0x80;
                    // No division, modulo or byte swaps.
                    if !matches!(insn.op(), 0x00..=0x20 | 0x40..=0x80 | 0xa0..=0xc0)
                        || insn.off != 0
                        || (neg && insn.uses_src())
                        || (!insn.uses_src() && insn.src != 0)
                        || (insn.uses_src() && insn.imm != 0)
                        || (!mov && regs.scalar & dst == 0)
                    {
                        return None;
                    }
                    if insn.code == MOV64_REG && regs.context & src != 0 {
                        regs.context |= dst;
                        regs.scalar &= !dst;
                    } else {
                        if insn.uses_src() && regs.scalar & src == 0 {
                            return None;
                        }
                        regs.scalar |= dst;
                        regs.context &= !dst;
                    }
                }
                JMP | JMP32 => {
                    if !matches!(insn.op(), 0x10..=0x70 | 0xa0..=0xd0)
                        || regs.scalar & dst == 0
                        || (insn.uses_src() && (regs.scalar & src == 0 || insn.imm != 0))
                        || (!insn.uses_src() && insn.src != 0)
                    {
                        return None;
                    }
                    branch = Some(insn.off);
                }
                _ => return None,
            }
            let target = match branch {
                Some(off) => Some(pc + 1 + usize::try_from(off).ok()?),
                None => None,
            };
            for next in [target, falls_through.then_some(pc + 1)] {
                let Some(next) = next else { continue };
                // Execution must not run past the end.
                let slot = known.get_mut(next)?;
                let merged = slot.map_or(regs, |old| Registers {
                    scalar: old.scalar & regs.scalar,
                    context: old.context & regs.context,
                });
                *slot = Some(merged);
            }
        }
        Some(insns.into())
    }

    pub fn len(&self) -> usize {
        self.insns.len()
    }

    pub fn allows(&self, access: Access) -> bool {
        let context = [
            u32::from(access.access) << 16 | u32::from(access.kind),
            access.major,
            access.minor,
        ];
        self.run(context) != 0
    }

    fn run(&self, context: [u32; 3]) -> u32 {
        let mut regs = [0u64; 10];
        let mut pc = 0;
        // Verification rules out a missing instruction. Deny access anyway.
        while let Some(insn) = self.insns.get(pc) {
            pc += 1;
            let source = if insn.uses_src() {
                regs[insn.src]
            } else {
                insn.imm as i64 as u64
            };
            match insn.class() {
                _ if insn.code == LOAD_WORD => {
                    let word = context.get(insn.off as usize / 4).copied();
                    regs[insn.dst] = word.unwrap_or(0).into();
                }
                _ if insn.code == EXIT => return regs[0] as u32,
                ALU64 => regs[insn.dst] = arithmetic(insn.op(), regs[insn.dst], source, 64),
                ALU => {
                    let (a, b) = (regs[insn.dst] as u32, source as u32);
                    regs[insn.dst] = arithmetic(insn.op(), a.into(), b.into(), 32) as u32 as u64;
                }
                class => {
                    let (a, b) = if class == JMP32 {
                        // Keep the sign for the signed comparisons.
                        let extend = |v: u64| v as i32 as i64 as u64;
                        (extend(regs[insn.dst]), extend(source))
                    } else {
                        (regs[insn.dst], source)
                    };
                    if taken(insn.op(), a, b) {
                        pc += insn.off as usize;
                    }
                }
            }
        }
        0
    }
}

fn arithmetic(op: u8, a: u64, b: u64, bits: u32) -> u64 {
    let shift = b as u32 & (bits - 1);
    match op {
        0x00 => a.wrapping_add(b),
        0x10 => a.wrapping_sub(b),
        0x20 => a.wrapping_mul(b),
        0x40 => a | b,
        0x50 => a & b,
        0x60 => a << shift,
        0x70 => a >> shift,
        0x80 => a.wrapping_neg(),
        0xa0 => a ^ b,
        0xb0 => b,
        _ if bits == 32 => (a as i32 >> shift) as u64,
        _ => (a as i64 >> shift) as u64,
    }
}

fn taken(op: u8, a: u64, b: u64) -> bool {
    let (sa, sb) = (a as i64, b as i64);
    match op {
        0x00 => true,
        0x10 => a == b,
        0x20 => a > b,
        0x30 => a >= b,
        0x40 => a & b != 0,
        0x50 => a != b,
        0x60 => sa > sb,
        0x70 => sa >= sb,
        0xa0 => a < b,
        0xb0 => a <= b,
        0xc0 => sa < sb,
        _ => sa <= sb,
    }
}
