//! Classic BPF seccomp filters for the x86-64 syscall ABI. This interpreter
//! accepts only the instructions and return actions it can enforce. Programs
//! have no indirect loads or backward branches, and are verified after copy-in.
use super::{capabilities::SYS_ADMIN, thread::Thread};
use crate::error::{Errno, KResult};
use alloc::{sync::Arc, vec::Vec};

const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0;
const ERRNO: u32 = 0x0005_0000;
const ALLOW: u32 = 0x7fff_0000;
const ACTION: u32 = 0xffff_0000;
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const RET_K: u16 = 0x06;
const LD_ABS: u16 = 0x20;
const JA: u16 = 0x05;
const JEQ: u16 = 0x15;
const JGT: u16 = 0x25;
const JGE: u16 = 0x35;
const JSET: u16 = 0x45;
const MAX_INSNS: usize = 4096;

pub enum Verdict {
    Allow,
    Deny(u32),
    KillProcess,
    KillThread,
}

struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

fn supported(action: u32) -> bool {
    matches!(action, ALLOW | ERRNO | KILL_THREAD | KILL_PROCESS)
}

impl Insn {
    fn decode(bytes: &[u8], remaining: usize) -> KResult<Self> {
        let op = Self {
            code: u16::from_ne_bytes([bytes[0], bytes[1]]),
            jt: bytes[2],
            jf: bytes[3],
            k: u32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
        };
        let valid = match op.code {
            RET_K => supported(op.k & ACTION),
            LD_ABS => op.k < 64 && op.k % 4 == 0,
            JA => (op.k as usize) < remaining,
            JEQ | JGT | JGE | JSET => (op.jt.max(op.jf) as usize) < remaining,
            // LD IMM, ADD, SUB, MUL, OR, AND, XOR with immediate operand.
            0x00 | 0x04 | 0x14 | 0x24 | 0x44 | 0x54 | 0xa4 => true,
            0x64 | 0x74 => op.k < 32,
            0x34 | 0x94 => op.k != 0,
            _ => false,
        };
        if !valid || (remaining == 0 && op.code != RET_K) {
            return Err(Errno::EINVAL);
        }
        Ok(op)
    }
}

fn run(program: &[Insn], data: &[u32; 16]) -> u32 {
    let mut a = 0u32;
    let mut pc = 0;
    for _ in 0..program.len() {
        let op = &program[pc];
        pc += 1;
        let k = op.k;
        match op.code {
            RET_K => return k,
            LD_ABS => a = data[k as usize / 4],
            JA => pc += k as usize,
            JEQ | JGT | JGE | JSET => {
                let yes = match op.code {
                    JEQ => a == k,
                    JGT => a > k,
                    JGE => a >= k,
                    _ => a & k != 0,
                };
                pc += if yes { op.jt } else { op.jf } as usize;
            }
            0x00 => a = k,
            0x04 => a = a.wrapping_add(k),
            0x14 => a = a.wrapping_sub(k),
            0x24 => a = a.wrapping_mul(k),
            0x34 => a /= k,
            0x44 => a |= k,
            0x54 => a &= k,
            0x64 => a <<= k,
            0x74 => a >>= k,
            0x94 => a %= k,
            0xa4 => a ^= k,
            _ => return KILL_PROCESS,
        }
    }
    KILL_PROCESS
}

#[derive(Clone, Default)]
pub struct Filters(Vec<Arc<[Insn]>>);

impl Filters {
    pub fn count(&self) -> usize {
        self.0.len()
    }
    pub fn mode(&self) -> usize {
        if self.0.is_empty() {
            0
        } else {
            2
        }
    }
    pub fn evaluate(&self, nr: u64, ip: u64, args: [u64; 6]) -> Verdict {
        if self.0.is_empty() {
            return Verdict::Allow;
        }
        let mut data = [0u32; 16];
        data[0] = nr as u32;
        data[1] = AUDIT_ARCH_X86_64;
        for (pair, n) in data[2..]
            .chunks_exact_mut(2)
            .zip(core::iter::once(ip).chain(args))
        {
            pair[0] = n as u32;
            pair[1] = (n >> 32) as u32;
        }
        // The most restrictive action wins. Newer filters break ties.
        let mut result = ALLOW;
        for program in self.0.iter().rev() {
            let ret = run(program, &data);
            if ((ret & ACTION) as i32) < ((result & ACTION) as i32) {
                result = ret;
            }
        }
        match result & ACTION {
            ALLOW => Verdict::Allow,
            ERRNO => Verdict::Deny((result & 0xffff).min(4095)),
            KILL_THREAD => Verdict::KillThread,
            _ => Verdict::KillProcess,
        }
    }
}

pub fn syscall(thread: &Thread, op: u64, flags: u64, addr: u64) -> KResult<usize> {
    const SET_MODE_FILTER: u64 = 1;
    const GET_ACTION_AVAIL: u64 = 2;
    const TSYNC: u64 = 1;
    if op == GET_ACTION_AVAIL && flags == 0 {
        let b = thread.vm().lock().get_slice::<u8>(addr, 4)?;
        return if supported(u32::from_ne_bytes(b.try_into().unwrap())) {
            Ok(0)
        } else {
            Err(Errno::EOPNOTSUPP)
        };
    }
    if op != SET_MODE_FILTER || flags & !TSYNC != 0 {
        return Err(Errno::EINVAL);
    }
    let inner = thread.inner.lock();
    if !inner.caps.no_new_privs && inner.caps.effective & SYS_ADMIN == 0 {
        return Err(Errno::EACCES);
    }
    let cost: usize = inner.filters.0.iter().map(|p| p.len() + 4).sum();
    drop(inner);
    // sock_fprog contains a 16-bit count, six bytes of padding and a pointer.
    let header = thread.vm().lock().get_slice::<u8>(addr, 16)?;
    let n = u16::from_ne_bytes([header[0], header[1]]) as usize;
    if n == 0 || n > MAX_INSNS {
        return Err(Errno::EINVAL);
    }
    if n + cost > 32768 {
        return Err(Errno::ENOMEM);
    }
    let ptr = u64::from_ne_bytes(header[8..].try_into().unwrap());
    let bytes = thread.vm().lock().get_slice::<u8>(ptr, n * 8)?;
    let program = bytes
        .chunks_exact(8)
        .enumerate()
        .map(|(i, b)| Insn::decode(b, n - i - 1))
        .collect::<KResult<Vec<_>>>()?;
    if flags == TSYNC && thread.parent.lock().threads.len() != 1 {
        return Err(Errno::EOPNOTSUPP);
    }
    thread.inner.lock().filters.0.push(program.into());
    Ok(0)
}
