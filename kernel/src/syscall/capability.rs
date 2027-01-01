//! Linux capget/capset ABI. Version 1 has one 32-bit word per set,
//! versions 2 and 3 have two interleaved triples, low word first.
use super::*;
use crate::process::{capabilities::ALL, thread::THREAD_TABLE};

const V1: u32 = 0x1998_0330;
const V2: u32 = 0x2007_1026;
const V3: u32 = 0x2008_0522;

fn read_word(thread: &Thread, addr: u64) -> KResult<u32> {
    let bytes = thread.vm().lock().get_slice::<u8>(addr, 4)?;
    Ok(u32::from_ne_bytes(bytes.try_into().unwrap()))
}

pub(super) fn syscall(thread: &Thread, syscall: u64, header: u64, data: u64) -> KResult<usize> {
    let words = match read_word(thread, header)? {
        V1 => 1,
        V2 | V3 => 2,
        _ => {
            write_user_record(thread, header, V3)?;
            if syscall == SYS_CAPGET && data == 0 {
                return Ok(0);
            }
            return Err(Errno::EINVAL);
        }
    };
    if syscall == SYS_CAPGET && data == 0 {
        return Ok(0);
    }
    let pid = read_word(thread, header + 4)? as i32;
    if syscall == SYS_CAPGET {
        if pid < 0 {
            return Err(Errno::EINVAL);
        }
        let caps = if pid == 0 || pid as u64 == thread.pid_ns.local(thread.id()) {
            thread.inner.lock().caps
        } else {
            let target = THREAD_TABLE
                .read()
                .get(&thread.pid_ns.global(pid as u64)?)
                .cloned()
                .ok_or(Errno::ESRCH)?;
            let caps = target.inner.lock().caps;
            caps
        };
        let sets = [caps.effective, caps.permitted, caps.inheritable];
        let low = sets.map(|n| n as u32);
        return if words == 1 {
            write_user_record(thread, data, low)
        } else {
            write_user_record(thread, data, [low, sets.map(|n| (n >> 32) as u32)])
        };
    }

    if pid != 0 && pid as u64 != thread.pid_ns.local(thread.id()) {
        return Err(Errno::EPERM);
    }
    let bytes = thread.vm().lock().get_slice::<u8>(data, words * 12)?;
    let mut sets = [0u64; 3];
    for (i, word) in bytes.chunks_exact(4).enumerate() {
        let value = u32::from_ne_bytes(word.try_into().unwrap());
        sets[i % 3] |= (value as u64) << (32 * (i / 3));
    }
    let [effective, permitted, inheritable] = sets.map(|v| v & ALL);
    thread
        .inner
        .lock()
        .caps
        .set(effective, permitted, inheritable)
}
