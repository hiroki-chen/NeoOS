//! Fold complete kernel-resident payload sectors into the journal's
//! reflected IEEE CRC-32. The x86 CRC32 instruction uses a different
//! polynomial. Keep the portable implementation for tails and replay.
use super::update_crc;
use core::arch::asm;

// In the reflected representation, advancing by n zero bits multiplies
// by this residue. The high half starts 64 bits closer to the next block.
const fn residue(n: usize) -> u64 {
    let mut v = 1u32;
    let mut i = 0;
    while i < n {
        v = (v >> 1) ^ (0xedb8_8320 & (v & 1).wrapping_neg());
        i += 1;
    }
    v as u64
}
static FACTORS: [u64; 4] = [residue(512), residue(448), residue(128), residue(64)];

#[inline]
fn available() -> bool {
    #[cfg(target_os = "none")]
    {
        crate::arch::cpu::pclmul_ready()
    }
    #[cfg(not(target_os = "none"))]
    {
        std::is_x86_feature_detected!("pclmulqdq")
    }
}

/// Only called on an initialized snapshot. Keep the interrupt-disabled
/// interval bounded to one page. A partial last sector stays scalar.
pub(super) fn try_update(seed: u32, data: &[u8]) -> Option<u32> {
    if !(64..=4096).contains(&data.len()) || data.len() % 64 != 0 {
        return None;
    }
    let fold = || {
        if !available() {
            return None;
        }
        // SAFETY: feature detection runs on this CPU. All loads below are
        // within the validated snapshot. No user pointers enter the leaf.
        Some(unsafe { fold_blocks(seed, data) })
    };
    #[cfg(target_os = "none")]
    let folded = x86_64::instructions::interrupts::without_interrupts(fold);
    #[cfg(not(target_os = "none"))]
    let folded = fold();
    folded.map(|block| update_crc(0, &block))
}

// Kernel Rust keeps its scalar ABI. Use only legacy SSE encodings (leaving
// upper YMM state untouched), preserving every XMM register locally. No
// calls, user access or stack adjustments while the registers are borrowed.
unsafe fn fold_blocks(seed: u32, data: &[u8]) -> [u8; 16] {
    let mut saved = core::mem::MaybeUninit::<[u8; 9 * 16]>::uninit();
    let mut result = [0u8; 16];
    unsafe {
        asm!(
            "movdqu [{save} +   0], xmm0",
            "movdqu [{save} +  16], xmm1",
            "movdqu [{save} +  32], xmm2",
            "movdqu [{save} +  48], xmm3",
            "movdqu [{save} +  64], xmm4",
            "movdqu [{save} +  80], xmm5",
            "movdqu [{save} +  96], xmm6",
            "movdqu [{save} + 112], xmm7",
            "movdqu [{save} + 128], xmm8",
            "movd xmm8, {seed:e}",
            "movdqu xmm0, [{p}]",
            "movdqu xmm1, [{p}+16]",
            "movdqu xmm2, [{p}+32]",
            "movdqu xmm3, [{p}+48]",
            "pxor xmm0, xmm8",
            "movdqu xmm8, [{k}]",
            "add {p}, 64",
            "cmp {p}, {end}",
            "je 3f",
            // Four independent 128-bit accumulators, advancing 64 bytes.
            "2:",
            "movdqa xmm4, xmm0",
            "movdqa xmm5, xmm1",
            "movdqa xmm6, xmm2",
            "movdqa xmm7, xmm3",
            "pclmulqdq xmm0, xmm8, 0",
            "pclmulqdq xmm1, xmm8, 0",
            "pclmulqdq xmm2, xmm8, 0",
            "pclmulqdq xmm3, xmm8, 0",
            "pclmulqdq xmm4, xmm8, 17",
            "pclmulqdq xmm5, xmm8, 17",
            "pclmulqdq xmm6, xmm8, 17",
            "pclmulqdq xmm7, xmm8, 17",
            "pxor xmm0, xmm4",
            "pxor xmm1, xmm5",
            "pxor xmm2, xmm6",
            "pxor xmm3, xmm7",
            "movdqu xmm4, [{p}]",
            "movdqu xmm5, [{p}+16]",
            "movdqu xmm6, [{p}+32]",
            "movdqu xmm7, [{p}+48]",
            "pxor xmm0, xmm4",
            "pxor xmm1, xmm5",
            "pxor xmm2, xmm6",
            "pxor xmm3, xmm7",
            "add {p}, 64",
            "cmp {p}, {end}",
            "jne 2b",
            // Combine in file order. Reduce the final 16 bytes in Rust.
            "3:",
            "movdqu xmm8, [{k}+16]",
            "movdqa xmm4, xmm0",
            "pclmulqdq xmm0, xmm8, 0",
            "pclmulqdq xmm4, xmm8, 17",
            "pxor xmm1, xmm0",
            "pxor xmm1, xmm4",
            "movdqa xmm4, xmm1",
            "pclmulqdq xmm1, xmm8, 0",
            "pclmulqdq xmm4, xmm8, 17",
            "pxor xmm2, xmm1",
            "pxor xmm2, xmm4",
            "movdqa xmm4, xmm2",
            "pclmulqdq xmm2, xmm8, 0",
            "pclmulqdq xmm4, xmm8, 17",
            "pxor xmm3, xmm2",
            "pxor xmm3, xmm4",
            "movdqu [{out}], xmm3",
            "movdqu xmm0, [{save} +   0]",
            "movdqu xmm1, [{save} +  16]",
            "movdqu xmm2, [{save} +  32]",
            "movdqu xmm3, [{save} +  48]",
            "movdqu xmm4, [{save} +  64]",
            "movdqu xmm5, [{save} +  80]",
            "movdqu xmm6, [{save} +  96]",
            "movdqu xmm7, [{save} + 112]",
            "movdqu xmm8, [{save} + 128]",
            p = inout(reg) data.as_ptr() => _,
            end = in(reg) data.as_ptr_range().end,
            seed = in(reg) seed,
            k = in(reg) FACTORS.as_ptr(),
            out = in(reg) result.as_mut_ptr(),
            save = in(reg) saved.as_mut_ptr(),
            options(nostack)
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fold_matches_ieee_on_unaligned_inputs_and_nonzero_seeds() {
        let mut rng = 0x52f3_221bu32;
        let bytes: alloc::vec::Vec<u8> = (0..4096 + 16)
            .map(|_| {
                rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
                (rng >> 24) as u8
            })
            .collect();
        for n in [0, 1, 63, 65, 511, 4095, 4097] {
            assert_eq!(try_update(0, &bytes[..n]), None);
        }
        if !available() {
            return;
        }
        for offset in 0..16 {
            for n in (64..=4096).step_by(64) {
                let block = &bytes[offset..offset + n];
                for seed in [0, !0, rng] {
                    assert_eq!(
                        try_update(seed, block),
                        Some(update_crc(seed, block)),
                        "offset={offset}, len={n}"
                    );
                }
            }
        }
    }
}
