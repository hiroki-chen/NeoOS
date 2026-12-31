//! Directory hashes and the full comparison keys used to detect name
//! collisions when publishing a native checkpoint.
use super::{meta, unicode9};
use alloc::vec::Vec;
use unicode_normalization::UnicodeNormalization;

/// A native writer must not assign on-disk semantics to characters added
/// after Unicode 9. Older NeoOS checkpoints may already contain such names,
/// so the reader still verifies their stored hashes.
pub(super) fn supported(name: &str) -> bool {
    name.is_ascii()
        || name.chars().all(|c| {
            let code = c as u32;
            // DerivedAge also lists noncharacters as assigned.
            !matches!(code, 0xfdd0..=0xfdef)
                && code & 0xffff < 0xfffe
                && unicode9::ASSIGNED.partition_point(|&edge| edge <= code) % 2 == 1
        })
}

fn push_folded(c: char, out: &mut Vec<u8>) {
    let code = c as u32;
    if c.is_ascii() {
        out.extend((c.to_ascii_lowercase() as u32).to_le_bytes());
        return;
    }
    let pos = unicode9::RUNS.partition_point(|&(_, end, _, _)| end < code);
    if let Some(&(start, _, stride, delta)) = unicode9::RUNS.get(pos) {
        if code >= start && (code - start).is_multiple_of(stride) {
            out.extend(code.wrapping_add_signed(delta).to_le_bytes());
            return;
        }
    }
    if let Ok(i) = unicode9::EXPANSIONS.binary_search_by_key(&code, |&(src, _)| src) {
        for scalar in unicode9::EXPANSIONS[i].1 {
            out.extend(scalar.to_le_bytes());
        }
    } else {
        out.extend(code.to_le_bytes());
    }
}

/// Encode the directory key's 22-bit hash and NUL-inclusive byte length.
pub(super) fn name_len_and_hash(name: &str, case_insensitive: bool, scratch: &mut Vec<u8>) -> u32 {
    scratch.clear();
    let hash = hash_into(name, case_insensitive, scratch);
    (hash << meta::J_DREC_HASH_SHIFT) | (name.len() + 1) as u32
}

/// Append NFD UTF-32LE without a BOM or terminator. Hash just this name,
/// even when the caller retains the bytes of earlier names for comparison.
pub(super) fn hash_into(name: &str, case_insensitive: bool, out: &mut Vec<u8>) -> u32 {
    let start = out.len();
    out.reserve(name.len() * 4);
    if name.is_ascii() {
        for byte in name.bytes() {
            let byte = if case_insensitive {
                byte.to_ascii_lowercase()
            } else {
                byte
            };
            out.extend(u32::from(byte).to_le_bytes());
        }
    } else {
        for c in name.nfd() {
            if case_insensitive {
                push_folded(c, out);
            } else {
                out.extend((c as u32).to_le_bytes());
            }
        }
    }
    !meta::CASTAGNOLI.checksum(&out[start..]) & meta::J_DREC_HASH_VALUE_MASK
}
