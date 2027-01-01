//! Little-endian NeXT v1 image, produced by next/next.ld.
pub const HEADER: usize = 64;
pub const MAX_IMAGE: usize = 64 * 1024;
pub const ABI: u16 = 1;
pub const STATE: usize = 4096;

#[derive(Debug, PartialEq)]
pub struct Manifest<'a> {
    pub name: &'a str,
    pub character: bool,
    pub trace: bool,
    pub entry: usize,
    pub state_size: usize,
    pub image: &'a [u8],
}

/// Prepare a private snapshot for a particular slot. Only symbol-free
/// R_X86_64_RELATIVE records may patch the payload. Neither the header nor
/// the records themselves can be overwritten. Discard on any error.
pub fn prepare(bytes: &mut [u8], base: u64) -> Option<Manifest<'_>> {
    if !(HEADER + 1..=MAX_IMAGE).contains(&bytes.len()) {
        return None;
    }
    let half = |i| u16::from_le_bytes([bytes[i], bytes[i + 1]]);
    let word = |i| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
    let entry = word(12) as usize;
    let character = word(16) == 1;
    let trace = word(16) == 2;
    let state_size = word(20) as usize;
    let end_image = word(56) as usize;
    let rela_size = word(60) as usize;
    if &bytes[..4] != b"NEXT"
        || half(4) != ABI
        || half(6) != 62 // EM_X86_64
        || word(8) as usize != bytes.len()
        || !(HEADER..end_image).contains(&entry)
        || word(16) > 2
        || (trace && state_size != 0)
        || state_size > STATE
        || end_image.checked_add(rela_size)? != bytes.len()
    {
        return None;
    }
    let (image, relas) = bytes.split_at_mut(end_image);
    let (relas, extra) = relas.as_chunks::<24>();
    if !extra.is_empty() {
        return None;
    }
    let raw = &image[24..56];
    let end = raw.iter().position(|&b| b == 0)?;
    if !raw[0].is_ascii_alphanumeric()
        || !raw[..end]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || raw[end..].iter().any(|&b| b != 0)
    {
        return None;
    }
    for record in relas {
        let offset = usize::try_from(u64::from_le_bytes(record[..8].try_into().ok()?)).ok()?;
        let info = u64::from_le_bytes(record[8..16].try_into().ok()?);
        let addend = u64::from_le_bytes(record[16..].try_into().ok()?);
        if info != 8 || offset < HEADER || !(HEADER as u64..end_image as u64).contains(&addend) {
            return None;
        }
        image
            .get_mut(offset..offset.checked_add(8)?)?
            .copy_from_slice(&base.checked_add(addend)?.to_le_bytes());
    }
    Some(Manifest {
        name: core::str::from_utf8(&image[24..24 + end]).ok()?,
        character,
        trace,
        entry,
        state_size,
        image,
    })
}

pub const START: u16 = 0;
pub const READ: u16 = 1;
pub const WRITE: u16 = 2;
pub const MAX_TRANSFER: usize = 4096;

#[repr(C)]
pub struct Request {
    pub abi: u16,
    pub op: u16,
    pub state_capacity: u32,
    pub state: *mut core::mem::MaybeUninit<u64>,
    pub data: *mut u8,
    pub len: usize,
    pub offset: u64,
    pub monotonic_ns: extern "C" fn() -> u64,
}
pub type Entry = unsafe extern "C" fn(*const Request) -> i64;

// The linker writes the first 16 bytes including the image size and entry.
#[repr(C)]
pub struct Metadata {
    kind: u32,
    state_size: u32,
    name: [u8; 32],
}

impl Metadata {
    pub const fn trace(name: &str) -> Self {
        Self {
            kind: 2,
            ..Self::new::<()>(name, false)
        }
    }

    pub const fn new<T>(name: &str, character: bool) -> Self {
        let src = name.as_bytes();
        assert!(!src.is_empty() && src.len() < 32 && src[0].is_ascii_alphanumeric());
        assert!(core::mem::size_of::<T>() <= STATE && core::mem::align_of::<T>() <= 8);
        let mut name = [0; 32];
        let mut i = 0;
        while i < src.len() {
            let b = src[i];
            assert!(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
            name[i] = b;
            i += 1;
        }
        Self {
            kind: character as u32,
            state_size: core::mem::size_of::<T>() as u32,
            name,
        }
    }
}

const _: () = assert!(core::mem::size_of::<Metadata>() == HEADER - 24);
#[cfg(target_arch = "x86_64")]
const _: () = assert!(core::mem::size_of::<Request>() == 48);
