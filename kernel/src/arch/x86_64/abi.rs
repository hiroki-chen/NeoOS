//! Where the Linux ABI of x86-64 differs from that of other machines.

/// What uname(2) calls this machine.
pub const MACHINE: &[u8] = b"x86_64";
/// What this ABI is called in the data that a seccomp filter examines.
pub const AUDIT_ARCH: u32 = 0xc000_003e;

pub const O_DIRECT: u64 = 1 << 14;
pub const O_DIRECTORY: u64 = 1 << 16;
pub const O_NOFOLLOW: u64 = 1 << 17;

/// The result of stat(2).
pub type UserStat = crate::sys::Stat;
