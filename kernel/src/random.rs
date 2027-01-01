//! Kernel CSPRNG. Seed once on the boot CPU before networking or userspace.
use chacha20::{
    rand_core::{Rng, SeedableRng},
    ChaCha20Rng,
};
use zeroize::{Zeroize, Zeroizing};

use crate::sync::mutex::SpinLockNoInterrupt as Mutex;

static RNG: Mutex<Option<ChaCha20Rng>> = Mutex::new(None);

/// Reject obvious stuck sources (including all zeros and all ones).
pub(crate) fn valid_seed(seed: &[u8; 32]) -> bool {
    seed.chunks_exact(8).any(|word| word != &seed[..8])
}

/// The firmware seed is wiped. Without one, the CPU has to supply it.
pub(crate) fn init(firmware_name: &'static str, firmware: Option<&mut [u8; 32]>) {
    let mut seed = Zeroizing::new([0u8; 32]);
    if let Some(bytes) = firmware {
        seed.copy_from_slice(bytes);
        bytes.zeroize();
    }
    let source = if valid_seed(&seed) {
        firmware_name
    } else if let Some(source) = crate::arch::cpu::hardware_seed(&mut seed) {
        source
    } else {
        crate::io::write_serial(
            0,
            b"Boot halted: no trusted entropy from the firmware or the CPU\r\n",
        );
        panic!("no trusted entropy for kernel CSPRNG");
    };
    *RNG.lock() = Some(ChaCha20Rng::from_seed(*seed));
    kinfo!("ChaCha20 RNG initialized from {}", source);
}

/// Derive a private stream for this request and replace the master key.
/// The zeroize feature wipes discarded RNG state. Never hold the IRQ lock
/// while accessing a caller's buffer, which may fault or be very large.
fn stream() -> ChaCha20Rng {
    let mut guard = RNG.lock();
    let master = guard.as_mut().expect("CSPRNG used before boot seeding");
    let mut key = Zeroizing::new([0u8; 32]);
    master.fill_bytes(&mut *key);
    let stream = ChaCha20Rng::from_seed(*key);
    master.fill_bytes(&mut *key);
    *master = ChaCha20Rng::from_seed(*key);
    stream
}

pub(crate) fn fill(buf: &mut [u8]) {
    if !buf.is_empty() {
        stream().fill_bytes(buf);
    }
}

pub(crate) fn next_u64() -> u64 {
    stream().next_u64()
}
