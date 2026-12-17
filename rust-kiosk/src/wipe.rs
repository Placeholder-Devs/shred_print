//! Volatile wipe verification helpers that prevent compiler dead-store elimination.

use zeroize::Zeroize;

use crate::locked_mem::LockedBuffer;

/// Verifies every byte in `slice` equals `0x00` using `core::ptr::read_volatile`
/// and `std::hint::black_box` so LLVM cannot optimize away the check.
pub fn verify_all_zero_volatile(slice: &[u8]) -> bool {
    let ptr = slice.as_ptr();
    let len = slice.len();
    let mut all_zero = true;

    for i in 0..len {
        // SAFETY: `i < len` and `ptr` is valid for `len` bytes.
        let byte = std::hint::black_box(unsafe { core::ptr::read_volatile(ptr.add(i)) });
        if byte != 0x00 {
            all_zero = false;
        }
    }

    std::hint::black_box(all_zero)
}

/// Calls `zeroize()` on `buf` and verifies every byte equals `0x00` via volatile reads
/// wrapped in `std::hint::black_box`.
pub fn verify_wiped(buf: &mut LockedBuffer) -> bool {
    buf.zeroize();
    verify_all_zero_volatile(buf.as_slice())
}
