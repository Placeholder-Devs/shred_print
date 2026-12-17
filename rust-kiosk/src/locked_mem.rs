//! Memory-locked buffer backed by `libc::mlock` and wiped with `zeroize::Zeroize`
//! prior to `libc::munlock`.

use std::fmt;
use thiserror::Error;
use zeroize::Zeroize;

const MEMLOCK_REMEDIATION: &str = "\
Remediation options:\n\
  1. Raise the shell memlock limit: `ulimit -l unlimited`\n\
  2. Persist in `/etc/security/limits.conf`:\n\
       * soft memlock unlimited\n\
       * hard memlock unlimited\n\
  3. Under systemd, set `LimitMEMLOCK=infinity` in the service unit.\n\
  4. On Arch Linux / hardened kernels without unlimited RLIMIT_MEMLOCK, grant CAP_IPC_LOCK:\n\
       `sudo setcap cap_ipc_lock=+ep <binary>`";

/// Current `RLIMIT_MEMLOCK` soft and hard limits for the calling process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemlockLimit {
    /// Soft limit in bytes, or `None` if `RLIM_INFINITY`.
    pub soft_bytes: Option<u64>,
    /// Hard limit in bytes, or `None` if `RLIM_INFINITY`.
    pub hard_bytes: Option<u64>,
}

/// Errors arising from `RLIMIT_MEMLOCK` inspection or `libc::mlock`.
#[derive(Debug, Error)]
pub enum LockedMemError {
    #[error("failed to query RLIMIT_MEMLOCK via getrlimit: {0}")]
    GetRlimitFailed(std::io::Error),

    #[error(
        "insufficient RLIMIT_MEMLOCK for {required_bytes} bytes \
         (soft limit: {soft_limit} bytes, hard limit: {hard_limit}).\n{MEMLOCK_REMEDIATION}"
    )]
    InsufficientMemlockLimit {
        required_bytes: usize,
        soft_limit: u64,
        hard_limit: String,
    },

    #[error("libc::mlock failed for {requested_bytes} bytes: {source}.\n{MEMLOCK_REMEDIATION}")]
    MlockFailed {
        requested_bytes: usize,
        #[source]
        source: std::io::Error,
    },
}

/// Queries the OS `RLIMIT_MEMLOCK` limits for the current process.
pub fn get_memlock_limit() -> Result<MemlockLimit, LockedMemError> {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rlim` is a valid mutable pointer to a `libc::rlimit` struct.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) };
    if rc != 0 {
        return Err(LockedMemError::GetRlimitFailed(
            std::io::Error::last_os_error(),
        ));
    }

    let soft_bytes = if rlim.rlim_cur == libc::RLIM_INFINITY {
        None
    } else {
        Some(rlim.rlim_cur as u64)
    };
    let hard_bytes = if rlim.rlim_max == libc::RLIM_INFINITY {
        None
    } else {
        Some(rlim.rlim_max as u64)
    };

    Ok(MemlockLimit {
        soft_bytes,
        hard_bytes,
    })
}

/// Checks whether `RLIMIT_MEMLOCK` allows locking at least `required_bytes`.
pub fn check_memlock_limit(required_bytes: usize) -> Result<MemlockLimit, LockedMemError> {
    let limit = get_memlock_limit()?;
    if let Some(soft) = limit.soft_bytes {
        if (required_bytes as u64) > soft {
            let hard_limit = match limit.hard_bytes {
                Some(h) => format!("{h} bytes"),
                None => "unlimited".to_string(),
            };
            return Err(LockedMemError::InsufficientMemlockLimit {
                required_bytes,
                soft_limit: soft,
                hard_limit,
            });
        }
    }
    Ok(limit)
}

/// Fixed-size heap buffer pinned in physical RAM via `libc::mlock`.
///
/// Guarantees:
/// - Memory is locked with `libc::mlock` before sensitive plaintext is written.
/// - Buffer never reallocates after locking (`Box<[u8]>`).
/// - On `Drop`, `zeroize::Zeroize` is executed **before** `libc::munlock`.
/// - `Debug` output never reveals buffer contents.
pub struct LockedBuffer {
    data: Box<[u8]>,
    os_locked: bool,
}

impl LockedBuffer {
    /// Allocates a zero-initialized buffer of `len` bytes and locks it in RAM via `libc::mlock`.
    pub fn new_zeroed(len: usize) -> Result<Self, LockedMemError> {
        check_memlock_limit(len)?;

        let data = vec![0u8; len].into_boxed_slice();
        if len == 0 {
            return Ok(Self {
                data,
                os_locked: false,
            });
        }

        // SAFETY: `data.as_ptr()` points to `data.len()` valid, allocated bytes.
        let rc = unsafe { libc::mlock(data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(LockedMemError::MlockFailed {
                requested_bytes: len,
                source: err,
            });
        }

        Ok(Self {
            data,
            os_locked: true,
        })
    }

    /// Allocates a locked buffer and copies `src` into the already-locked pages.
    pub fn from_slice(src: &[u8]) -> Result<Self, LockedMemError> {
        let mut buf = Self::new_zeroed(src.len())?;
        buf.as_mut_slice().copy_from_slice(src);
        Ok(buf)
    }

    /// Returns the length of the buffer in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if the buffer has length 0.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns `true` if the buffer is backed by an active OS `mlock` (or has 0 bytes).
    pub fn is_locked(&self) -> bool {
        self.os_locked || self.data.is_empty()
    }

    /// Returns `true` strictly when `libc::mlock` was invoked and is currently active.
    pub fn has_os_mlock(&self) -> bool {
        self.os_locked
    }

    /// Borrows the locked bytes as an immutable slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Borrows the locked bytes as a mutable slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Explicitly zeroes the buffer in place using `zeroize::Zeroize` without altering length
    /// or unlocking the memory pages.
    pub fn zeroize_in_place(&mut self) {
        self.data.zeroize();
    }
}

impl Zeroize for LockedBuffer {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl Drop for LockedBuffer {
    fn drop(&mut self) {
        // CRITICAL: Always wipe sensitive bytes BEFORE releasing the mlock so no
        // plaintext can ever be swapped out to disk during/after munlock.
        self.data.zeroize();

        if self.os_locked && !self.data.is_empty() {
            // SAFETY: `self.data.as_ptr()` and `self.data.len()` match the prior `mlock` call
            // and `Box<[u8]>` has not reallocated.
            unsafe {
                libc::munlock(self.data.as_ptr().cast::<libc::c_void>(), self.data.len());
            }
            self.os_locked = false;
        }
    }
}

impl fmt::Debug for LockedBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedBuffer")
            .field("len", &self.data.len())
            .field("os_locked", &self.os_locked)
            .field("contents", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_locked_buffer_zero_and_nonzero_lifecycle() {
        let empty = LockedBuffer::new_zeroed(0).expect("zero-length buffer succeeds");
        assert!(empty.is_empty());
        assert!(empty.is_locked());
        assert!(!empty.has_os_mlock());

        let mut buf = LockedBuffer::from_slice(b"secret-key-bytes").expect("mlock succeeds");
        assert_eq!(buf.len(), 16);
        assert!(buf.has_os_mlock());
        assert!(buf.is_locked());

        buf.zeroize_in_place();
        assert_eq!(buf.len(), 16);
        assert!(buf.as_slice().iter().all(|&b| b == 0x00));
    }
}
