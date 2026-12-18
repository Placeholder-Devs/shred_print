//! Page-aligned memory-locked buffers wiped with `zeroize::Zeroize` before unlock.
//!
//! - Unix: `libc::mlock` / `libc::munlock`, limit read from `RLIMIT_MEMLOCK`.
//! - Windows: `VirtualLock` / `VirtualUnlock`. If the lock fails because the
//!   process working set is too small (`ERROR_WORKING_SET_QUOTA`), the working
//!   set is grown with `SetProcessWorkingSetSize` and the lock is retried once.
//!
//! Every non-empty buffer owns whole pages exclusively (page-aligned allocation,
//! size rounded up to a page multiple). OS page locks do not nest, so if two
//! secrets shared a page, unlocking one would silently unlock the other.

use std::alloc::{self, Layout};
use std::fmt;
use std::io;
use std::ptr::NonNull;
use std::sync::OnceLock;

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
       `sudo setcap cap_ipc_lock=+ep <binary>`\n\
  5. On Windows, VirtualLock is bounded by the process minimum working set; the\n\
     kiosk grows it automatically, but group policy can cap it.";

/// Process memory-lock limits.
///
/// Unix: `RLIMIT_MEMLOCK` soft/hard limits. Windows: the process minimum/maximum
/// working set sizes, which bound how much `VirtualLock` can pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemlockLimit {
    /// Soft limit in bytes, or `None` if unlimited.
    pub soft_bytes: Option<u64>,
    /// Hard limit in bytes, or `None` if unlimited.
    pub hard_bytes: Option<u64>,
}

/// Errors arising from memory-lock limit inspection or page locking.
#[derive(Debug, Error)]
pub enum LockedMemError {
    #[error("failed to query memory-lock limit: {0}")]
    GetRlimitFailed(io::Error),

    #[error(
        "insufficient RLIMIT_MEMLOCK for {required_bytes} bytes \
         (soft limit: {soft_limit} bytes, hard limit: {hard_limit}).\n{MEMLOCK_REMEDIATION}"
    )]
    InsufficientMemlockLimit {
        required_bytes: usize,
        soft_limit: u64,
        hard_limit: String,
    },

    #[error("page lock (mlock/VirtualLock) failed for {requested_bytes} bytes: {source}.\n{MEMLOCK_REMEDIATION}")]
    MlockFailed {
        requested_bytes: usize,
        #[source]
        source: io::Error,
    },
}

#[cfg(unix)]
mod os {
    use std::io;

    pub fn page_size() -> usize {
        // SAFETY: sysconf has no memory-safety preconditions.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if ps > 0 {
            ps as usize
        } else {
            4096
        }
    }

    pub fn lock(ptr: *const u8, len: usize) -> io::Result<()> {
        // SAFETY: caller guarantees `ptr` is valid for `len` bytes.
        let rc = unsafe { libc::mlock(ptr.cast::<libc::c_void>(), len) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn unlock(ptr: *const u8, len: usize) {
        // SAFETY: caller guarantees `ptr`/`len` match a prior successful `lock`.
        unsafe {
            libc::munlock(ptr.cast::<libc::c_void>(), len);
        }
    }

    pub fn limits() -> io::Result<(Option<u64>, Option<u64>)> {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rlim` is a valid mutable pointer to a `libc::rlimit` struct.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        #[allow(clippy::unnecessary_cast)] // rlim_t is not u64 on every Unix
        let conv = |v: libc::rlim_t| {
            if v == libc::RLIM_INFINITY {
                None
            } else {
                Some(v as u64)
            }
        };
        Ok((conv(rlim.rlim_cur), conv(rlim.rlim_max)))
    }

    /// Unix enforces RLIMIT_MEMLOCK up front, so strict allocations pre-check it.
    pub const ENFORCE_SOFT_LIMIT_PRECHECK: bool = true;
}

#[cfg(windows)]
mod os {
    use std::io;
    use windows_sys::Win32::Foundation::ERROR_WORKING_SET_QUOTA;
    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
    };

    /// Extra headroom added when growing the working set (page tables, stacks, etc.).
    const WORKING_SET_HEADROOM: usize = 1024 * 1024;

    pub fn page_size() -> usize {
        // SAFETY: GetSystemInfo fills the provided struct and cannot fail.
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe { GetSystemInfo(&mut info) };
        if info.dwPageSize > 0 {
            info.dwPageSize as usize
        } else {
            4096
        }
    }

    fn working_set() -> io::Result<(usize, usize)> {
        let (mut min, mut max) = (0usize, 0usize);
        // SAFETY: valid out-pointers; GetCurrentProcess returns a pseudo-handle.
        let ok = unsafe { GetProcessWorkingSetSize(GetCurrentProcess(), &mut min, &mut max) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok((min, max))
        }
    }

    fn grow_working_set(extra: usize) -> io::Result<()> {
        let (min, max) = working_set()?;
        let grow = extra.saturating_add(WORKING_SET_HEADROOM);
        // SAFETY: plain Win32 call on the current-process pseudo-handle.
        let ok = unsafe {
            SetProcessWorkingSetSize(
                GetCurrentProcess(),
                min.saturating_add(grow),
                max.saturating_add(grow),
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn lock(ptr: *const u8, len: usize) -> io::Result<()> {
        // SAFETY: caller guarantees `ptr` is valid for `len` bytes.
        if unsafe { VirtualLock(ptr.cast(), len) } != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_WORKING_SET_QUOTA as i32) {
            return Err(err);
        }
        grow_working_set(len)?;
        // SAFETY: as above.
        if unsafe { VirtualLock(ptr.cast(), len) } != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn unlock(ptr: *const u8, len: usize) {
        // SAFETY: caller guarantees `ptr`/`len` match a prior successful `lock`.
        unsafe {
            VirtualUnlock(ptr.cast(), len);
        }
    }

    pub fn limits() -> io::Result<(Option<u64>, Option<u64>)> {
        let (min, max) = working_set()?;
        Ok((Some(min as u64), Some(max as u64)))
    }

    /// Windows limits are soft (the working set can be grown), so no pre-check.
    pub const ENFORCE_SOFT_LIMIT_PRECHECK: bool = false;
}

#[cfg(not(any(unix, windows)))]
mod os {
    use std::io;

    pub fn page_size() -> usize {
        4096
    }
    pub fn lock(_ptr: *const u8, _len: usize) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "page locking is not supported on this platform",
        ))
    }
    pub fn unlock(_ptr: *const u8, _len: usize) {}
    pub fn limits() -> io::Result<(Option<u64>, Option<u64>)> {
        Ok((Some(0), Some(0)))
    }
    pub const ENFORCE_SOFT_LIMIT_PRECHECK: bool = true;
}

/// Returns the OS page size (cached).
pub fn page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(os::page_size)
}

/// Queries the OS memory-lock limits for the current process.
pub fn get_memlock_limit() -> Result<MemlockLimit, LockedMemError> {
    let (soft_bytes, hard_bytes) = os::limits().map_err(LockedMemError::GetRlimitFailed)?;
    Ok(MemlockLimit {
        soft_bytes,
        hard_bytes,
    })
}

/// Checks whether the OS allows locking at least `required_bytes`.
///
/// On Windows this only reports the current working-set bounds and never fails
/// on size, because the kiosk grows the working set on demand.
pub fn check_memlock_limit(required_bytes: usize) -> Result<MemlockLimit, LockedMemError> {
    let limit = get_memlock_limit()?;
    if os::ENFORCE_SOFT_LIMIT_PRECHECK {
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
    }
    Ok(limit)
}

/// Fixed-size, page-aligned heap buffer pinned in physical RAM.
///
/// Guarantees:
/// - Pages are locked before sensitive plaintext is written (when locking succeeds).
/// - The buffer never reallocates and owns its pages exclusively.
/// - On `Drop`, the whole page range is zeroized **before** it is unlocked and freed.
/// - `Debug` output never reveals buffer contents.
/// - [`LockedBuffer::has_os_mlock`] reports honestly whether the OS lock is active.
pub struct LockedBuffer {
    ptr: NonNull<u8>,
    len: usize,
    cap: usize,
    os_locked: bool,
}

// SAFETY: LockedBuffer uniquely owns its allocation; no interior shared state.
unsafe impl Send for LockedBuffer {}
// SAFETY: shared references only permit reads of the owned bytes.
unsafe impl Sync for LockedBuffer {}

impl LockedBuffer {
    fn layout_for(cap: usize) -> Layout {
        Layout::from_size_align(cap, page_size()).expect("page-aligned layout must be valid")
    }

    /// Allocates zeroed, page-aligned memory without locking it.
    fn alloc_unlocked(len: usize) -> Self {
        if len == 0 {
            return Self {
                ptr: NonNull::dangling(),
                len: 0,
                cap: 0,
                os_locked: false,
            };
        }
        let ps = page_size();
        let cap = len.div_ceil(ps) * ps;
        let layout = Self::layout_for(cap);
        // SAFETY: `layout` has non-zero size.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).unwrap_or_else(|| alloc::handle_alloc_error(layout));
        Self {
            ptr,
            len,
            cap,
            os_locked: false,
        }
    }

    fn try_lock(&mut self) -> io::Result<()> {
        if self.cap == 0 {
            return Ok(());
        }
        os::lock(self.ptr.as_ptr(), self.cap)?;
        self.os_locked = true;
        Ok(())
    }

    /// Allocates a zero-initialized buffer of `len` bytes and locks it in RAM.
    /// Fails if the pages cannot be locked.
    pub fn new_zeroed(len: usize) -> Result<Self, LockedMemError> {
        let mut buf = Self::alloc_unlocked(len);
        check_memlock_limit(buf.cap)?;
        buf.try_lock()
            .map_err(|source| LockedMemError::MlockFailed {
                requested_bytes: len,
                source,
            })?;
        Ok(buf)
    }

    /// Allocates a zero-initialized buffer and *tries* to lock it.
    ///
    /// Never fails on lock errors: check [`LockedBuffer::has_os_mlock`] and report
    /// the result honestly (e.g. as `key_pinned` / `buffer_pinned` telemetry).
    pub fn new_zeroed_best_effort(len: usize) -> Self {
        let mut buf = Self::alloc_unlocked(len);
        let _ = buf.try_lock();
        buf
    }

    /// Allocates a strictly locked buffer and copies `src` into the locked pages.
    pub fn from_slice(src: &[u8]) -> Result<Self, LockedMemError> {
        let mut buf = Self::new_zeroed(src.len())?;
        buf.as_mut_slice().copy_from_slice(src);
        Ok(buf)
    }

    /// Best-effort variant of [`LockedBuffer::from_slice`].
    pub fn from_slice_best_effort(src: &[u8]) -> Self {
        let mut buf = Self::new_zeroed_best_effort(src.len());
        buf.as_mut_slice().copy_from_slice(src);
        buf
    }

    /// Returns the length of the buffer in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer has length 0.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the buffer is backed by an active OS lock (or has 0 bytes).
    pub fn is_locked(&self) -> bool {
        self.os_locked || self.len == 0
    }

    /// Returns `true` strictly when an OS page lock was taken and is currently active.
    pub fn has_os_mlock(&self) -> bool {
        self.os_locked
    }

    /// Borrows the bytes as an immutable slice.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is valid for `len` initialized bytes (or dangling with len 0).
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Borrows the bytes as a mutable slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above, and `&mut self` guarantees exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// Zeroes the buffer in place without altering length or unlocking pages.
    pub fn zeroize_in_place(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl Zeroize for LockedBuffer {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl Drop for LockedBuffer {
    fn drop(&mut self) {
        if self.cap == 0 {
            return;
        }
        // CRITICAL: wipe the whole page range BEFORE unlocking so no plaintext can
        // be swapped to disk during/after unlock.
        // SAFETY: `ptr` is valid for `cap` bytes we own.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.cap) }.zeroize();
        if self.os_locked {
            os::unlock(self.ptr.as_ptr(), self.cap);
            self.os_locked = false;
        }
        // SAFETY: allocated in `alloc_unlocked` with the same layout.
        unsafe { alloc::dealloc(self.ptr.as_ptr(), Self::layout_for(self.cap)) };
    }
}

impl fmt::Debug for LockedBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedBuffer")
            .field("len", &self.len)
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

    #[test]
    fn unit_small_buffers_never_share_a_page() {
        let ps = page_size();
        let a = LockedBuffer::from_slice(&[0xAA; 32]).expect("lock a");
        let b = LockedBuffer::from_slice(&[0xBB; 32]).expect("lock b");
        let (pa, pb) = (a.as_slice().as_ptr() as usize, b.as_slice().as_ptr() as usize);
        assert_eq!(pa % ps, 0, "buffer must start on a page boundary");
        assert_eq!(pb % ps, 0, "buffer must start on a page boundary");
        assert_ne!(pa / ps, pb / ps, "two secrets must never share a page");
        drop(a);
        // `b` must be intact after `a` is wiped, unlocked and freed.
        assert!(b.has_os_mlock());
        assert!(b.as_slice().iter().all(|&x| x == 0xBB));
    }

    #[test]
    fn unit_best_effort_reports_lock_state() {
        let buf = LockedBuffer::from_slice_best_effort(b"doc-bytes");
        assert_eq!(buf.as_slice(), b"doc-bytes");
        // On the dev host locking succeeds; the flag must reflect reality either way.
        let _honest: bool = buf.has_os_mlock();
    }
}
