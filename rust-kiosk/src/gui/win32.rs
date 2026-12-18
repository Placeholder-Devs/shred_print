//! Platform security helpers for the Shred Print desktop kiosk GUI.
//!
//! - Screen-capture exclusion (`SetWindowDisplayAffinity` with
//!   `WDA_EXCLUDEFROMCAPTURE` on Windows; honest `false` no-op elsewhere).
//! - Named single-instance mutex (`CreateMutexW` on Windows; no-op with zero
//!   disk writes elsewhere).

/// Named Win32 mutex used to keep a single kiosk window running per session.
pub const SINGLE_INSTANCE_MUTEX_NAME: &str = "Local\\ShredPrintKioskSingleInstance";

/// Returns whether OS-level screen-capture exclusion is supported on this
/// platform (`true` on Windows, `false` elsewhere).
pub fn is_capture_exclusion_supported() -> bool {
    cfg!(windows)
}

/// Enables or disables screen-capture exclusion for the given window handle.
///
/// On Windows this calls `SetWindowDisplayAffinity` with
/// `WDA_EXCLUDEFROMCAPTURE` when `enabled` is `true`, or `WDA_NONE` when
/// `enabled` is `false` (for example in demo mode). Returns `true` only when
/// the OS confirms the affinity change.
///
/// On non-Windows platforms this is a no-op and honestly returns `false`.
pub fn set_capture_exclusion(
    handle: &impl raw_window_handle::HasWindowHandle,
    enabled: bool,
) -> bool {
    #[cfg(windows)]
    {
        use raw_window_handle::RawWindowHandle;
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
        };

        let Ok(window_handle) = handle.window_handle() else {
            return false;
        };
        let RawWindowHandle::Win32(win32) = window_handle.as_raw() else {
            return false;
        };

        let hwnd: HWND = win32.hwnd.get() as HWND;
        let affinity = if enabled {
            WDA_EXCLUDEFROMCAPTURE
        } else {
            WDA_NONE
        };

        // SAFETY: `win32.hwnd` comes from a live `HasWindowHandle` borrow and
        // `SetWindowDisplayAffinity` validates window ownership and returns 0
        // on failure.
        unsafe { SetWindowDisplayAffinity(hwnd, affinity) != 0 }
    }
    #[cfg(not(windows))]
    {
        let _ = (handle, enabled);
        false
    }
}

/// Holds the named single-instance guard for the lifetime of the kiosk process.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(not(windows))]
    _private: (),
}

impl SingleInstanceGuard {
    /// Attempts to acquire the named single-instance mutex.
    ///
    /// On Windows this calls `CreateMutexW`:
    /// - Returns `None` if `GetLastError() == ERROR_ALREADY_EXISTS` (closing
    ///   the duplicate handle first).
    /// - Fails open (returning `Some`) if `CreateMutexW` returns null so an
    ///   unexpected OS mutex permission quirk cannot brick a shop PC.
    ///
    /// On non-Windows platforms this is a no-op returning `Some` without
    /// creating any lock files on disk.
    pub fn try_acquire(name: &str) -> Option<Self> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{
                CloseHandle, GetLastError, ERROR_ALREADY_EXISTS,
            };
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

            // SAFETY: `wide` is a valid null-terminated UTF-16 buffer that
            // outlives the call; null `lpMutexAttributes` uses default
            // security attributes and `0` (`FALSE`) leaves ownership unacquired.
            let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
            if handle.is_null() {
                return Some(Self { handle });
            }

            // SAFETY: `GetLastError` inspects the calling thread's error code
            // immediately after `CreateMutexW`.
            if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                // SAFETY: `handle` is non-null and owned exclusively here.
                unsafe {
                    CloseHandle(handle);
                }
                return None;
            }

            Some(Self { handle })
        }
        #[cfg(not(windows))]
        {
            let _ = name;
            Some(Self { _private: () })
        }
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is a non-null handle returned by
            // `CreateMutexW` and closed once when the guard is dropped.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutex_name_is_valid_and_branded() {
        assert!(!SINGLE_INSTANCE_MUTEX_NAME.is_empty());
        assert!(SINGLE_INSTANCE_MUTEX_NAME.contains("ShredPrint"));
    }

    #[test]
    fn capture_exclusion_support_matches_platform() {
        assert_eq!(is_capture_exclusion_supported(), cfg!(windows));
    }

    #[test]
    fn try_acquire_succeeds_on_host() {
        let guard = SingleInstanceGuard::try_acquire("Local\\ShredPrintKioskUnitTest");
        assert!(guard.is_some());
        drop(guard);
    }
}
