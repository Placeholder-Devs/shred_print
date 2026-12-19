//! Process hardening run once at kiosk start-up: keep the OS from writing this process's
//! memory (which can hold a decrypted document) to disk in a crash dump.
//!
//! - Windows: excludes the kiosk executable from Windows Error Reporting for the current user
//!   (`WerAddExcludedApplication`, an `HKCU` registry entry, no admin rights needed) and turns
//!   off the crash dialog (`SetErrorMode`). An administrator-configured dump policy could still
//!   override this, so the report says "requested", not "guaranteed".
//! - Linux: `prctl(PR_SET_DUMPABLE, 0)` (no core dumps, and other same-user processes can no
//!   longer ptrace/read this process) plus `RLIMIT_CORE = 0`.
//! - Other Unix: `RLIMIT_CORE = 0`.
//!
//! Nothing here can stop an administrator or malware with admin rights from reading memory.

/// What hardening was applied. Values are honest: `false` means the OS call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardeningReport {
    /// The OS was asked not to write crash dumps of this process, and accepted.
    pub crash_dumps_disabled: bool,
    /// Other non-admin processes of the same user can no longer read this process's memory
    /// (Linux only; always `false` elsewhere).
    pub memory_read_blocked: bool,
}

/// Applies the hardening for this platform and reports what took effect.
pub fn harden_process() -> HardeningReport {
    imp::harden()
}

#[cfg(windows)]
mod imp {
    use super::HardeningReport;
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WerAddExcludedApplication, WerSetFlags, WER_FAULT_REPORTING_NO_UI,
    };

    pub fn harden() -> HardeningReport {
        // SAFETY: plain Win32 calls with constant flags.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            let _ = WerSetFlags(WER_FAULT_REPORTING_NO_UI);
        }

        let exe_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        let crash_dumps_disabled = match exe_name {
            Some(name) if !name.is_empty() => {
                let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                // SAFETY: `wide` is a valid NUL-terminated UTF-16 string for the call's duration.
                let hr = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
                hr >= 0
            }
            _ => false,
        };

        HardeningReport {
            crash_dumps_disabled,
            memory_read_blocked: false,
        }
    }
}

#[cfg(unix)]
mod imp {
    use super::HardeningReport;

    pub fn harden() -> HardeningReport {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: valid pointer to an initialised rlimit struct.
        let core_off = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } == 0;

        #[cfg(target_os = "linux")]
        let not_dumpable = {
            // SAFETY: PR_SET_DUMPABLE takes plain integer arguments.
            unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 }
        };
        #[cfg(not(target_os = "linux"))]
        let not_dumpable = false;

        HardeningReport {
            crash_dumps_disabled: core_off || not_dumpable,
            memory_read_blocked: not_dumpable,
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod imp {
    use super::HardeningReport;

    pub fn harden() -> HardeningReport {
        HardeningReport {
            crash_dumps_disabled: false,
            memory_read_blocked: false,
        }
    }
}

// Not run on Windows: the call writes a per-user registry entry for the (randomly named)
// test executable, which would pile up on developer machines and CI.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn harden_process_disables_core_dumps() {
        let report = harden_process();
        assert!(report.crash_dumps_disabled);
        // Calling twice is safe.
        assert_eq!(harden_process(), report);
    }
}
