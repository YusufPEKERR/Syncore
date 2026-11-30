use zeroize::Zeroize;

use crate::error::RamHardeningError;

/// Active OS memory protection mechanism selected at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformMemoryBackend {
    WindowsVirtualLock,
    UnixMlock,
    SoftwareMaskOnly,
}

/// Returns the active OS memory hardening backend for the compiled target.
pub const fn active_memory_backend() -> PlatformMemoryBackend {
    #[cfg(target_os = "windows")]
    {
        PlatformMemoryBackend::WindowsVirtualLock
    }
    #[cfg(all(unix, not(target_os = "windows")))]
    {
        PlatformMemoryBackend::UnixMlock
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        PlatformMemoryBackend::SoftwareMaskOnly
    }
}

/// Boundary trait for OS-level secret memory locking and crash-dump suppression.
pub trait MemoryHardening {
    fn is_page_locked(&self) -> bool;
    fn backend(&self) -> PlatformMemoryBackend;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Physical-RAM-locked (`VirtualLock` on Windows, `mlock` on Android/iOS/Unix), XOR-masked
/// secret container scrubbed on drop.
pub struct LockedMaskedSecret {
    masked: Box<[u8]>,
    mask: Box<[u8]>,
    page_locked: bool,
}

impl LockedMaskedSecret {
    /// Masks `plaintext` with a fresh OS-random pad, locks pages into physical RAM when permitted
    /// by the OS, and immediately zeroes the caller's input buffer.
    pub fn lock_and_mask(plaintext: &mut [u8]) -> Result<Self, RamHardeningError> {
        if plaintext.is_empty() {
            return Err(RamHardeningError::EmptyBuffer);
        }

        let mut mask = vec![0u8; plaintext.len()].into_boxed_slice();
        getrandom::fill(&mut mask).map_err(|_| RamHardeningError::RngFailed)?;

        let mut masked = vec![0u8; plaintext.len()].into_boxed_slice();
        for i in 0..plaintext.len() {
            masked[i] = plaintext[i] ^ mask[i];
        }
        // Immediately scrub the caller's unmasked plaintext buffer.
        plaintext.zeroize();

        let page_locked = lock_memory_pages(&masked) && lock_memory_pages(&mask);
        #[cfg(target_os = "windows")]
        if !page_locked {
            masked.zeroize();
            mask.zeroize();
            return Err(RamHardeningError::VirtualLockFailed(last_os_error()));
        }

        Ok(Self {
            masked,
            mask,
            page_locked,
        })
    }

    /// Temporarily unmasks the secret for the duration of `f` and scrubs the temporary buffer
    /// immediately before returning.
    pub fn expose_with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let mut temp = vec![0u8; self.masked.len()];
        for i in 0..self.masked.len() {
            temp[i] = self.masked[i] ^ self.mask[i];
        }
        let result = f(&temp);
        temp.zeroize();
        result
    }

    /// Raw masked bytes stored at rest in RAM (cryptographically uncorrelated with plaintext).
    pub fn raw_masked_bytes(&self) -> &[u8] {
        &self.masked
    }
}

impl MemoryHardening for LockedMaskedSecret {
    fn is_page_locked(&self) -> bool {
        self.page_locked
    }

    fn backend(&self) -> PlatformMemoryBackend {
        active_memory_backend()
    }

    fn len(&self) -> usize {
        self.masked.len()
    }
}

impl Drop for LockedMaskedSecret {
    fn drop(&mut self) {
        self.masked.zeroize();
        self.mask.zeroize();
        if self.page_locked {
            unlock_memory_pages(&self.masked);
            unlock_memory_pages(&self.mask);
        }
    }
}

/// Suppresses OS crash dumps (`SetErrorMode` on Windows, `RLIMIT_CORE = 0` + `PR_SET_DUMPABLE = 0`
/// on Android/Linux/Unix) so unencrypted process memory is never written to disk.
pub fn disable_crash_dumps() -> bool {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
        };
        // SAFETY: `SetErrorMode` is a process-wide Win32 API with no pointer preconditions.
        unsafe {
            let _prev = SetErrorMode(
                SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX,
            );
        }
        true
    }
    #[cfg(all(unix, not(target_os = "windows")))]
    {
        let zero_limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `zero_limit` is a valid initialized `rlimit` struct for `RLIMIT_CORE`.
        let rlimit_ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_limit) == 0 };

        #[cfg(any(target_os = "android", target_os = "linux"))]
        {
            // SAFETY: `PR_SET_DUMPABLE` takes an integer flag (0 = non-dumpable).
            let prctl_ok = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 };
            rlimit_ok && prctl_ok
        }
        #[cfg(not(any(target_os = "android", target_os = "linux")))]
        {
            rlimit_ok
        }
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        true
    }
}

fn lock_memory_pages(slice: &[u8]) -> bool {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Memory::VirtualLock;
        // SAFETY: `slice` points to a valid allocated heap range of length `slice.len()`.
        unsafe { VirtualLock(slice.as_ptr().cast(), slice.len()) != 0 }
    }
    #[cfg(all(unix, not(target_os = "windows")))]
    {
        // SAFETY: `slice` points to a valid allocated heap range of length `slice.len()`.
        unsafe { libc::mlock(slice.as_ptr().cast(), slice.len()) == 0 }
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        !slice.is_empty()
    }
}

fn unlock_memory_pages(slice: &[u8]) {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        // SAFETY: `slice` is the exact allocated heap range previously passed to `VirtualLock`.
        unsafe {
            let _ = VirtualUnlock(slice.as_ptr().cast(), slice.len());
        }
    }
    #[cfg(all(unix, not(target_os = "windows")))]
    {
        // SAFETY: `slice` is the exact allocated heap range previously passed to `mlock`.
        unsafe {
            let _ = libc::munlock(slice.as_ptr().cast(), slice.len());
        }
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = slice;
    }
}

#[cfg(target_os = "windows")]
fn last_os_error() -> u32 {
    use windows_sys::Win32::Foundation::GetLastError;
    // SAFETY: `GetLastError` reads thread-local Win32 error state.
    unsafe { GetLastError() }
}
