//! CMG-backed CLEAR master key guard (Rev.7 / IMPLEMENT-007).
//!
//! On Linux, the 256-bit area-wide CLEAR master key lives ONLY inside
//! `cse_secret_region::cmg::CmgSecretStore` (`memfd_secret` + SHAKE256/XOR
//! 100..=200ms A/B non-plaintext rotation). It is never retained in ordinary
//! heap/struct memory, never implements `Debug`/`Serialize`/`Clone`, and
//! fails closed with `ClearError::CmgUnavailable` if CMG cannot initialize.
//!
//! Security classification: `DumpResistant` (NOT hardware strong isolation).

use std::fmt;
use zeroize::Zeroize;

use crate::ClearError;

#[cfg(target_os = "linux")]
mod inner {
    use std::sync::{Arc, Mutex};
    use cse_secret_region::cmg::{
        CMG_PAGE_BYTES, CmgRotationWorker, CmgSecretStore, LinuxHardeningStatus,
    };
    use zeroize::Zeroize;
    use crate::ClearError;

    pub struct GuardInner {
        cmg: Arc<CmgSecretStore>,
        worker: Mutex<Option<CmgRotationWorker>>,
    }

    impl GuardInner {
        pub fn from_master(master: &mut [u8; 32]) -> Result<Self, ClearError> {
            // Fail-closed: NEVER fall back to ordinary RAM if CMG/memfd_secret is unavailable.
            let cmg = CmgSecretStore::new(1)
                .map_err(|e| ClearError::CmgUnavailable(format!("{:?}", e)))?;
            let mut page = [0u8; CMG_PAGE_BYTES];
            page[..32].copy_from_slice(master);
            master.zeroize();
            let wr = cmg.write_page(0, &page);
            page.zeroize();
            wr.map_err(|e| ClearError::CmgUnavailable(format!("{:?}", e)))?;
            let cmg = Arc::new(cmg);
            let worker = CmgRotationWorker::start(Arc::clone(&cmg))
                .map_err(|e| ClearError::CmgUnavailable(format!("{:?}", e)))?;
            Ok(Self {
                cmg,
                worker: Mutex::new(Some(worker)),
            })
        }

        pub fn with_master_key<R, F>(&self, f: F) -> Result<R, ClearError>
        where
            F: FnOnce(&[u8; 32]) -> R,
        {
            self.cmg
                .with_plaintext_exec(0, false, |page: &mut [u8; CMG_PAGE_BYTES]| {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&page[..32]);
                    let out = f(&key);
                    key.zeroize();
                    out
                })
                .map_err(|e| ClearError::CmgUnavailable(format!("{:?}", e)))
        }

        pub fn hardening_summary(&self) -> String {
            let s: LinuxHardeningStatus = self.cmg.hardening_status();
            format!(
                "classification=DumpResistant memfd_secret={} madv_dontdump={} pr_set_dumpable_zero={} mlock={}",
                s.memfd_secret_active,
                s.madv_dontdump_active,
                s.pr_set_dumpable_zero,
                s.mlock_active
            )
        }

        pub fn is_dump_resistant_active(&self) -> bool {
            let s = self.cmg.hardening_status();
            s.memfd_secret_active && s.madv_dontdump_active
        }
    }

    impl Drop for GuardInner {
        fn drop(&mut self) {
            if let Ok(mut g) = self.worker.lock() {
                if let Some(mut w) = g.take() {
                    w.stop();
                }
            }
            self.cmg.stop_and_zeroize();
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod inner {
    use zeroize::Zeroize;
    use crate::ClearError;

    pub struct GuardInner;

    impl GuardInner {
        pub fn from_master(master: &mut [u8; 32]) -> Result<Self, ClearError> {
            master.zeroize();
            Err(ClearError::CmgUnavailable(
                "Linux memfd_secret CMG is not available on this OS".into(),
            ))
        }

        pub fn with_master_key<R, F>(&self, _f: F) -> Result<R, ClearError>
        where
            F: FnOnce(&[u8; 32]) -> R,
        {
            Err(ClearError::CmgUnavailable("CMG unavailable".into()))
        }

        pub fn hardening_summary(&self) -> String {
            "classification=Unavailable".into()
        }

        pub fn is_dump_resistant_active(&self) -> bool {
            false
        }
    }
}

pub struct ClearKeyGuard {
    inner: inner::GuardInner,
}

impl ClearKeyGuard {
    /// Consume and zeroize `master` into CMG-protected memory.
    /// Never falls back to ordinary RAM on failure.
    pub fn from_master(master: &mut [u8; 32]) -> Result<Self, ClearError> {
        let res = inner::GuardInner::from_master(master);
        master.zeroize();
        Ok(Self { inner: res? })
    }

    /// Execute `f` with temporary scoped access to the 256-bit CLEAR master key.
    /// The temporary key copy is zeroized immediately when `f` returns.
    pub fn with_master_key<R, F>(&self, f: F) -> Result<R, ClearError>
    where
        F: FnOnce(&[u8; 32]) -> R,
    {
        self.inner.with_master_key(f)
    }

    pub fn hardening_summary(&self) -> String {
        self.inner.hardening_summary()
    }

    pub fn is_dump_resistant_active(&self) -> bool {
        self.inner.is_dump_resistant_active()
    }
}

impl fmt::Debug for ClearKeyGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClearKeyGuard")
            .field("protection", &self.hardening_summary())
            .field("master_key", &"<REDACTED>")
            .finish()
    }
}
