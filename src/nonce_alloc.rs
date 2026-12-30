//! Persistent 96-bit monotonic Nonce range allocator (IMPLEMENT-007 / A08).
//!
//! Guarantees strict Nonce uniqueness under the unified 256-bit CLEAR master key
//! across all destinations, concurrent appends, restarts, and crashes.
//!
//! Design:
//!   - Range reservation persisted to `keys/nonce.state.AES` BEFORE encrypting.
//!   - Default chunk size: `NONCE_RESERVE_CHUNK = 65_536`.
//!   - On restart, `next_nonce` starts at the persisted `reserved_end` — unused
//!     values from a prior reservation are NEVER reused.
//!   - Reservation failure or 96-bit exhaustion fails closed BEFORE encryption.
//!   - Scope note: tampering/corruption of `nonce.state.AES` is detected via AEAD
//!     and instance binding. Whole-store rollback of both logs and `nonce.state.AES`
//!     simultaneously is out of scope without external state.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::{
    atomic_replace, create_file_excl, decrypt_envelope_checked, encrypt_envelope, fsync_dir,
    fsync_file, hex_encode, parse_strict_json, zeroize_bytes, ClearError, ClearKeyGuard, Purpose,
};

pub const NONCE_RESERVE_CHUNK: u128 = 65_536;
pub const MAX_NONCE_96BIT: u128 = 1u128 << 96;
pub const NONCE_STATE_LABEL: &[u8] = b"nonce-alloc";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NonceStateFile {
    pub version: u16,
    pub instance: String,
    pub key_epoch: u64,
    /// First unreserved nonce value (stored as decimal string for full u128 fidelity).
    pub reserved_end: String,
}

struct AllocState {
    next: u128,
    reserved_end: u128,
    key_epoch: u64,
}

pub struct NonceAllocator {
    state_path: PathBuf,
    tmp_path: PathBuf,
    keys_dir: PathBuf,
    instance: [u8; 16],
    chunk_size: u128,
    inner: Mutex<AllocState>,
}

impl NonceAllocator {
    pub fn state_path(root: &Path) -> PathBuf {
        root.join("keys").join("nonce.state.AES")
    }

    fn persist_state(
        keys_dir: &Path,
        tmp_path: &Path,
        state_path: &Path,
        key_guard: &ClearKeyGuard,
        instance: &[u8; 16],
        key_epoch: u64,
        reserved_end: u128,
    ) -> Result<(), ClearError> {
        let payload = NonceStateFile {
            version: 1,
            instance: hex_encode(instance),
            key_epoch,
            reserved_end: reserved_end.to_string(),
        };
        let json = serde_json::to_vec(&payload).map_err(|_| ClearError::Io("serialize".into()))?;
        let env = key_guard.with_master_key(|master| {
            encrypt_envelope(
                master,
                instance,
                key_epoch,
                Purpose::State,
                NONCE_STATE_LABEL,
                &json,
                false,
            )
        })??;
        let _ = fs::remove_file(tmp_path);
        create_file_excl(tmp_path, &env)?;
        fsync_dir(keys_dir)?;
        atomic_replace(tmp_path, state_path)?;
        fsync_file(state_path)?;
        fsync_dir(keys_dir)?;
        Ok(())
    }

    /// Initialize a brand-new allocator file inside `stage_root/keys/nonce.state.AES`.
    pub fn init_at(
        stage_root: &Path,
        key_guard: &ClearKeyGuard,
        instance: &[u8; 16],
        key_epoch: u64,
    ) -> Result<(), ClearError> {
        let keys_dir = stage_root.join("keys");
        fs::create_dir_all(&keys_dir).map_err(|e| ClearError::Io(e.to_string()))?;
        let state_path = Self::state_path(stage_root);
        let tmp_path = keys_dir.join(".tmp-nonce.state.AES");
        Self::persist_state(
            &keys_dir,
            &tmp_path,
            &state_path,
            key_guard,
            instance,
            key_epoch,
            0,
        )
    }

    /// Open (or bootstrap for legacy stores lacking `nonce.state.AES`) the allocator.
    /// Unused values from prior reservations are always skipped (starts at `reserved_end`).
    pub fn open(
        root: &Path,
        key_guard: &ClearKeyGuard,
        instance: &[u8; 16],
    ) -> Result<Self, ClearError> {
        Self::open_with_chunk(root, key_guard, instance, NONCE_RESERVE_CHUNK)
    }

    pub fn open_with_chunk(
        root: &Path,
        key_guard: &ClearKeyGuard,
        instance: &[u8; 16],
        chunk_size: u128,
    ) -> Result<Self, ClearError> {
        if chunk_size == 0 {
            return Err(ClearError::InvalidArgument("zero chunk_size".into()));
        }
        let keys_dir = root.join("keys");
        let state_path = Self::state_path(root);
        let tmp_path = keys_dir.join(".tmp-nonce.state.AES");

        let (reserved_end, key_epoch) = if state_path.exists() {
            let bytes = fs::read(&state_path).map_err(|_| ClearError::Integrity)?;
            let (mut plain, _info) = key_guard.with_master_key(|master| {
                decrypt_envelope_checked(
                    master,
                    &bytes,
                    Purpose::State,
                    Some(instance),
                    Some(NONCE_STATE_LABEL),
                )
            })??;
            let parsed: Result<NonceStateFile, ClearError> = parse_strict_json(&plain);
            zeroize_bytes(&mut plain);
            let st = parsed?;
            if st.version != 1 || st.instance != hex_encode(instance) {
                return Err(ClearError::Integrity);
            }
            let end: u128 = st.reserved_end.parse().map_err(|_| ClearError::Integrity)?;
            if end > MAX_NONCE_96BIT {
                return Err(ClearError::Integrity);
            }
            (end, st.key_epoch)
        } else {
            // Legacy store compatibility: create initial state file without touching old logs.
            Self::persist_state(&keys_dir, &tmp_path, &state_path, key_guard, instance, 1, 0)?;
            (0, 1)
        };

        Ok(Self {
            state_path,
            tmp_path,
            keys_dir,
            instance: *instance,
            chunk_size,
            // Start strictly at persisted `reserved_end` (never reuse unused prior reservations).
            inner: Mutex::new(AllocState {
                next: reserved_end,
                reserved_end,
                key_epoch,
            }),
        })
    }

    /// Allocate one guaranteed-unique 96-bit nonce.
    /// Persists a new reservation chunk BEFORE returning any nonce from that chunk.
    pub fn next_nonce(&self, key_guard: &ClearKeyGuard) -> Result<[u8; 12], ClearError> {
        let mut st = self.inner.lock().map_err(|_| ClearError::Busy)?;
        if st.next >= MAX_NONCE_96BIT {
            return Err(ClearError::NonceExhausted);
        }
        if st.next >= st.reserved_end {
            let new_end = st
                .reserved_end
                .checked_add(self.chunk_size)
                .ok_or(ClearError::NonceExhausted)?
                .min(MAX_NONCE_96BIT);
            if new_end <= st.reserved_end {
                return Err(ClearError::NonceExhausted);
            }
            Self::persist_state(
                &self.keys_dir,
                &self.tmp_path,
                &self.state_path,
                key_guard,
                &self.instance,
                st.key_epoch,
                new_end,
            )?;
            st.next = st.reserved_end;
            st.reserved_end = new_end;
        }
        let val = st.next;
        st.next += 1;
        Ok(u128_to_nonce96(val))
    }

    pub fn snapshot(&self) -> (u128, u128, u64) {
        let st = self.inner.lock().unwrap();
        (st.next, st.reserved_end, st.key_epoch)
    }

    /// Test helper: force allocator to see `next = reserved_end = val` (persisted).
    pub fn set_reserved_for_test(&self, key_guard: &ClearKeyGuard, val: u128) -> Result<(), ClearError> {
        let mut st = self.inner.lock().map_err(|_| ClearError::Busy)?;
        Self::persist_state(
            &self.keys_dir,
            &self.tmp_path,
            &self.state_path,
            key_guard,
            &self.instance,
            st.key_epoch,
            val,
        )?;
        st.next = val;
        st.reserved_end = val;
        Ok(())
    }
}

pub fn u128_to_nonce96(val: u128) -> [u8; 12] {
    let be = val.to_be_bytes();
    let mut out = [0u8; 12];
    out.copy_from_slice(&be[4..16]);
    out
}

pub fn nonce96_to_u128(nonce: &[u8; 12]) -> u128 {
    let mut be = [0u8; 16];
    be[4..16].copy_from_slice(nonce);
    u128::from_be_bytes(be)
}
