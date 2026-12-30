//! COSM-CLEAR OS-independent core (Rev.3 compliant).
//!
//! Deterministic, pure-Rust record store. No runtime dependency on
//! COSM-OS, TUFF-DB, CSE, Relay, or MLA. Records are the caller's
//! original byte strings, compressed with standard Zstd and sealed
//! with AES-256-GCM. No meaning interpretation, deduplication, or
//! search is performed.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{compress_to_vec, CompressionLevel};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as IoRead, Write as IoWrite};
use std::path::{Path, PathBuf};

pub mod coalesce;
pub mod ipc;
pub mod key_guard;
pub mod nonce_alloc;
pub mod record_v3;

pub use key_guard::ClearKeyGuard;

pub const MAGIC: &[u8; 8] = b"CLEAR002";
pub const VERSION: u16 = 2;
pub const MAX_NAME: usize = 100;

/// Rev.3 §4 / §6.1 proposed limits (not formally frozen as spec constants;
/// subject to approval after measurement).
pub const MAX_APPEND: usize = 64 * 1024 * 1024;
pub const MAX_LOG: usize = 1024 * 1024 * 1024;
pub const MAX_SEALED_LOG: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_STATE_BYTES: usize = 16 * 1024;
pub const MAX_USERS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CREDENTIALS: usize = 4096;
pub const MAX_LOGS: usize = 4096;
pub const MAX_ZSTD_WINDOW: u64 = 64 * 1024 * 1024;
/// Rev.4 §6: 6 GiB processing budget proposal is withdrawn.
pub const MAX_ID_BYTES: usize = 1024;

/// Whether durable ACK is established on the current OS (Rev.3 §5).
/// Windows durable ACK is NOT established until power-loss testing completes.
pub const DURABLE_ACK_SUPPORTED: bool = cfg!(unix);

pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Log = 1,
    State = 2,
    Intent = 3,
    Users = 4,
    Wrap = 5,
    Recovery = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Mcp = 1,
    Process = 2,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Mcp => "mcp",
            Kind::Process => "process",
        }
    }

    pub fn parse(s: &str) -> Result<Self, ClearError> {
        match s {
            "mcp" => Ok(Kind::Mcp),
            "process" => Ok(Kind::Process),
            _ => Err(ClearError::InvalidId),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalId {
    pub kind: Kind,
    pub name: Vec<u8>,
}

impl CanonicalId {
    pub fn new(kind: Kind, name: &[u8]) -> Result<Self, ClearError> {
        if name.is_empty() || name.len() > MAX_NAME {
            return Err(ClearError::InvalidId);
        }
        if std::str::from_utf8(name).is_err() {
            return Err(ClearError::InvalidId);
        }
        Ok(Self {
            kind,
            name: name.to_vec(),
        })
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.name.len());
        out.push(self.kind as u8);
        out.extend_from_slice(&(self.name.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.name);
        out
    }

    pub fn hex(&self) -> String {
        hex_encode(&self.name)
    }

    pub fn dir(&self) -> &'static str {
        self.kind.as_str()
    }

    pub fn log_path(&self, root: &Path) -> PathBuf {
        root.join("logs")
            .join(self.dir())
            .join(format!("id-{}.AES", self.hex()))
    }

    pub fn state_path(&self, root: &Path) -> PathBuf {
        root.join("logs")
            .join(self.dir())
            .join(format!("id-{}.state.AES", self.hex()))
    }

    pub fn intent_path(&self, root: &Path) -> PathBuf {
        root.join("logs")
            .join(self.dir())
            .join(format!("id-{}.intent.AES", self.hex()))
    }

    pub fn quarantine_marker_path(&self, root: &Path) -> PathBuf {
        root.join("logs")
            .join(self.dir())
            .join(format!("id-{}.quarantined", self.hex()))
    }

    pub fn tmp_log_path(&self, root: &Path, generation: u64) -> PathBuf {
        root.join("logs")
            .join(self.dir())
            .join(format!(".tmp-{}-log-{}", self.hex(), generation))
    }

    pub fn tmp_state_path(&self, root: &Path, generation: u64) -> PathBuf {
        root.join("logs")
            .join(self.dir())
            .join(format!(".tmp-{}-state-{}", self.hex(), generation))
    }

    pub fn tmp_rec_path(&self, root: &Path, generation: u64) -> PathBuf {
        root.join("logs")
            .join(self.dir())
            .join(format!(".tmp-{}-rec-{}", self.hex(), generation))
    }

    pub fn tmp_intent_path(&self, root: &Path) -> PathBuf {
        root.join("logs")
            .join(self.dir())
            .join(format!(".tmp-{}-intent", self.hex()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClearError {
    InvalidId,
    InvalidArgument(String),
    InvalidEnvelope,
    AuthFailed,
    Stale,
    AlreadyCommitted,
    Unknown,
    UnknownCommit(String),
    NotFound,
    InvalidState,
    Integrity,
    Quarantined,
    Capacity,
    Busy,
    Io(String),
    Random,
    CmgUnavailable(String),
    NonceExhausted,
}

impl ClearError {
    pub fn exit_code(&self) -> i32 {
        match self {
            ClearError::InvalidId | ClearError::InvalidArgument(_) => 2,
            ClearError::AuthFailed => 3,
            ClearError::NotFound => 4,
            ClearError::InvalidEnvelope
            | ClearError::Random
            | ClearError::CmgUnavailable(_)
            | ClearError::NonceExhausted => 5,
            ClearError::Integrity | ClearError::InvalidState | ClearError::Quarantined => 6,
            ClearError::Capacity | ClearError::Io(_) => 7,
            ClearError::UnknownCommit(_) => 8,
            ClearError::Stale => 9,
            ClearError::Busy => 10,
            ClearError::Unknown => 11,
            ClearError::AlreadyCommitted => 12,
        }
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], ClearError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| ClearError::Random)?;
    Ok(buf)
}

pub fn hkdf_sha256(key: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, ClearError> {
    let mut out = vec![0u8; len];
    Hkdf::<Sha256>::new(Some(salt), key)
        .expand(info, &mut out)
        .map_err(|_| ClearError::InvalidEnvelope)?;
    Ok(out)
}

fn derive_key(
    master: &[u8; 32],
    salt: &[u8; 32],
    instance: &[u8; 16],
    purpose: Purpose,
    id: &[u8],
) -> Result<[u8; 32], ClearError> {
    let mut info = Vec::with_capacity(10 + 16 + 1 + 4 + id.len());
    info.extend_from_slice(b"COSM-CLEAR");
    info.extend_from_slice(instance);
    info.push(purpose as u8);
    info.extend_from_slice(&(id.len() as u32).to_be_bytes());
    info.extend_from_slice(id);
    let mut out = hkdf_sha256(master, salt, &info, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    zeroize_bytes(&mut out);
    Ok(key)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_file(path: &Path) -> Result<Option<String>, ClearError> {
    if !path.exists() {
        return Ok(None);
    }
    let mut f = File::open(path).map_err(|e| ClearError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| ClearError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(hex_encode(&hasher.finalize())))
}

// ---------------------------------------------------------------------------
// OS file-sync, atomic publish/replace, and exclusive store lock primitives
// ---------------------------------------------------------------------------

pub fn fsync_file(path: &Path) -> Result<(), ClearError> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .or_else(|_| OpenOptions::new().read(true).open(path))
        .map_err(|e| ClearError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
    Ok(())
}

pub fn fsync_dir(dir: &Path) -> Result<(), ClearError> {
    #[cfg(unix)]
    {
        let f = File::open(dir).map_err(|e| ClearError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
    }
    #[cfg(windows)]
    {
        let _ = dir;
        // Rev.3 §5: Windows directory durability via FlushFileBuffers on volume
        // is not established; durable ACK is disabled on Windows.
    }
    Ok(())
}

/// Write data to a brand-new file using O_EXCL semantics (create_new) and fsync.
pub fn create_file_excl(path: &Path, data: &[u8]) -> Result<(), ClearError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| ClearError::Io(e.to_string()))?;
    f.write_all(data).map_err(|e| ClearError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
    Ok(())
}

/// Atomically publish `src` to `dst` without replacing an existing `dst`.
pub fn atomic_publish_noreplace(src: &Path, dst: &Path) -> Result<(), ClearError> {
    #[cfg(unix)]
    {
        fs::hard_link(src, dst).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::remove_file(src).map_err(|e| ClearError::Io(e.to_string()))?;
    }
    #[cfg(windows)]
    {
        if dst.exists() {
            return Err(ClearError::Io("destination already exists".into()));
        }
        fs::rename(src, dst).map_err(|e| ClearError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Atomically replace `dst` with `src`.
pub fn atomic_replace(src: &Path, dst: &Path) -> Result<(), ClearError> {
    #[cfg(unix)]
    {
        fs::rename(src, dst).map_err(|e| ClearError::Io(e.to_string()))?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        let s: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let d: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                s.as_ptr(),
                d.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(ClearError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
    }
    Ok(())
}

pub fn remove_file_strict(path: &Path) -> Result<(), ClearError> {
    fs::remove_file(path).map_err(|e| ClearError::Io(e.to_string()))
}

pub struct StoreLock {
    _file: File,
}

impl StoreLock {
    pub fn acquire(root: &Path) -> Result<Self, ClearError> {
        let lock_path = root.join(".clear.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| ClearError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            const LOCK_EX: i32 = 2;
            const LOCK_NB: i32 = 4;
            extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc != 0 {
                return Err(ClearError::Busy);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
            const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
            #[repr(C)]
            struct Overlapped {
                internal: usize,
                internal_high: usize,
                offset: u32,
                offset_high: u32,
                h_event: *mut core::ffi::c_void,
            }
            extern "system" {
                fn LockFileEx(
                    h_file: *mut core::ffi::c_void,
                    dw_flags: u32,
                    dw_reserved: u32,
                    n_number_of_bytes_to_lock_low: u32,
                    n_number_of_bytes_to_lock_high: u32,
                    lp_overlapped: *mut Overlapped,
                ) -> i32;
            }
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: std::ptr::null_mut(),
            };
            let ok = unsafe {
                LockFileEx(
                    file.as_raw_handle() as *mut core::ffi::c_void,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &mut ov,
                )
            };
            if ok == 0 {
                return Err(ClearError::Busy);
            }
        }
        Ok(Self { _file: file })
    }
}

// ---------------------------------------------------------------------------
// JSON duplicate-key rejection (Rev.3 §3)
// ---------------------------------------------------------------------------

pub fn reject_duplicate_json_keys(input: &str) -> Result<(), ClearError> {
    let bytes = input.as_bytes();
    let mut i = 0;

    fn skip_ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
            *i += 1;
        }
    }

    fn parse_string(b: &[u8], i: &mut usize) -> Result<String, ClearError> {
        if *i >= b.len() || b[*i] != b'"' {
            return Err(ClearError::InvalidState);
        }
        *i += 1;
        let start = *i;
        while *i < b.len() {
            match b[*i] {
                b'\\' => {
                    *i = i.checked_add(2).ok_or(ClearError::InvalidState)?;
                }
                b'"' => {
                    let s = std::str::from_utf8(&b[start..*i])
                        .map_err(|_| ClearError::InvalidState)?
                        .to_string();
                    *i += 1;
                    return Ok(s);
                }
                _ => *i += 1,
            }
        }
        Err(ClearError::InvalidState)
    }

    fn parse_value(b: &[u8], i: &mut usize, depth: usize) -> Result<(), ClearError> {
        if depth > 64 {
            return Err(ClearError::InvalidState);
        }
        skip_ws(b, i);
        if *i >= b.len() {
            return Err(ClearError::InvalidState);
        }
        match b[*i] {
            b'{' => {
                *i += 1;
                skip_ws(b, i);
                if *i < b.len() && b[*i] == b'}' {
                    *i += 1;
                    return Ok(());
                }
                let mut seen = HashSet::new();
                loop {
                    skip_ws(b, i);
                    let key = parse_string(b, i)?;
                    if !seen.insert(key) {
                        return Err(ClearError::InvalidState);
                    }
                    skip_ws(b, i);
                    if *i >= b.len() || b[*i] != b':' {
                        return Err(ClearError::InvalidState);
                    }
                    *i += 1;
                    parse_value(b, i, depth + 1)?;
                    skip_ws(b, i);
                    if *i >= b.len() {
                        return Err(ClearError::InvalidState);
                    }
                    if b[*i] == b',' {
                        *i += 1;
                    } else if b[*i] == b'}' {
                        *i += 1;
                        return Ok(());
                    } else {
                        return Err(ClearError::InvalidState);
                    }
                }
            }
            b'[' => {
                *i += 1;
                skip_ws(b, i);
                if *i < b.len() && b[*i] == b']' {
                    *i += 1;
                    return Ok(());
                }
                loop {
                    parse_value(b, i, depth + 1)?;
                    skip_ws(b, i);
                    if *i >= b.len() {
                        return Err(ClearError::InvalidState);
                    }
                    if b[*i] == b',' {
                        *i += 1;
                    } else if b[*i] == b']' {
                        *i += 1;
                        return Ok(());
                    } else {
                        return Err(ClearError::InvalidState);
                    }
                }
            }
            b'"' => {
                let _ = parse_string(b, i)?;
                Ok(())
            }
            b't' => {
                if b[*i..].starts_with(b"true") {
                    *i += 4;
                    Ok(())
                } else {
                    Err(ClearError::InvalidState)
                }
            }
            b'f' => {
                if b[*i..].starts_with(b"false") {
                    *i += 5;
                    Ok(())
                } else {
                    Err(ClearError::InvalidState)
                }
            }
            b'n' => {
                if b[*i..].starts_with(b"null") {
                    *i += 4;
                    Ok(())
                } else {
                    Err(ClearError::InvalidState)
                }
            }
            b'-' | b'0'..=b'9' => {
                while *i < b.len()
                    && matches!(
                        b[*i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    *i += 1;
                }
                Ok(())
            }
            _ => Err(ClearError::InvalidState),
        }
    }

    parse_value(bytes, &mut i, 0)?;
    skip_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err(ClearError::InvalidState);
    }
    Ok(())
}

fn parse_strict_json<T: serde::de::DeserializeOwned>(plain: &[u8]) -> Result<T, ClearError> {
    let s = std::str::from_utf8(plain).map_err(|_| ClearError::InvalidState)?;
    reject_duplicate_json_keys(s)?;
    serde_json::from_str(s).map_err(|_| ClearError::InvalidState)
}

// ---------------------------------------------------------------------------
// CLEAR002 v2 envelope & Zstd framing
// ---------------------------------------------------------------------------

pub fn encrypt_envelope(
    master: &[u8; 32],
    instance: &[u8; 16],
    generation: u64,
    purpose: Purpose,
    id: &[u8],
    plaintext: &[u8],
    compress: bool,
) -> Result<Vec<u8>, ClearError> {
    let salt = random_bytes::<32>()?;
    let nonce = random_bytes::<12>()?;
    let mut key = derive_key(master, &salt, instance, purpose, id)?;
    let mut payload = if compress {
        // ruzstd 0.9.1 marks CompressionLevel::Default as UNIMPLEMENTED;
        // Fastest (Zstd level 1 equivalent) is used and documented.
        compress_to_vec(&plaintext[..], CompressionLevel::Fastest)
    } else {
        plaintext.to_vec()
    };
    let mut header = Vec::with_capacity(100 + id.len());
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&VERSION.to_be_bytes());
    header.push(purpose as u8);
    header.push(0);
    header.extend_from_slice(instance);
    header.extend_from_slice(&generation.to_be_bytes());
    header.extend_from_slice(&(id.len() as u32).to_be_bytes());
    header.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
    header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(id);

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ClearError::InvalidEnvelope)?;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut payload)
        .map_err(|_| ClearError::InvalidEnvelope)?;
    zeroize_bytes(&mut key);
    let mut out = header;
    out.extend_from_slice(&payload);
    out.extend_from_slice(tag.as_slice());
    zeroize_bytes(&mut payload);
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeInfo {
    pub instance: [u8; 16],
    pub generation: u64,
    pub purpose: Purpose,
    pub id: Vec<u8>,
    pub expanded_len: u64,
    pub ciphertext_len: u64,
}

pub fn parse_header(bytes: &[u8]) -> Result<EnvelopeInfo, ClearError> {
    if bytes.len() < 100 + 16 {
        return Err(ClearError::InvalidEnvelope);
    }
    if &bytes[..8] != MAGIC {
        return Err(ClearError::InvalidEnvelope);
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != VERSION || bytes[11] != 0 {
        return Err(ClearError::InvalidEnvelope);
    }
    let purpose = match bytes[10] {
        1 => Purpose::Log,
        2 => Purpose::State,
        3 => Purpose::Intent,
        4 => Purpose::Users,
        5 => Purpose::Wrap,
        6 => Purpose::Recovery,
        _ => return Err(ClearError::InvalidEnvelope),
    };
    let mut instance = [0u8; 16];
    instance.copy_from_slice(&bytes[12..28]);
    let generation = u64::from_be_bytes(bytes[28..36].try_into().unwrap());
    let id_len = u32::from_be_bytes(bytes[36..40].try_into().unwrap()) as usize;
    if id_len > MAX_ID_BYTES {
        return Err(ClearError::InvalidEnvelope);
    }
    let expanded_len = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
    let ciphertext_len = u64::from_be_bytes(bytes[48..56].try_into().unwrap());
    let header_end = 100usize
        .checked_add(id_len)
        .ok_or(ClearError::InvalidEnvelope)?;
    let ct_usize = usize::try_from(ciphertext_len).map_err(|_| ClearError::InvalidEnvelope)?;
    let total_len = header_end
        .checked_add(ct_usize)
        .and_then(|v| v.checked_add(16))
        .ok_or(ClearError::InvalidEnvelope)?;
    if bytes.len() != total_len {
        return Err(ClearError::InvalidEnvelope);
    }
    Ok(EnvelopeInfo {
        instance,
        generation,
        purpose,
        id: bytes[100..header_end].to_vec(),
        expanded_len,
        ciphertext_len,
    })
}

pub fn decrypt_envelope_checked(
    master: &[u8; 32],
    bytes: &[u8],
    expected_purpose: Purpose,
    expected_instance: Option<&[u8; 16]>,
    expected_id: Option<&[u8]>,
) -> Result<(Vec<u8>, EnvelopeInfo), ClearError> {
    let info = parse_header(bytes)?;
    if info.purpose != expected_purpose {
        return Err(ClearError::InvalidEnvelope);
    }
    if let Some(inst) = expected_instance {
        if &info.instance != inst {
            return Err(ClearError::InvalidEnvelope);
        }
    }
    if let Some(eid) = expected_id {
        if info.id.as_slice() != eid {
            return Err(ClearError::InvalidEnvelope);
        }
    }
    let header_end = 100 + info.id.len();
    let mut salt_arr = [0u8; 32];
    salt_arr.copy_from_slice(&bytes[56..88]);
    let nonce = &bytes[88..100];
    let mut key = derive_key(master, &salt_arr, &info.instance, expected_purpose, &info.id)?;
    let ct_len = info.ciphertext_len as usize;
    let ciphertext = &bytes[header_end..header_end + ct_len];
    let tag_bytes = &bytes[header_end + ct_len..];
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ClearError::InvalidEnvelope)?;
    let mut plain = ciphertext.to_vec();
    let tag = aes_gcm::Tag::clone_from_slice(tag_bytes);
    let res = cipher.decrypt_in_place_detached(
        Nonce::from_slice(nonce),
        &bytes[..header_end],
        &mut plain,
        &tag,
    );
    zeroize_bytes(&mut key);
    if res.is_err() {
        zeroize_bytes(&mut plain);
        return Err(ClearError::InvalidEnvelope);
    }
    Ok((plain, info))
}

pub fn decrypt_envelope(
    master: &[u8; 32],
    bytes: &[u8],
    expected_purpose: Purpose,
) -> Result<(Vec<u8>, EnvelopeInfo), ClearError> {
    decrypt_envelope_checked(master, bytes, expected_purpose, None, None)
}

/// Inspect a Zstd frame header's declared window size without trusting it for allocation.
fn check_zstd_window_limit(payload: &[u8], max_window: u64) -> Result<(), ClearError> {
    if payload.len() < 5 {
        return Err(ClearError::Integrity);
    }
    // Standard Zstd magic: 0xFD2FB528 little-endian
    if payload[0..4] != [0x28, 0xB5, 0x2F, 0xFD] {
        return Err(ClearError::Integrity);
    }
    let fhd = payload[4];
    let single_segment = (fhd & 0x20) != 0;
    let has_dict = (fhd & 0x03) != 0;
    if has_dict {
        return Err(ClearError::Integrity);
    }
    if !single_segment {
        if payload.len() < 6 {
            return Err(ClearError::Integrity);
        }
        let wd = payload[5];
        let exponent = wd >> 3;
        let mantissa = wd & 0x07;
        let window_log = 10u32 + exponent as u32;
        if window_log >= 63 {
            return Err(ClearError::Capacity);
        }
        let window_base = 1u64 << window_log;
        let window_add = (window_base >> 3) * (mantissa as u64);
        let window_size = window_base.saturating_add(window_add);
        if window_size > max_window {
            return Err(ClearError::Capacity);
        }
    }
    Ok(())
}

pub fn decompress(payload: &[u8], expected_len: u64) -> Result<Vec<u8>, ClearError> {
    if expected_len > MAX_LOG as u64 {
        return Err(ClearError::Capacity);
    }
    check_zstd_window_limit(payload, MAX_ZSTD_WINDOW)?;
    let cursor = std::io::Cursor::new(payload);
    let mut decoder = StreamingDecoder::new(cursor).map_err(|_| ClearError::Integrity)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = decoder.read(&mut buf).map_err(|_| ClearError::Integrity)?;
        if n == 0 {
            break;
        }
        let new_len = (out.len() as u64)
            .checked_add(n as u64)
            .ok_or(ClearError::Integrity)?;
        if new_len > expected_len || new_len > MAX_LOG as u64 {
            zeroize_bytes(&mut out);
            return Err(ClearError::Integrity);
        }
        out.extend_from_slice(&buf[..n]);
    }
    if out.len() as u64 != expected_len {
        zeroize_bytes(&mut out);
        return Err(ClearError::Integrity);
    }
    // Single-frame enforcement: reject trailing bytes.
    if decoder.get_ref().position() != payload.len() as u64 {
        zeroize_bytes(&mut out);
        return Err(ClearError::Integrity);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Data structures (all deny_unknown_fields per Rev.3 §3)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogState {
    pub kind: String,
    pub name: String,
    pub generation: u64,
    pub state: String, // "NORMAL" or "EMPTY"
    pub ciphertext_sha256: String,
    pub last_operation_id: String,
    pub last_subject: String,
    pub last_kind: String,
    pub last_result: String,
    #[serde(default)]
    pub last_expected_generation: u64,
    #[serde(default)]
    pub last_added_bytes: Option<u64>,
    #[serde(default)]
    pub format_version: u16,
    #[serde(default)]
    pub committed_offset: u64,
    #[serde(default)]
    pub tail_chain: String,
    #[serde(default)]
    pub cumulative_expanded_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub instance: String,
    pub target: String,
    pub operation_id: String,
    pub confirmed_generation: u64,
    pub added_bytes: Option<u64>,
    pub durable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialEntry {
    pub uid: String,
    pub kind: String, // "admin" or "service"
    pub verifier: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsersFile {
    pub generation: u64,
    pub entries: Vec<CredentialEntry>,
    #[serde(default)]
    pub last_operation_id: String,
    #[serde(default)]
    pub last_subject: String,
    #[serde(default)]
    pub last_kind: String,
    #[serde(default)]
    pub last_expected_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentRecord {
    pub kind: String, // "append", "append_v3", "refresh", or "users"
    pub operation_id: String,
    pub subject: String,
    pub old_generation: u64,
    pub new_generation: u64,
    pub old_log_exists: bool,
    pub old_state_exists: bool,
    pub old_log_sha256: Option<String>,
    pub old_state_sha256: Option<String>,
    pub new_log_exists: bool,
    pub new_state_exists: bool,
    pub new_log_sha256: Option<String>,
    pub new_state_sha256: Option<String>,
    #[serde(default)]
    pub old_offset: u64,
    #[serde(default)]
    pub new_offset: u64,
    #[serde(default)]
    pub old_tail_chain: Option<String>,
    #[serde(default)]
    pub new_tail_chain: Option<String>,
    #[serde(default)]
    pub new_record_sha256: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecoveryReport {
    pub committed: Vec<String>,
    pub quarantined: Vec<String>,
    pub cleaned_temps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPackage {
    pub instance: String,
    pub wrapped_master_hex: String,
    pub sha256: String,
}

fn credential_verifier(credential: &[u8], kind: &str, uid: &str) -> Result<String, ClearError> {
    if kind != "admin" && kind != "service" {
        return Err(ClearError::InvalidArgument("invalid credential kind".into()));
    }
    let mut domain = Vec::with_capacity(22 + 1 + 4 + uid.len());
    domain.extend_from_slice(b"COSM-CLEAR-credential");
    domain.push(if kind == "admin" { 1 } else { 2 });
    domain.extend_from_slice(&(uid.len() as u32).to_be_bytes());
    domain.extend_from_slice(uid.as_bytes());
    let mut mac: Hmac<Sha256> =
        Mac::new_from_slice(credential).map_err(|_| ClearError::AuthFailed)?;
    mac.update(&domain);
    Ok(hex_encode(&mac.finalize().into_bytes()))
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, ClearError> {
    if s.len() % 2 != 0 {
        return Err(ClearError::InvalidState);
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0]).ok_or(ClearError::InvalidState)?;
        let lo = hex_nibble(chunk[1]).ok_or(ClearError::InvalidState)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn wrap_key_from_secret(secret: &[u8; 32], instance: &[u8; 16], purpose: Purpose) -> Result<[u8; 32], ClearError> {
    let mut info = Vec::with_capacity(24 + 16);
    info.extend_from_slice(b"COSM-CLEAR-keywrap");
    info.extend_from_slice(instance);
    info.push(purpose as u8);
    let mut out = hkdf_sha256(secret, b"COSM-CLEAR-wrap-salt", &info, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    zeroize_bytes(&mut out);
    Ok(key)
}

/// Read a secret from a file path (no environment variables).
pub fn read_secret_file_hex32(path: &Path) -> Result<[u8; 32], ClearError> {
    let s = fs::read_to_string(path).map_err(|e| ClearError::Io(e.to_string()))?;
    let trimmed = s.trim();
    let mut bytes = hex_decode(trimmed)?;
    if bytes.len() != 32 {
        zeroize_bytes(&mut bytes);
        return Err(ClearError::InvalidEnvelope);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    zeroize_bytes(&mut bytes);
    Ok(out)
}

/// Read a credential byte slice from a file path (trims trailing CR/LF only).
pub fn read_credential_file(path: &Path) -> Result<Vec<u8>, ClearError> {
    let buf = fs::read(path).map_err(|e| ClearError::Io(e.to_string()))?;
    let mut end = buf.len();
    while end > 0 && matches!(buf[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    Ok(buf[..end].to_vec())
}

pub fn read_credential_from_stdin() -> Result<Vec<u8>, ClearError> {
    let mut buf = Vec::new();
    std::io::stdin()
        .lock()
        .read_to_end(&mut buf)
        .map_err(|_| ClearError::Io("stdin".into()))?;
    let mut end = buf.len();
    while end > 0 && matches!(buf[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    Ok(buf[..end].to_vec())
}

// ---------------------------------------------------------------------------
// ClearStore
// ---------------------------------------------------------------------------

pub struct ClearStore {
    pub root: PathBuf,
    key_guard: ClearKeyGuard,
    nonce_alloc: nonce_alloc::NonceAllocator,
    pub instance: [u8; 16],
    dirty_unknown_commit: std::sync::Mutex<HashSet<String>>,
}

impl ClearStore {
    /// Initialize a brand-new store via staging directory and atomic no-replace publish (Rev.3 §7).
    ///
    /// Returns `(ClearStore, recovery_package_bytes)` once published.
    /// If `confirm_recovery_saved` is false, the staged directory is kept unpublished and
    /// `Err(ClearError::InvalidState)` is returned after writing the recovery package.
    pub fn init_with_secrets(
        root: &Path,
        admin_uid: &str,
        admin_credential: &[u8],
        wrap_secret: &[u8; 32],
        recovery_secret: &[u8; 32],
        confirm_recovery_saved: bool,
    ) -> Result<(Self, Vec<u8>), ClearError> {
        if root.exists() {
            return Err(ClearError::InvalidState);
        }
        if admin_uid.is_empty() || admin_credential.is_empty() {
            return Err(ClearError::InvalidArgument("empty admin uid or credential".into()));
        }
        let parent = root.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| ClearError::Io(e.to_string()))?;
        }
        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ClearError::InvalidArgument("invalid store path".into()))?;
        let stage = parent.join(format!(".clear-stage-{}", name));
        if stage.exists() {
            return Err(ClearError::InvalidState);
        }

        let mut master = random_bytes::<32>()?;
        let instance = random_bytes::<16>()?;

        fs::create_dir(&stage).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::create_dir(stage.join("keys")).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::create_dir(stage.join("control")).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::create_dir(stage.join("logs")).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::create_dir(stage.join("logs").join("mcp")).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::create_dir(stage.join("logs").join("process"))
            .map_err(|e| ClearError::Io(e.to_string()))?;

        // 1. OS/local wrap of master key
        let mut wrap_key = wrap_key_from_secret(wrap_secret, &instance, Purpose::Wrap)?;
        let wrapped = encrypt_envelope(
            &wrap_key,
            &instance,
            1,
            Purpose::Wrap,
            b"master",
            &master,
            false,
        )?;
        zeroize_bytes(&mut wrap_key);
        create_file_excl(&stage.join("keys/master.wrap"), &wrapped)?;

        // 2. Recovery package (separate recovery secret)
        let mut rec_key = wrap_key_from_secret(recovery_secret, &instance, Purpose::Recovery)?;
        let rec_env = encrypt_envelope(
            &rec_key,
            &instance,
            1,
            Purpose::Recovery,
            b"recovery",
            &master,
            false,
        )?;
        zeroize_bytes(&mut rec_key);
        let rec_pkg = RecoveryPackage {
            instance: hex_encode(&instance),
            wrapped_master_hex: hex_encode(&rec_env),
            sha256: hex_encode(&sha256(&rec_env)),
        };
        let rec_pkg_bytes =
            serde_json::to_vec(&rec_pkg).map_err(|_| ClearError::Io("serialize".into()))?;
        create_file_excl(&stage.join("keys/recovery.pkg"), &rec_pkg_bytes)?;

        // 3. Initial users file
        let users = UsersFile {
            generation: 1,
            entries: vec![CredentialEntry {
                uid: admin_uid.to_string(),
                kind: "admin".into(),
                verifier: credential_verifier(admin_credential, "admin", admin_uid)?,
            }],
            last_operation_id: "init".into(),
            last_subject: admin_uid.to_string(),
            last_kind: "init".into(),
            last_expected_generation: 0,
        };
        Self::write_users_file_excl(&stage, &instance, &master, &users)?;
        fsync_dir(&stage.join("keys"))?;
        fsync_dir(&stage.join("control"))?;
        fsync_dir(&stage.join("logs").join("mcp"))?;
        fsync_dir(&stage.join("logs").join("process"))?;
        fsync_dir(&stage)?;

        if !confirm_recovery_saved {
            zeroize_bytes(&mut master);
            return Err(ClearError::InvalidState);
        }

        let key_guard = ClearKeyGuard::from_master(&mut master)?;
        nonce_alloc::NonceAllocator::init_at(&stage, &key_guard, &instance, 1)?;
        fsync_dir(&stage.join("keys"))?;

        // Atomic no-replace publish check
        if root.exists() {
            return Err(ClearError::InvalidState);
        }
        fs::rename(&stage, root).map_err(|e| ClearError::UnknownCommit(e.to_string()))?;
        fsync_dir(parent).map_err(|e| ClearError::UnknownCommit(format!("{:?}", e)))?;

        let nonce_alloc = nonce_alloc::NonceAllocator::open(root, &key_guard, &instance)?;
        Ok((
            Self {
                root: root.to_path_buf(),
                key_guard,
                nonce_alloc,
                instance,
                dirty_unknown_commit: std::sync::Mutex::new(HashSet::new()),
            },
            rec_pkg_bytes,
        ))
    }

    /// Convenience init using the same secret for both wrap and recovery (for unit tests).
    pub fn init(
        root: &Path,
        admin_uid: &str,
        admin_credential: &[u8],
        wrap_secret: &[u8; 32],
    ) -> Result<Self, ClearError> {
        let (store, _) = Self::init_with_secrets(
            root,
            admin_uid,
            admin_credential,
            wrap_secret,
            wrap_secret,
            true,
        )?;
        Ok(store)
    }

    pub fn open(root: &Path, wrap_secret: &[u8; 32]) -> Result<Self, ClearError> {
        let wrapped = fs::read(root.join("keys/master.wrap")).map_err(|_| ClearError::NotFound)?;
        let header = parse_header(&wrapped)?;
        if header.purpose != Purpose::Wrap || header.id.as_slice() != b"master" {
            return Err(ClearError::InvalidEnvelope);
        }
        let mut wrap_key = wrap_key_from_secret(wrap_secret, &header.instance, Purpose::Wrap)?;
        let (mut plain, info) = decrypt_envelope_checked(
            &wrap_key,
            &wrapped,
            Purpose::Wrap,
            Some(&header.instance),
            Some(b"master"),
        )?;
        zeroize_bytes(&mut wrap_key);
        if plain.len() != 32 {
            zeroize_bytes(&mut plain);
            return Err(ClearError::InvalidEnvelope);
        }
        let mut master = [0u8; 32];
        master.copy_from_slice(&plain);
        zeroize_bytes(&mut plain);
        let key_guard = ClearKeyGuard::from_master(&mut master)?;
        let nonce_alloc = nonce_alloc::NonceAllocator::open(root, &key_guard, &info.instance)?;
        Ok(Self {
            root: root.to_path_buf(),
            key_guard,
            nonce_alloc,
            instance: info.instance,
            dirty_unknown_commit: std::sync::Mutex::new(HashSet::new()),
        })
    }

    /// Offline exclusive recovery (Rev.3 §7):
    /// Decrypts recovery package with `recovery_secret`, verifies existing admin credential
    /// against `control/users.AES`, then atomically re-wraps `keys/master.wrap` with
    /// `new_wrap_secret`. Never modifies logs or credentials.
    pub fn recover_master_wrap(
        root: &Path,
        recovery_secret: &[u8; 32],
        recovery_package_bytes: &[u8],
        existing_admin_uid: &str,
        existing_admin_credential: &[u8],
        new_wrap_secret: &[u8; 32],
    ) -> Result<[u8; 16], ClearError> {
        let _lock = StoreLock::acquire(root)?;
        let pkg: RecoveryPackage = parse_strict_json(recovery_package_bytes)?;
        let rec_env = hex_decode(&pkg.wrapped_master_hex)?;
        if !constant_time_eq(hex_encode(&sha256(&rec_env)).as_bytes(), pkg.sha256.as_bytes()) {
            return Err(ClearError::Integrity);
        }
        let inst_bytes = hex_decode(&pkg.instance)?;
        if inst_bytes.len() != 16 {
            return Err(ClearError::InvalidEnvelope);
        }
        let mut instance = [0u8; 16];
        instance.copy_from_slice(&inst_bytes);

        let mut rec_key = wrap_key_from_secret(recovery_secret, &instance, Purpose::Recovery)?;
        let (mut plain_master, _info) = decrypt_envelope_checked(
            &rec_key,
            &rec_env,
            Purpose::Recovery,
            Some(&instance),
            Some(b"recovery"),
        )?;
        zeroize_bytes(&mut rec_key);
        if plain_master.len() != 32 {
            zeroize_bytes(&mut plain_master);
            return Err(ClearError::InvalidEnvelope);
        }
        let mut master = [0u8; 32];
        master.copy_from_slice(&plain_master);
        zeroize_bytes(&mut plain_master);

        let key_guard = ClearKeyGuard::from_master(&mut master)?;
        let nonce_alloc = nonce_alloc::NonceAllocator::open(root, &key_guard, &instance)?;
        let store = Self {
            root: root.to_path_buf(),
            key_guard,
            nonce_alloc,
            instance,
            dirty_unknown_commit: std::sync::Mutex::new(HashSet::new()),
        };
        // Must verify existing admin credential before re-wrapping.
        store.verify_credential(existing_admin_uid, existing_admin_credential, "admin")?;

        let mut new_wrap_key = wrap_key_from_secret(new_wrap_secret, &instance, Purpose::Wrap)?;
        let new_wrapped = store.with_key_scope(|master_key| {
            encrypt_envelope(
                &new_wrap_key,
                &instance,
                1,
                Purpose::Wrap,
                b"master",
                master_key,
                false,
            )
        })??;
        zeroize_bytes(&mut new_wrap_key);

        let keys_dir = root.join("keys");
        let tmp = keys_dir.join(".tmp-master.wrap");
        let _ = fs::remove_file(&tmp);
        create_file_excl(&tmp, &new_wrapped)?;
        fsync_dir(&keys_dir)?;
        atomic_replace(&tmp, &keys_dir.join("master.wrap"))?;
        fsync_file(&keys_dir.join("master.wrap"))?;
        fsync_dir(&keys_dir)?;

        Ok(instance)
    }

    fn write_users_file_excl(
        root: &Path,
        instance: &[u8; 16],
        master: &[u8; 32],
        users: &UsersFile,
    ) -> Result<(), ClearError> {
        let json = serde_json::to_vec(users).map_err(|_| ClearError::Io("serialize".into()))?;
        if json.len() > MAX_USERS_BYTES {
            return Err(ClearError::Capacity);
        }
        let env = encrypt_envelope(
            master,
            instance,
            users.generation,
            Purpose::Users,
            b"users",
            &json,
            false,
        )?;
        let path = root.join("control/users.AES");
        create_file_excl(&path, &env)?;
        Ok(())
    }

    fn users_path(&self) -> PathBuf {
        self.root.join("control/users.AES")
    }

    fn users_intent_path(&self) -> PathBuf {
        self.root.join("control/users.intent.AES")
    }

    fn users_quarantine_path(&self) -> PathBuf {
        self.root.join("control/users.quarantined")
    }

    /// Scoped access to the CMG-protected master key (never returns raw key bytes).
    /// Replaces the removed `master_for_test()` API (IMPLEMENT-007).
    pub fn with_key_scope<R, F>(&self, f: F) -> Result<R, ClearError>
    where
        F: FnOnce(&[u8; 32]) -> R,
    {
        self.key_guard.with_master_key(f)
    }

    pub fn next_nonce(&self) -> Result<[u8; 12], ClearError> {
        self.nonce_alloc.next_nonce(&self.key_guard)
    }

    pub fn key_protection_summary(&self) -> String {
        self.key_guard.hardening_summary()
    }

    pub fn is_dump_resistant_active(&self) -> bool {
        self.key_guard.is_dump_resistant_active()
    }

    pub fn nonce_snapshot(&self) -> (u128, u128, u64) {
        self.nonce_alloc.snapshot()
    }

    pub fn set_nonce_reserved_for_test(&self, val: u128) -> Result<(), ClearError> {
        self.nonce_alloc.set_reserved_for_test(&self.key_guard, val)
    }

    pub fn read_users(&self) -> Result<UsersFile, ClearError> {
        if self.users_quarantine_path().exists() {
            return Err(ClearError::Quarantined);
        }
        let bytes = fs::read(self.users_path()).map_err(|_| ClearError::NotFound)?;
        let (mut plain, info) = self.key_guard.with_master_key(|master| {
            decrypt_envelope_checked(
                master,
                &bytes,
                Purpose::Users,
                Some(&self.instance),
                Some(b"users"),
            )
        })??;
        let users_res: Result<UsersFile, ClearError> = parse_strict_json(&plain);
        zeroize_bytes(&mut plain);
        let users = users_res?;
        if info.generation != users.generation {
            return Err(ClearError::Integrity);
        }
        Ok(users)
    }

    /// Authenticate a credential. Always returns `AuthFailed` without leaking subject existence.
    pub fn verify_credential(
        &self,
        uid: &str,
        credential: &[u8],
        kind: &str,
    ) -> Result<(), ClearError> {
        let users = self.read_users()?;
        let expected = users
            .entries
            .iter()
            .find(|e| e.uid == uid && e.kind == kind)
            .ok_or(ClearError::AuthFailed)?;
        let actual = credential_verifier(credential, kind, uid)?;
        if !constant_time_eq(actual.as_bytes(), expected.verifier.as_bytes()) {
            return Err(ClearError::AuthFailed);
        }
        Ok(())
    }

    /// Authenticate either admin or service, returning the verified role ("admin" or "service").
    pub fn authenticate_any(
        &self,
        uid: &str,
        kind: &str,
        credential: &[u8],
    ) -> Result<String, ClearError> {
        if kind != "admin" && kind != "service" {
            return Err(ClearError::AuthFailed);
        }
        self.verify_credential(uid, credential, kind)?;
        Ok(kind.to_string())
    }

    pub fn mark_unknown_commit(&self, id: &CanonicalId) {
        if let Ok(mut g) = self.dirty_unknown_commit.lock() {
            g.insert(format!("{}:{}", id.kind.as_str(), id.hex()));
        }
    }

    pub fn check_ready_for_access(&self, id: &CanonicalId) -> Result<(), ClearError> {
        self.check_not_quarantined(id)?;
        let key = format!("{}:{}", id.kind.as_str(), id.hex());
        if let Ok(g) = self.dirty_unknown_commit.lock() {
            if g.contains(&key) {
                return Err(ClearError::UnknownCommit(
                    "target locked after UNKNOWN_COMMIT until recovery completes".into(),
                ));
            }
        }
        Ok(())
    }

    fn check_not_quarantined(&self, id: &CanonicalId) -> Result<(), ClearError> {
        if id.quarantine_marker_path(&self.root).exists() {
            return Err(ClearError::Quarantined);
        }
        Ok(())
    }

    fn mark_quarantined(&self, id: &CanonicalId, reason: &str) -> Result<(), ClearError> {
        let marker = id.quarantine_marker_path(&self.root);
        let dir = marker.parent().unwrap();
        fs::create_dir_all(dir).map_err(|e| ClearError::Io(e.to_string()))?;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&marker)
            .map_err(|e| ClearError::Io(e.to_string()))?;
        f.write_all(reason.as_bytes())
            .map_err(|e| ClearError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
        fsync_dir(dir)?;
        Ok(())
    }

    pub(crate) fn build_state_envelope(&self, id: &CanonicalId, state: &LogState) -> Result<Vec<u8>, ClearError> {
        let json = serde_json::to_vec(state).map_err(|_| ClearError::Io("serialize".into()))?;
        if json.len() > MAX_STATE_BYTES {
            return Err(ClearError::Capacity);
        }
        self.key_guard.with_master_key(|master| {
            encrypt_envelope(
                master,
                &self.instance,
                state.generation,
                Purpose::State,
                &id.bytes(),
                &json,
                false,
            )
        })?
    }

    pub(crate) fn read_state_from_bytes(&self, id: &CanonicalId, bytes: &[u8]) -> Result<LogState, ClearError> {
        let (mut plain, info) = self.key_guard.with_master_key(|master| {
            decrypt_envelope_checked(
                master,
                bytes,
                Purpose::State,
                Some(&self.instance),
                Some(&id.bytes()),
            )
        })??;
        let res: Result<LogState, ClearError> = parse_strict_json(&plain);
        zeroize_bytes(&mut plain);
        let state = res?;
        if info.generation != state.generation {
            return Err(ClearError::Integrity);
        }
        if state.kind != id.kind.as_str() || state.name.as_bytes() != id.name.as_slice() {
            return Err(ClearError::Integrity);
        }
        Ok(state)
    }

    fn read_state(&self, id: &CanonicalId) -> Result<Option<LogState>, ClearError> {
        let path = id.state_path(&self.root);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path).map_err(|e| ClearError::Io(e.to_string()))?;
        Ok(Some(self.read_state_from_bytes(id, &bytes)?))
    }

    fn read_log(&self, id: &CanonicalId) -> Result<Vec<u8>, ClearError> {
        fs::read(id.log_path(&self.root)).map_err(|e| ClearError::Io(e.to_string()))
    }

    fn verify_log_state_internal(
        &self,
        id: &CanonicalId,
        expand_zstd: bool,
    ) -> Result<(LogState, Option<Vec<u8>>), ClearError> {
        self.check_not_quarantined(id)?;
        let state_exists = id.state_path(&self.root).exists();
        let log_exists = id.log_path(&self.root).exists();
        if !state_exists && !log_exists {
            return Err(ClearError::NotFound);
        }
        if state_exists != log_exists {
            return Err(ClearError::Integrity);
        }
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        let log_path = id.log_path(&self.root);
        if state.state == "EMPTY" {
            let len = fs::metadata(&log_path)
                .map_err(|_| ClearError::Integrity)?
                .len();
            if len != 0 {
                return Err(ClearError::Integrity);
            }
            if state.ciphertext_sha256 != hex_encode(&sha256(&[])) {
                return Err(ClearError::Integrity);
            }
            return Ok((state, Some(Vec::new())));
        }
        if state.state != "NORMAL" {
            return Err(ClearError::Integrity);
        }
        // Rev.4 CLEAR003 append-only chain path (O(single record) memory)
        if state.format_version == record_v3::VERSION_V3 {
            let tail_vec = hex_decode(&state.tail_chain).map_err(|_| ClearError::Integrity)?;
            if tail_vec.len() != 32 {
                return Err(ClearError::Integrity);
            }
            let mut tail = [0u8; 32];
            tail.copy_from_slice(&tail_vec);
            if expand_zstd {
                let mut out = Vec::new();
                self.key_guard.with_master_key(|master| {
                    record_v3::stream_export_chain_file(
                        master,
                        &self.instance,
                        &id.bytes(),
                        &log_path,
                        state.committed_offset,
                        state.generation,
                        &tail,
                        &mut out,
                    )
                })??;
                return Ok((state, Some(out)));
            } else {
                self.key_guard.with_master_key(|master| {
                    record_v3::verify_chain_file(
                        master,
                        &self.instance,
                        &id.bytes(),
                        &log_path,
                        state.committed_offset,
                        state.generation,
                        &tail,
                        false,
                    )
                })??;
                return Ok((state, None));
            }
        }
        // Legacy CLEAR002 read-only path (preserved without automatic migration)
        let bytes = self.read_log(id).map_err(|_| ClearError::Integrity)?;
        if bytes.is_empty() {
            return Err(ClearError::Integrity);
        }
        let actual_sha = hex_encode(&sha256(&bytes));
        if !constant_time_eq(actual_sha.as_bytes(), state.ciphertext_sha256.as_bytes()) {
            return Err(ClearError::Integrity);
        }
        let (mut plain, info) = self.key_guard.with_master_key(|master| {
            decrypt_envelope_checked(
                master,
                &bytes,
                Purpose::Log,
                Some(&self.instance),
                Some(&id.bytes()),
            )
        })?
        .map_err(|_| ClearError::Integrity)?;
        if info.generation != state.generation {
            zeroize_bytes(&mut plain);
            return Err(ClearError::Integrity);
        }
        if expand_zstd {
            let content = decompress(&plain, info.expanded_len)?;
            zeroize_bytes(&mut plain);
            Ok((state, Some(content)))
        } else {
            zeroize_bytes(&mut plain);
            Ok((state, None))
        }
    }

    fn verify_log_state(&self, id: &CanonicalId) -> Result<LogState, ClearError> {
        self.check_not_quarantined(id)?;
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        if state.format_version == record_v3::VERSION_V3 && state.state == "NORMAL" {
            let tail_vec = hex_decode(&state.tail_chain).map_err(|_| ClearError::Integrity)?;
            if tail_vec.len() != 32 {
                return Err(ClearError::Integrity);
            }
            let mut tail = [0u8; 32];
            tail.copy_from_slice(&tail_vec);
            self.key_guard.with_master_key(|master| {
                record_v3::verify_chain_file(
                    master,
                    &self.instance,
                    &id.bytes(),
                    &id.log_path(&self.root),
                    state.committed_offset,
                    state.generation,
                    &tail,
                    true,
                )
            })??;
            return Ok(state);
        }
        let (state, mut content) = self.verify_log_state_internal(id, true)?;
        if let Some(ref mut c) = content {
            zeroize_bytes(c);
        }
        Ok(state)
    }

    pub(crate) fn publish_intent_no_dirsync(&self, id: &CanonicalId, intent: &IntentRecord) -> Result<(), ClearError> {
        let json = serde_json::to_vec(intent).map_err(|_| ClearError::Io("serialize".into()))?;
        let env = self.key_guard.with_master_key(|master| {
            encrypt_envelope(
                master,
                &self.instance,
                intent.new_generation,
                Purpose::Intent,
                &id.bytes(),
                &json,
                false,
            )
        })??;
        let tmp = id.tmp_intent_path(&self.root);
        let final_path = id.intent_path(&self.root);
        let _ = fs::remove_file(&tmp);
        create_file_excl(&tmp, &env)?;
        atomic_publish_noreplace(&tmp, &final_path).map_err(|e| {
            self.mark_unknown_commit(id);
            ClearError::UnknownCommit(format!("intent publish: {:?}", e))
        })?;
        Ok(())
    }

    fn publish_intent(&self, id: &CanonicalId, intent: &IntentRecord) -> Result<(), ClearError> {
        self.publish_intent_no_dirsync(id, intent)?;
        let final_path = id.intent_path(&self.root);
        let dir = final_path.parent().unwrap();
        fsync_dir(dir).map_err(|e| {
            self.mark_unknown_commit(id);
            ClearError::UnknownCommit(format!("intent dir sync: {:?}", e))
        })?;
        Ok(())
    }

    pub fn append(
        &self,
        id: &CanonicalId,
        input: &[u8],
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<Receipt, ClearError> {
        self.check_ready_for_access(id)?;
        if operation_id.is_empty() {
            return Err(ClearError::InvalidArgument("empty operation_id".into()));
        }
        if input.len() > MAX_APPEND {
            return Err(ClearError::Capacity);
        }

        let log_path = id.log_path(&self.root);
        let state_path = id.state_path(&self.root);
        let log_exists = log_path.exists();
        let state_exists = state_path.exists();

        if expected_generation == 0 {
            if log_exists || state_exists {
                if log_exists && state_exists {
                    // A04: check ALREADY_COMMITTED BEFORE returning STALE for initial append retry.
                    if let Ok(raw_state) = fs::read(&state_path) {
                        if let Ok(st) = self.read_state_from_bytes(id, &raw_state) {
                            if st.last_operation_id == operation_id
                                && st.last_subject == subject
                                && st.last_kind == "append"
                                && st.last_result == "committed"
                                && st.last_expected_generation == 0
                            {
                                return Err(ClearError::AlreadyCommitted);
                            }
                        }
                    }
                    return Err(ClearError::Stale);
                }
                return Err(ClearError::Integrity);
            }
            if self.count_logs()? >= MAX_LOGS {
                return Err(ClearError::Capacity);
            }
        }

        let (old_state, old_state_sha, old_offset, old_expanded, prev_chain) = if state_exists || log_exists {
            if !state_exists || !log_exists {
                return Err(ClearError::Integrity);
            }
            // Mixing CLEAR002 and CLEAR003 is strictly forbidden (Rev.4 §3).
            if record_v3::is_legacy_v2_file(&log_path) {
                return Err(ClearError::InvalidState);
            }
            let raw_state = fs::read(&state_path).map_err(|e| ClearError::Io(e.to_string()))?;
            let state_sha = hex_encode(&sha256(&raw_state));
            let state = self.read_state_from_bytes(id, &raw_state)?;

            if state.last_operation_id == operation_id
                && state.last_subject == subject
                && state.last_kind == "append"
                && state.last_result == "committed"
                && state.last_expected_generation == expected_generation
            {
                return Err(ClearError::AlreadyCommitted);
            }
            if state.generation != expected_generation {
                return Err(ClearError::Stale);
            }
            if state.state == "EMPTY" {
                let len = fs::metadata(&log_path)
                    .map_err(|_| ClearError::Integrity)?
                    .len();
                if len != 0 {
                    return Err(ClearError::Integrity);
                }
                (Some(state), Some(state_sha), 0u64, 0u64, record_v3::ZERO_CHAIN)
            } else if state.format_version == record_v3::VERSION_V3 && state.state == "NORMAL" {
                let len = fs::metadata(&log_path)
                    .map_err(|_| ClearError::Integrity)?
                    .len();
                if len != state.committed_offset {
                    return Err(ClearError::Integrity);
                }
                let tv = hex_decode(&state.tail_chain).map_err(|_| ClearError::Integrity)?;
                if tv.len() != 32 {
                    return Err(ClearError::Integrity);
                }
                let mut chain = [0u8; 32];
                chain.copy_from_slice(&tv);
                let off = state.committed_offset;
                let exp = state.cumulative_expanded_bytes;
                (Some(state), Some(state_sha), off, exp, chain)
            } else {
                return Err(ClearError::InvalidState);
            }
        } else {
            (None, None, 0u64, 0u64, record_v3::ZERO_CHAIN)
        };

        // A05: enforce unified cumulative expanded capacity BEFORE sealing/writing.
        let new_expanded = old_expanded
            .checked_add(input.len() as u64)
            .ok_or(ClearError::Capacity)?;
        if new_expanded > MAX_LOG as u64 {
            return Err(ClearError::Capacity);
        }

        let old_generation = old_state.as_ref().map(|s| s.generation).unwrap_or(0);
        let new_generation = old_generation
            .checked_add(1)
            .ok_or(ClearError::Capacity)?;

        let nonce = self.next_nonce()?;
        let (rec_bytes, new_chain) = self.key_guard.with_master_key(|master| {
            record_v3::seal_record_v3_with_nonce(
                master,
                &self.instance,
                new_generation,
                &id.bytes(),
                &prev_chain,
                nonce,
                input,
            )
        })??;
        let new_offset = old_offset
            .checked_add(rec_bytes.len() as u64)
            .ok_or(ClearError::Capacity)?;
        if new_offset > MAX_SEALED_LOG {
            return Err(ClearError::Capacity);
        }

        let new_rec_sha = hex_encode(&sha256(&rec_bytes));
        let new_tail_chain_hex = hex_encode(&new_chain);
        let old_tail_chain_hex = old_state
            .as_ref()
            .filter(|s| s.state == "NORMAL")
            .map(|_| hex_encode(&prev_chain));

        let new_state = LogState {
            kind: id.kind.as_str().to_string(),
            name: String::from_utf8_lossy(&id.name).into_owned(),
            generation: new_generation,
            state: "NORMAL".into(),
            ciphertext_sha256: String::new(), // Rev.4: whole-file hash recomputation abolished on append
            last_operation_id: operation_id.to_string(),
            last_subject: subject.to_string(),
            last_kind: "append".into(),
            last_result: "committed".into(),
            last_expected_generation: expected_generation,
            last_added_bytes: Some(input.len() as u64),
            format_version: record_v3::VERSION_V3,
            committed_offset: new_offset,
            tail_chain: new_tail_chain_hex.clone(),
            cumulative_expanded_bytes: new_expanded,
        };
        let new_state_env = self.build_state_envelope(id, &new_state)?;
        let new_state_sha = hex_encode(&sha256(&new_state_env));

        let dir = log_path.parent().unwrap();
        fs::create_dir_all(dir).map_err(|e| ClearError::Io(e.to_string()))?;
        let rec_tmp = id.tmp_rec_path(&self.root, new_generation);
        let state_tmp = id.tmp_state_path(&self.root, new_generation);

        if let Err(e) = create_file_excl(&rec_tmp, &rec_bytes) {
            let _ = fs::remove_file(&rec_tmp);
            return Err(e);
        }
        if let Err(e) = create_file_excl(&state_tmp, &new_state_env) {
            let _ = fs::remove_file(&rec_tmp);
            let _ = fs::remove_file(&state_tmp);
            return Err(e);
        }
        if let Err(e) = fsync_dir(dir) {
            let _ = fs::remove_file(&rec_tmp);
            let _ = fs::remove_file(&state_tmp);
            return Err(e);
        }

        let intent = IntentRecord {
            kind: "append_v3".into(),
            operation_id: operation_id.to_string(),
            subject: subject.to_string(),
            old_generation,
            new_generation,
            old_log_exists: log_exists,
            old_state_exists: state_exists,
            old_log_sha256: None,
            old_state_sha256: old_state_sha,
            new_log_exists: true,
            new_state_exists: true,
            new_log_sha256: None,
            new_state_sha256: Some(new_state_sha),
            old_offset,
            new_offset,
            old_tail_chain: old_tail_chain_hex,
            new_tail_chain: Some(new_tail_chain_hex),
            new_record_sha256: Some(new_rec_sha),
        };
        self.publish_intent(id, &intent)?;

        // Post-intent-publish phase: append ONLY the new record at old_offset.
        // Existing committed prefix bytes [0..old_offset] are NEVER rewritten.
        {
            use std::io::Seek;
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .open(&log_path)
                .map_err(|e| ClearError::UnknownCommit(format!("log open: {:?}", e)))?;
            f.seek(std::io::SeekFrom::Start(old_offset))
                .map_err(|e| ClearError::UnknownCommit(format!("log seek: {:?}", e)))?;
            f.write_all(&rec_bytes)
                .map_err(|e| ClearError::UnknownCommit(format!("log append: {:?}", e)))?;
            f.sync_all()
                .map_err(|e| ClearError::UnknownCommit(format!("log sync: {:?}", e)))?;
        }
        if !log_exists {
            fsync_dir(dir)
                .map_err(|e| ClearError::UnknownCommit(format!("log create dir fsync: {:?}", e)))?;
        }
        atomic_replace(&state_tmp, &state_path)
            .map_err(|e| ClearError::UnknownCommit(format!("state replace: {:?}", e)))?;
        fsync_file(&state_path)
            .map_err(|e| ClearError::UnknownCommit(format!("state fsync: {:?}", e)))?;
        fsync_dir(dir)
            .map_err(|e| ClearError::UnknownCommit(format!("state dir fsync: {:?}", e)))?;
        remove_file_strict(&id.intent_path(&self.root))
            .map_err(|e| ClearError::UnknownCommit(format!("intent remove: {:?}", e)))?;
        let _ = fs::remove_file(&rec_tmp);
        fsync_dir(dir)
            .map_err(|e| ClearError::UnknownCommit(format!("intent remove dir fsync: {:?}", e)))?;

        Ok(Receipt {
            instance: hex_encode(&self.instance),
            target: id.hex(),
            operation_id: operation_id.to_string(),
            confirmed_generation: new_generation,
            added_bytes: Some(input.len() as u64),
            durable: DURABLE_ACK_SUPPORTED,
        })
    }

    /// Refresh (zeroize) log to strictly 0 bytes (Rev.3 §5).
    /// Verifies old control, ciphertext SHA-256, and AEAD tag WITHOUT expanding Zstd.
    pub fn refresh(
        &self,
        id: &CanonicalId,
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<Receipt, ClearError> {
        self.check_not_quarantined(id)?;
        if operation_id.is_empty() {
            return Err(ClearError::InvalidArgument("empty operation_id".into()));
        }
        let log_path = id.log_path(&self.root);
        let state_path = id.state_path(&self.root);
        if !state_path.exists() {
            return Err(ClearError::NotFound);
        }
        let raw_state = fs::read(&state_path).map_err(|e| ClearError::Io(e.to_string()))?;
        let old_state_sha = hex_encode(&sha256(&raw_state));
        let old_state = self.read_state_from_bytes(id, &raw_state)?;

        if old_state.last_operation_id == operation_id
            && old_state.last_subject == subject
            && old_state.last_kind == "refresh"
            && old_state.last_result == "committed"
            && old_state.last_expected_generation == expected_generation
        {
            return Err(ClearError::AlreadyCommitted);
        }
        if old_state.generation != expected_generation {
            return Err(ClearError::Stale);
        }
        // AEAD verify old log WITHOUT Zstd decompression (Rev.3 §5).
        let _ = self.verify_log_state_internal(id, false)?;
        let old_log_sha = old_state.ciphertext_sha256.clone();

        let new_generation = old_state
            .generation
            .checked_add(1)
            .ok_or(ClearError::Capacity)?;
        let empty_sha = hex_encode(&sha256(&[]));
        let new_state = LogState {
            kind: old_state.kind.clone(),
            name: old_state.name.clone(),
            generation: new_generation,
            state: "EMPTY".into(),
            ciphertext_sha256: empty_sha.clone(),
            last_operation_id: operation_id.to_string(),
            last_subject: subject.to_string(),
            last_kind: "refresh".into(),
            last_result: "committed".into(),
            last_expected_generation: expected_generation,
            last_added_bytes: None,
            format_version: record_v3::VERSION_V3,
            committed_offset: 0,
            tail_chain: hex_encode(&record_v3::ZERO_CHAIN),
            cumulative_expanded_bytes: 0,
        };
        let new_state_env = self.build_state_envelope(id, &new_state)?;
        let new_state_sha = hex_encode(&sha256(&new_state_env));

        let dir = log_path.parent().unwrap();
        let log_tmp = id.tmp_log_path(&self.root, new_generation);
        let state_tmp = id.tmp_state_path(&self.root, new_generation);

        if let Err(e) = create_file_excl(&log_tmp, b"") {
            let _ = fs::remove_file(&log_tmp);
            return Err(e);
        }
        if let Err(e) = create_file_excl(&state_tmp, &new_state_env) {
            let _ = fs::remove_file(&log_tmp);
            let _ = fs::remove_file(&state_tmp);
            return Err(e);
        }
        if let Err(e) = fsync_dir(dir) {
            let _ = fs::remove_file(&log_tmp);
            let _ = fs::remove_file(&state_tmp);
            return Err(e);
        }

        let intent = IntentRecord {
            kind: "refresh".into(),
            operation_id: operation_id.to_string(),
            subject: subject.to_string(),
            old_generation: old_state.generation,
            new_generation,
            old_log_exists: true,
            old_state_exists: true,
            old_log_sha256: Some(old_log_sha),
            old_state_sha256: Some(old_state_sha),
            new_log_exists: true,
            new_state_exists: true,
            new_log_sha256: Some(empty_sha),
            new_state_sha256: Some(new_state_sha),
            old_offset: old_state.committed_offset,
            new_offset: 0,
            old_tail_chain: None,
            new_tail_chain: None,
            new_record_sha256: None,
        };
        self.publish_intent(id, &intent)?;

        atomic_replace(&log_tmp, &log_path)
            .map_err(|e| ClearError::UnknownCommit(format!("log replace: {:?}", e)))?;
        fsync_file(&log_path)
            .map_err(|e| ClearError::UnknownCommit(format!("log fsync: {:?}", e)))?;
        fsync_dir(dir)
            .map_err(|e| ClearError::UnknownCommit(format!("log dir fsync: {:?}", e)))?;
        atomic_replace(&state_tmp, &state_path)
            .map_err(|e| ClearError::UnknownCommit(format!("state replace: {:?}", e)))?;
        fsync_file(&state_path)
            .map_err(|e| ClearError::UnknownCommit(format!("state fsync: {:?}", e)))?;
        fsync_dir(dir)
            .map_err(|e| ClearError::UnknownCommit(format!("state dir fsync: {:?}", e)))?;
        remove_file_strict(&id.intent_path(&self.root))
            .map_err(|e| ClearError::UnknownCommit(format!("intent remove: {:?}", e)))?;
        fsync_dir(dir)
            .map_err(|e| ClearError::UnknownCommit(format!("intent remove dir fsync: {:?}", e)))?;

        Ok(Receipt {
            instance: hex_encode(&self.instance),
            target: id.hex(),
            operation_id: operation_id.to_string(),
            confirmed_generation: new_generation,
            added_bytes: None,
            durable: DURABLE_ACK_SUPPORTED,
        })
    }

    pub fn export(&self, id: &CanonicalId) -> Result<Vec<u8>, ClearError> {
        self.check_ready_for_access(id)?;
        let (_, content) = self.verify_log_state_internal(id, true)?;
        Ok(content.unwrap_or_default())
    }

    /// A03: Streaming two-pass export without retaining the full plaintext log in memory.
    /// Returns the total verified byte length written to `writer`.
    pub fn export_to_writer<W: std::io::Write>(
        &self,
        id: &CanonicalId,
        writer: &mut W,
    ) -> Result<u64, ClearError> {
        self.check_ready_for_access(id)?;
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        let log_path = id.log_path(&self.root);
        if state.state == "EMPTY" {
            let len = fs::metadata(&log_path)
                .map_err(|_| ClearError::Integrity)?
                .len();
            if len != 0 || state.ciphertext_sha256 != hex_encode(&sha256(&[])) {
                return Err(ClearError::Integrity);
            }
            return Ok(0);
        }
        if state.format_version == record_v3::VERSION_V3 && state.state == "NORMAL" {
            let tv = hex_decode(&state.tail_chain).map_err(|_| ClearError::Integrity)?;
            if tv.len() != 32 {
                return Err(ClearError::Integrity);
            }
            let mut tail = [0u8; 32];
            tail.copy_from_slice(&tv);
            return self.key_guard.with_master_key(|master| {
                record_v3::stream_export_chain_file(
                    master,
                    &self.instance,
                    &id.bytes(),
                    &log_path,
                    state.committed_offset,
                    state.generation,
                    &tail,
                    writer,
                )
            })?;
        }
        // Legacy CLEAR002 fallback
        let mut data = self.export(id)?;
        let len = data.len() as u64;
        let res = writer.write_all(&data);
        zeroize_bytes(&mut data);
        res.map_err(|e| ClearError::Io(e.to_string()))?;
        writer.flush().map_err(|e| ClearError::Io(e.to_string()))?;
        Ok(len)
    }

    /// Pass-1 verification returning total plaintext byte length for IPC frame header.
    pub fn verify_and_export_len(&self, id: &CanonicalId) -> Result<(u64, bool), ClearError> {
        self.check_ready_for_access(id)?;
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        let log_path = id.log_path(&self.root);
        if state.state == "EMPTY" {
            let len = fs::metadata(&log_path)
                .map_err(|_| ClearError::Integrity)?
                .len();
            if len != 0 || state.ciphertext_sha256 != hex_encode(&sha256(&[])) {
                return Err(ClearError::Integrity);
            }
            return Ok((0, true));
        }
        if state.format_version == record_v3::VERSION_V3 && state.state == "NORMAL" {
            let tv = hex_decode(&state.tail_chain).map_err(|_| ClearError::Integrity)?;
            if tv.len() != 32 {
                return Err(ClearError::Integrity);
            }
            let mut tail = [0u8; 32];
            tail.copy_from_slice(&tv);
            let total = self.key_guard.with_master_key(|master| {
                record_v3::verify_chain_file(
                    master,
                    &self.instance,
                    &id.bytes(),
                    &log_path,
                    state.committed_offset,
                    state.generation,
                    &tail,
                    true,
                )
            })??;
            return Ok((total, true));
        }
        Ok((0, false))
    }

    /// Pass-2 streaming write for a verified `CLEAR003` log.
    pub fn stream_export_v3_verified<W: std::io::Write>(
        &self,
        id: &CanonicalId,
        writer: &mut W,
    ) -> Result<(), ClearError> {
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        if state.state == "EMPTY" {
            return Ok(());
        }
        let log_path = id.log_path(&self.root);
        self.key_guard.with_master_key(|master| {
            record_v3::stream_export_verified_chain_file(
                master,
                &self.instance,
                &id.bytes(),
                &log_path,
                state.committed_offset,
                writer,
            )
        })?
    }

    pub fn verify(&self, id: &CanonicalId) -> Result<(), ClearError> {
        self.verify_log_state(id).map(|_| ())
    }

    pub fn status(&self, id: &CanonicalId) -> Result<LogState, ClearError> {
        self.verify_log_state(id)
    }

    pub fn receipt(&self, id: &CanonicalId, operation_id: &str) -> Result<Receipt, ClearError> {
        self.check_not_quarantined(id)?;
        let state = self.verify_log_state(id)?;
        if state.last_operation_id == operation_id {
            Ok(Receipt {
                instance: hex_encode(&self.instance),
                target: id.hex(),
                operation_id: operation_id.to_string(),
                confirmed_generation: state.generation,
                added_bytes: state.last_added_bytes,
                durable: DURABLE_ACK_SUPPORTED,
            })
        } else {
            Err(ClearError::Unknown)
        }
    }

    /// Full Rev.3 §5 recovery state machine for logs and control/users.AES.
    pub fn recover_intents(&self) -> Result<RecoveryReport, ClearError> {
        let mut report = RecoveryReport::default();

        // 1. Recover control/users.intent.AES if present
        self.recover_users_intent(&mut report)?;

        // 2. Recover per-log intents across mcp and process namespaces
        for kind in [Kind::Mcp, Kind::Process] {
            let dir = self.root.join("logs").join(kind.as_str());
            if !dir.exists() {
                continue;
            }
            let entries = fs::read_dir(&dir).map_err(|e| ClearError::Io(e.to_string()))?;
            let mut intent_files = Vec::new();
            let mut tmp_files = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("id-") && name.ends_with(".intent.AES") {
                    intent_files.push(name);
                } else if name.starts_with(".tmp-") {
                    tmp_files.push(name);
                }
            }

            let mut active_intent_hexes = HashSet::new();
            for intent_name in intent_files {
                let hex_part = intent_name
                    .strip_prefix("id-")
                    .and_then(|s| s.strip_suffix(".intent.AES"))
                    .unwrap_or("");
                active_intent_hexes.insert(hex_part.to_string());
                let intent_path = dir.join(&intent_name);

                let Ok(raw_name) = hex_decode(hex_part) else {
                    let q = dir.join(format!("id-{}.quarantined", hex_part));
                    let _ = fs::write(&q, b"invalid intent filename");
                    let _ = fsync_file(&q);
                    let _ = fsync_dir(&dir);
                    report.quarantined.push(intent_path.to_string_lossy().into_owned());
                    continue;
                };
                let Ok(id) = CanonicalId::new(kind, &raw_name) else {
                    let q = dir.join(format!("id-{}.quarantined", hex_part));
                    let _ = fs::write(&q, b"invalid canonical id");
                    let _ = fsync_file(&q);
                    let _ = fsync_dir(&dir);
                    report.quarantined.push(intent_path.to_string_lossy().into_owned());
                    continue;
                };

                self.recover_single_log_intent(&id, &mut report)?;
            }

            // Clean up unpublished orphan temp files (where no intent exists)
            for tmp_name in tmp_files {
                let belongs_to_active = active_intent_hexes
                    .iter()
                    .any(|h| tmp_name.starts_with(&format!(".tmp-{}-", h)));
                if !belongs_to_active {
                    let p = dir.join(&tmp_name);
                    if fs::remove_file(&p).is_ok() {
                        fsync_dir(&dir)?;
                        report.cleaned_temps.push(p.to_string_lossy().into_owned());
                    }
                }
            }
        }

        // A07: Clear dirty unknown-commit locks only after recovery completes.
        if let Ok(mut g) = self.dirty_unknown_commit.lock() {
            g.clear();
        }
        Ok(report)
    }

    fn recover_single_log_intent(
        &self,
        id: &CanonicalId,
        report: &mut RecoveryReport,
    ) -> Result<(), ClearError> {
        let intent_path = id.intent_path(&self.root);
        let log_path = id.log_path(&self.root);
        let state_path = id.state_path(&self.root);
        let dir = log_path.parent().unwrap();

        let bytes = match fs::read(&intent_path) {
            Ok(b) => b,
            Err(_) => {
                self.mark_quarantined(id, "intent read failed")?;
                report.quarantined.push(id.hex());
                return Ok(());
            }
        };
        let (mut plain, info) = match self.key_guard.with_master_key(|master| {
            decrypt_envelope_checked(
                master,
                &bytes,
                Purpose::Intent,
                Some(&self.instance),
                Some(&id.bytes()),
            )
        }) {
            Ok(Ok(v)) => v,
            _ => {
                self.mark_quarantined(id, "intent authentication failed")?;
                let q_intent = dir.join(format!("id-{}.intent.AES.quarantined", id.hex()));
                let _ = fs::rename(&intent_path, &q_intent);
                let _ = fsync_dir(dir);
                report.quarantined.push(id.hex());
                return Ok(());
            }
        };
        let intent: IntentRecord = match parse_strict_json(&plain) {
            Ok(v) => {
                zeroize_bytes(&mut plain);
                v
            }
            Err(_) => {
                zeroize_bytes(&mut plain);
                self.mark_quarantined(id, "intent json invalid")?;
                report.quarantined.push(id.hex());
                return Ok(());
            }
        };
        if info.generation != intent.new_generation
            || (intent.kind != "append" && intent.kind != "append_v3" && intent.kind != "refresh")
        {
            self.mark_quarantined(id, "intent header mismatch")?;
            report.quarantined.push(id.hex());
            return Ok(());
        }

        // Rev.4 §5 append_v3 partial-append recovery
        if intent.kind == "append_v3" {
            return self.recover_append_v3_intent(id, &intent, report);
        }

        let cur_log_exists = log_path.exists();
        let cur_state_exists = state_path.exists();
        let cur_log_sha = sha256_file(&log_path)?;
        let cur_state_sha = sha256_file(&state_path)?;

        let log_matches_old =
            cur_log_exists == intent.old_log_exists && cur_log_sha == intent.old_log_sha256;
        let log_matches_new =
            cur_log_exists == intent.new_log_exists && cur_log_sha == intent.new_log_sha256;

        let state_matches_old =
            cur_state_exists == intent.old_state_exists && cur_state_sha == intent.old_state_sha256;
        let state_matches_new =
            cur_state_exists == intent.new_state_exists && cur_state_sha == intent.new_state_sha256;

        let log_tmp = id.tmp_log_path(&self.root, intent.new_generation);
        let state_tmp = id.tmp_state_path(&self.root, intent.new_generation);

        let verify_tmp_log = || -> Result<(), ClearError> {
            if !intent.new_log_exists {
                return Ok(());
            }
            let sha = sha256_file(&log_tmp)?.ok_or(ClearError::Integrity)?;
            if Some(sha) != intent.new_log_sha256 {
                return Err(ClearError::Integrity);
            }
            Ok(())
        };
        let verify_tmp_state = || -> Result<(), ClearError> {
            if !intent.new_state_exists {
                return Ok(());
            }
            let raw = fs::read(&state_tmp).map_err(|_| ClearError::Integrity)?;
            let sha = hex_encode(&sha256(&raw));
            if Some(sha) != intent.new_state_sha256 {
                return Err(ClearError::Integrity);
            }
            let st = self.read_state_from_bytes(id, &raw)?;
            if st.generation != intent.new_generation {
                return Err(ClearError::Integrity);
            }
            Ok(())
        };

        // Rev.3 §5 recovery decision table (including EMPTY->EMPTY same-hash rule)
        if log_matches_new && state_matches_new {
            // (new, new) — or (old==new, new): verify current pair, sync, remove intent
            if cur_log_exists {
                fsync_file(&log_path)?;
            }
            if cur_state_exists {
                fsync_file(&state_path)?;
            }
            fsync_dir(dir)?;
            remove_file_strict(&intent_path)?;
            fsync_dir(dir)?;
            let _ = fs::remove_file(&log_tmp);
            let _ = fs::remove_file(&state_tmp);
            report.committed.push(id.hex());
        } else if log_matches_new && state_matches_old {
            // (new, old) — also covers EMPTY->EMPTY when log matches both and state is old
            if verify_tmp_state().is_err() {
                self.mark_quarantined(id, "recovery (new,old): tmp state missing or invalid")?;
                report.quarantined.push(id.hex());
                return Ok(());
            }
            if cur_log_exists {
                fsync_file(&log_path)?;
            }
            fsync_dir(dir)?;
            atomic_replace(&state_tmp, &state_path)?;
            fsync_file(&state_path)?;
            fsync_dir(dir)?;
            remove_file_strict(&intent_path)?;
            fsync_dir(dir)?;
            let _ = fs::remove_file(&log_tmp);
            report.committed.push(id.hex());
        } else if log_matches_old && state_matches_old {
            // (old, old): verify both new temp files, replace log then state
            if verify_tmp_log().is_err() || verify_tmp_state().is_err() {
                self.mark_quarantined(id, "recovery (old,old): tmp file missing or invalid")?;
                report.quarantined.push(id.hex());
                return Ok(());
            }
            atomic_replace(&log_tmp, &log_path)?;
            fsync_file(&log_path)?;
            fsync_dir(dir)?;
            atomic_replace(&state_tmp, &state_path)?;
            fsync_file(&state_path)?;
            fsync_dir(dir)?;
            remove_file_strict(&intent_path)?;
            fsync_dir(dir)?;
            report.committed.push(id.hex());
        } else {
            // (old, new) or (neither, any) => Quarantine!
            let reason = if log_matches_old && state_matches_new {
                "recovery (old,new): state advanced ahead of log"
            } else {
                "recovery mismatch: current files match neither old nor new"
            };
            self.mark_quarantined(id, reason)?;
            report.quarantined.push(id.hex());
        }
        Ok(())
    }

    fn recover_append_v3_intent(
        &self,
        id: &CanonicalId,
        intent: &IntentRecord,
        report: &mut RecoveryReport,
    ) -> Result<(), ClearError> {
        use std::io::{Read, Seek, SeekFrom, Write};
        let intent_path = id.intent_path(&self.root);
        let log_path = id.log_path(&self.root);
        let state_path = id.state_path(&self.root);
        let rec_tmp = id.tmp_rec_path(&self.root, intent.new_generation);
        let state_tmp = id.tmp_state_path(&self.root, intent.new_generation);
        let dir = log_path.parent().unwrap();

        let cur_len = if log_path.exists() {
            fs::metadata(&log_path)
                .map_err(|e| ClearError::Io(e.to_string()))?
                .len()
        } else {
            0
        };
        let cur_state_exists = state_path.exists();
        let cur_state_sha = sha256_file(&state_path)?;
        let state_matches_old =
            cur_state_exists == intent.old_state_exists && cur_state_sha == intent.old_state_sha256;
        let state_matches_new =
            cur_state_exists == intent.new_state_exists && cur_state_sha == intent.new_state_sha256;

        let verify_tmp_state = || -> Result<(), ClearError> {
            let raw = fs::read(&state_tmp).map_err(|_| ClearError::Integrity)?;
            if Some(hex_encode(&sha256(&raw))) != intent.new_state_sha256 {
                return Err(ClearError::Integrity);
            }
            let st = self.read_state_from_bytes(id, &raw)?;
            if st.generation != intent.new_generation || st.committed_offset != intent.new_offset {
                return Err(ClearError::Integrity);
            }
            Ok(())
        };
        let load_verified_stage_rec = || -> Result<Vec<u8>, ClearError> {
            let bytes = fs::read(&rec_tmp).map_err(|_| ClearError::Integrity)?;
            if Some(hex_encode(&sha256(&bytes))) != intent.new_record_sha256 {
                return Err(ClearError::Integrity);
            }
            let expected_len = intent
                .new_offset
                .checked_sub(intent.old_offset)
                .ok_or(ClearError::Integrity)?;
            if bytes.len() as u64 != expected_len {
                return Err(ClearError::Integrity);
            }
            Ok(bytes)
        };
        let verify_tail_matches_intent = || -> Result<(), ClearError> {
            if cur_len != intent.new_offset || intent.new_offset < intent.old_offset {
                return Err(ClearError::Integrity);
            }
            let rec_len = (intent.new_offset - intent.old_offset) as usize;
            let mut f = File::open(&log_path).map_err(|_| ClearError::Integrity)?;
            f.seek(SeekFrom::Start(intent.old_offset))
                .map_err(|_| ClearError::Integrity)?;
            let mut tail = vec![0u8; rec_len];
            f.read_exact(&mut tail).map_err(|_| ClearError::Integrity)?;
            if Some(hex_encode(&sha256(&tail))) != intent.new_record_sha256 {
                return Err(ClearError::Integrity);
            }
            Ok(())
        };

        // Committed prefix missing/truncated => Quarantine (never overwrite prefix)
        if cur_len < intent.old_offset {
            self.mark_quarantined(id, "rev4 recovery: committed prefix truncated")?;
            report.quarantined.push(id.hex());
            return Ok(());
        }

        if state_matches_new {
            if cur_len == intent.new_offset && verify_tail_matches_intent().is_ok() {
                fsync_file(&log_path)?;
                fsync_file(&state_path)?;
                fsync_dir(dir)?;
                remove_file_strict(&intent_path)?;
                let _ = fs::remove_file(&rec_tmp);
                let _ = fs::remove_file(&state_tmp);
                fsync_dir(dir)?;
                report.committed.push(id.hex());
            } else {
                self.mark_quarantined(id, "rev4 recovery: new state with missing/corrupt tail")?;
                report.quarantined.push(id.hex());
            }
            return Ok(());
        }

        if state_matches_old {
            if cur_len == intent.new_offset {
                // (old state, complete new tail): advance control
                if verify_tail_matches_intent().is_err() || verify_tmp_state().is_err() {
                    self.mark_quarantined(id, "rev4 recovery: complete tail or tmp state mismatch")?;
                    report.quarantined.push(id.hex());
                    return Ok(());
                }
                fsync_file(&log_path)?;
                fsync_dir(dir)?;
                atomic_replace(&state_tmp, &state_path)?;
                fsync_file(&state_path)?;
                fsync_dir(dir)?;
                remove_file_strict(&intent_path)?;
                let _ = fs::remove_file(&rec_tmp);
                fsync_dir(dir)?;
                report.committed.push(id.hex());
                return Ok(());
            }
            if cur_len == intent.old_offset {
                // (old state, old tail): append verified stage record from old_offset
                let Ok(rec_bytes) = load_verified_stage_rec() else {
                    self.mark_quarantined(id, "rev4 recovery: staged record missing/corrupt")?;
                    report.quarantined.push(id.hex());
                    return Ok(());
                };
                if verify_tmp_state().is_err() {
                    self.mark_quarantined(id, "rev4 recovery: tmp state missing/corrupt")?;
                    report.quarantined.push(id.hex());
                    return Ok(());
                }
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .open(&log_path)
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.seek(SeekFrom::Start(intent.old_offset))
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.write_all(&rec_bytes)
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
                fsync_dir(dir)?;
                atomic_replace(&state_tmp, &state_path)?;
                fsync_file(&state_path)?;
                fsync_dir(dir)?;
                remove_file_strict(&intent_path)?;
                let _ = fs::remove_file(&rec_tmp);
                fsync_dir(dir)?;
                report.committed.push(id.hex());
                return Ok(());
            }
            if cur_len > intent.old_offset && cur_len < intent.new_offset {
                // (old state, partial tail): truncate ONLY uncommitted suffix if it matches stage prefix
                let Ok(rec_bytes) = load_verified_stage_rec() else {
                    self.mark_quarantined(id, "rev4 recovery: partial tail without valid stage")?;
                    report.quarantined.push(id.hex());
                    return Ok(());
                };
                if verify_tmp_state().is_err() {
                    self.mark_quarantined(id, "rev4 recovery: partial tail tmp state invalid")?;
                    report.quarantined.push(id.hex());
                    return Ok(());
                }
                let partial_len = (cur_len - intent.old_offset) as usize;
                let mut f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&log_path)
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.seek(SeekFrom::Start(intent.old_offset))
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                let mut partial = vec![0u8; partial_len];
                f.read_exact(&mut partial)
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                if !constant_time_eq(&partial, &rec_bytes[..partial_len]) {
                    self.mark_quarantined(id, "rev4 recovery: partial suffix does not match intent")?;
                    report.quarantined.push(id.hex());
                    return Ok(());
                }
                // Roll back ONLY uncommitted suffix; committed prefix [0..old_offset] untouched.
                f.set_len(intent.old_offset)
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.seek(SeekFrom::Start(intent.old_offset))
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.write_all(&rec_bytes)
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
                fsync_dir(dir)?;
                atomic_replace(&state_tmp, &state_path)?;
                fsync_file(&state_path)?;
                fsync_dir(dir)?;
                remove_file_strict(&intent_path)?;
                let _ = fs::remove_file(&rec_tmp);
                fsync_dir(dir)?;
                report.committed.push(id.hex());
                return Ok(());
            }
        }

        self.mark_quarantined(id, "rev4 recovery: inconsistent state/offset")?;
        report.quarantined.push(id.hex());
        Ok(())
    }

    fn count_logs(&self) -> Result<usize, ClearError> {
        let mut count = 0usize;
        for kind in [Kind::Mcp, Kind::Process] {
            let dir = self.root.join("logs").join(kind.as_str());
            if !dir.exists() {
                continue;
            }
            for entry in fs::read_dir(&dir).map_err(|e| ClearError::Io(e.to_string()))? {
                if let Ok(ent) = entry {
                    let name = ent.file_name();
                    if let Some(s) = name.to_str() {
                        if s.starts_with("id-") && s.ends_with(".state.AES") {
                            count += 1;
                        }
                    }
                }
            }
        }
        Ok(count)
    }

    fn mark_users_quarantined(&self, reason: &str) -> Result<(), ClearError> {
        let marker = self.users_quarantine_path();
        let dir = marker.parent().unwrap();
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&marker)
            .map_err(|e| ClearError::Io(e.to_string()))?;
        f.write_all(reason.as_bytes())
            .map_err(|e| ClearError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
        fsync_dir(dir)?;
        Ok(())
    }

    fn recover_users_intent(&self, report: &mut RecoveryReport) -> Result<(), ClearError> {
        let intent_path = self.users_intent_path();
        if !intent_path.exists() {
            return Ok(());
        }
        let users_path = self.users_path();
        let control_dir = users_path.parent().unwrap();
        let bytes = match fs::read(&intent_path) {
            Ok(b) => b,
            Err(_) => {
                let _ = self.mark_users_quarantined("users intent read failed");
                report.quarantined.push("control/users".into());
                return Ok(());
            }
        };
        let (mut plain, info) = match self.key_guard.with_master_key(|master| {
            decrypt_envelope_checked(
                master,
                &bytes,
                Purpose::Intent,
                Some(&self.instance),
                Some(b"users"),
            )
        }) {
            Ok(Ok(v)) => v,
            _ => {
                let _ = self.mark_users_quarantined("users intent auth failed");
                report.quarantined.push("control/users".into());
                return Ok(());
            }
        };
        let intent: IntentRecord = match parse_strict_json(&plain) {
            Ok(v) => {
                zeroize_bytes(&mut plain);
                v
            }
            Err(_) => {
                zeroize_bytes(&mut plain);
                let _ = self.mark_users_quarantined("users intent json invalid");
                report.quarantined.push("control/users".into());
                return Ok(());
            }
        };
        if info.generation != intent.new_generation || intent.kind != "users" {
            let _ = self.mark_users_quarantined("users intent mismatch");
            report.quarantined.push("control/users".into());
            return Ok(());
        }
        let cur_sha = sha256_file(&users_path)?;
        let tmp_path = control_dir.join(format!(".tmp-users-{}", intent.new_generation));
        if cur_sha == intent.new_state_sha256 {
            fsync_file(&users_path)?;
            fsync_dir(control_dir)?;
            remove_file_strict(&intent_path)?;
            fsync_dir(control_dir)?;
            let _ = fs::remove_file(&tmp_path);
            report.committed.push("control/users".into());
        } else if cur_sha == intent.old_state_sha256 {
            let tmp_sha = sha256_file(&tmp_path)?;
            if tmp_sha != intent.new_state_sha256 {
                let _ = self.mark_users_quarantined("users tmp invalid");
                report.quarantined.push("control/users".into());
                return Ok(());
            }
            atomic_replace(&tmp_path, &users_path)?;
            fsync_file(&users_path)?;
            fsync_dir(control_dir)?;
            remove_file_strict(&intent_path)?;
            fsync_dir(control_dir)?;
            report.committed.push("control/users".into());
        } else {
            let _ = self.mark_users_quarantined("users hash mismatch");
            report.quarantined.push("control/users".into());
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Credential management with intent-protected atomic single-file replace
    // -----------------------------------------------------------------------

    fn commit_users_update(
        &self,
        old_users: &UsersFile,
        new_users: UsersFile,
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<UsersFile, ClearError> {
        let users_path = self.users_path();
        let control_dir = users_path.parent().unwrap();
        let old_raw = fs::read(&users_path).map_err(|e| ClearError::Io(e.to_string()))?;
        let old_sha = hex_encode(&sha256(&old_raw));

        let mut updated = new_users;
        updated.generation = old_users
            .generation
            .checked_add(1)
            .ok_or(ClearError::Capacity)?;
        updated.last_operation_id = operation_id.to_string();
        updated.last_subject = subject.to_string();
        updated.last_expected_generation = expected_generation;

        let json = serde_json::to_vec(&updated).map_err(|_| ClearError::Io("serialize".into()))?;
        if json.len() > MAX_USERS_BYTES {
            return Err(ClearError::Capacity);
        }
        let env = self.key_guard.with_master_key(|master| {
            encrypt_envelope(
                master,
                &self.instance,
                updated.generation,
                Purpose::Users,
                b"users",
                &json,
                false,
            )
        })??;
        let new_sha = hex_encode(&sha256(&env));
        let tmp_users = control_dir.join(format!(".tmp-users-{}", updated.generation));
        let _ = fs::remove_file(&tmp_users);
        create_file_excl(&tmp_users, &env)?;
        fsync_dir(control_dir)?;

        let intent = IntentRecord {
            kind: "users".into(),
            operation_id: operation_id.to_string(),
            subject: subject.to_string(),
            old_generation: old_users.generation,
            new_generation: updated.generation,
            old_log_exists: false,
            old_state_exists: true,
            old_log_sha256: None,
            old_state_sha256: Some(old_sha),
            new_log_exists: false,
            new_state_exists: true,
            new_log_sha256: None,
            new_state_sha256: Some(new_sha),
            old_offset: 0,
            new_offset: 0,
            old_tail_chain: None,
            new_tail_chain: None,
            new_record_sha256: None,
        };
        let intent_json =
            serde_json::to_vec(&intent).map_err(|_| ClearError::Io("serialize".into()))?;
        let intent_env = self.key_guard.with_master_key(|master| {
            encrypt_envelope(
                master,
                &self.instance,
                updated.generation,
                Purpose::Intent,
                b"users",
                &intent_json,
                false,
            )
        })??;
        let tmp_intent = control_dir.join(".tmp-users-intent");
        let _ = fs::remove_file(&tmp_intent);
        create_file_excl(&tmp_intent, &intent_env)?;
        atomic_publish_noreplace(&tmp_intent, &self.users_intent_path())
            .map_err(|e| ClearError::UnknownCommit(format!("users intent publish: {:?}", e)))?;
        fsync_dir(control_dir)
            .map_err(|e| ClearError::UnknownCommit(format!("users intent dir sync: {:?}", e)))?;

        atomic_replace(&tmp_users, &users_path)
            .map_err(|e| ClearError::UnknownCommit(format!("users replace: {:?}", e)))?;
        fsync_file(&users_path)
            .map_err(|e| ClearError::UnknownCommit(format!("users fsync: {:?}", e)))?;
        fsync_dir(control_dir)
            .map_err(|e| ClearError::UnknownCommit(format!("users dir fsync: {:?}", e)))?;
        remove_file_strict(&self.users_intent_path())
            .map_err(|e| ClearError::UnknownCommit(format!("users intent remove: {:?}", e)))?;
        fsync_dir(control_dir)
            .map_err(|e| ClearError::UnknownCommit(format!("users intent rm dir sync: {:?}", e)))?;

        Ok(updated)
    }

    pub fn list_credentials(&self, kind_filter: Option<&str>) -> Result<(u64, Vec<String>), ClearError> {
        let users = self.read_users()?;
        let ids = users
            .entries
            .iter()
            .filter(|e| kind_filter.map(|k| e.kind == k).unwrap_or(true))
            .map(|e| e.uid.clone())
            .collect();
        Ok((users.generation, ids))
    }

    pub fn add_credential(
        &self,
        uid: &str,
        kind: &str,
        credential: &[u8],
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<UsersFile, ClearError> {
        if uid.is_empty() || credential.is_empty() {
            return Err(ClearError::InvalidArgument("empty uid or credential".into()));
        }
        if kind != "admin" && kind != "service" {
            return Err(ClearError::InvalidArgument("invalid credential kind".into()));
        }
        let users = self.read_users()?;
        if users.last_operation_id == operation_id
            && users.last_subject == subject
            && users.last_kind == "add"
            && users.last_expected_generation == expected_generation
        {
            return Err(ClearError::AlreadyCommitted);
        }
        if users.generation != expected_generation {
            return Err(ClearError::Stale);
        }
        if users.entries.len() >= MAX_CREDENTIALS {
            return Err(ClearError::Capacity);
        }
        if users.entries.iter().any(|e| e.uid == uid && e.kind == kind) {
            return Err(ClearError::InvalidState);
        }
        let mut next = users.clone();
        next.last_kind = "add".into();
        next.entries.push(CredentialEntry {
            uid: uid.to_string(),
            kind: kind.to_string(),
            verifier: credential_verifier(credential, kind, uid)?,
        });
        self.commit_users_update(&users, next, expected_generation, operation_id, subject)
    }

    pub fn update_credential(
        &self,
        uid: &str,
        kind: &str,
        new_credential: &[u8],
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<UsersFile, ClearError> {
        if uid.is_empty() || new_credential.is_empty() {
            return Err(ClearError::InvalidArgument("empty uid or credential".into()));
        }
        if kind != "admin" && kind != "service" {
            return Err(ClearError::InvalidArgument("invalid credential kind".into()));
        }
        let users = self.read_users()?;
        if users.last_operation_id == operation_id
            && users.last_subject == subject
            && users.last_kind == "update"
            && users.last_expected_generation == expected_generation
        {
            return Err(ClearError::AlreadyCommitted);
        }
        if users.generation != expected_generation {
            return Err(ClearError::Stale);
        }
        let mut next = users.clone();
        next.last_kind = "update".into();
        let entry = next
            .entries
            .iter_mut()
            .find(|e| e.uid == uid && e.kind == kind)
            .ok_or(ClearError::NotFound)?;
        entry.verifier = credential_verifier(new_credential, kind, uid)?;
        self.commit_users_update(&users, next, expected_generation, operation_id, subject)
    }

    pub fn remove_credential(
        &self,
        uid: &str,
        kind: &str,
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<UsersFile, ClearError> {
        let users = self.read_users()?;
        if users.last_operation_id == operation_id
            && users.last_subject == subject
            && users.last_kind == "remove"
            && users.last_expected_generation == expected_generation
        {
            return Err(ClearError::AlreadyCommitted);
        }
        if users.generation != expected_generation {
            return Err(ClearError::Stale);
        }
        let orig_len = users.entries.len();
        let remaining: Vec<_> = users
            .entries
            .iter()
            .filter(|e| !(e.uid == uid && e.kind == kind))
            .cloned()
            .collect();
        if remaining.len() == orig_len {
            return Err(ClearError::NotFound);
        }
        if remaining.iter().filter(|e| e.kind == "admin").count() == 0 {
            return Err(ClearError::InvalidState);
        }
        let mut next = users.clone();
        next.last_kind = "remove".into();
        next.entries = remaining;
        self.commit_users_update(&users, next, expected_generation, operation_id, subject)
    }

    // Backwards-compatible helpers for existing callers/tests
    pub fn add_user(
        &self,
        uid: &str,
        kind: &str,
        credential: &[u8],
        expected_generation: u64,
        operation_id: &str,
    ) -> Result<UsersFile, ClearError> {
        self.add_credential(uid, kind, credential, expected_generation, operation_id, "admin")
    }

    pub fn remove_user(
        &self,
        uid: &str,
        expected_generation: u64,
        operation_id: &str,
    ) -> Result<UsersFile, ClearError> {
        self.remove_credential(uid, "admin", expected_generation, operation_id, "admin")
            .or_else(|_| {
                self.remove_credential(uid, "service", expected_generation, operation_id, "admin")
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_store() -> (ClearStore, PathBuf) {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("clear-test-{}-{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&root);
        let store = ClearStore::init(&root, "admin", b"secret-admin", &[0x42u8; 32]).unwrap();
        (store, root)
    }

    #[test]
    fn append_verify_export_roundtrip() {
        let (store, root) = temp_store();
        let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
        let receipt = store
            .append(&id, b"hello world", 0, "op-1", "admin")
            .unwrap();
        assert_eq!(receipt.confirmed_generation, 1);
        assert_eq!(receipt.added_bytes, Some(11));
        assert_eq!(receipt.durable, DURABLE_ACK_SUPPORTED);
        assert_eq!(store.export(&id).unwrap(), b"hello world");
        store.verify(&id).unwrap();
        assert_eq!(
            store.append(&id, b"more", 0, "op-2", "admin"),
            Err(ClearError::Stale)
        );
        // Receipt preserves added_bytes
        let r = store.receipt(&id, "op-1").unwrap();
        assert_eq!(r.added_bytes, Some(11));
        assert_eq!(store.receipt(&id, "unknown-op"), Err(ClearError::Unknown));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn refresh_zeroizes_and_reappends() {
        let (store, root) = temp_store();
        let id = CanonicalId::new(Kind::Process, b"worker").unwrap();
        store.append(&id, b"data", 0, "op-1", "admin").unwrap();
        let rr = store.refresh(&id, 1, "op-2", "admin").unwrap();
        assert_eq!(rr.confirmed_generation, 2);
        let log_len = fs::metadata(id.log_path(&root)).unwrap().len();
        assert_eq!(log_len, 0);
        assert_eq!(store.export(&id).unwrap(), Vec::<u8>::new());
        assert_eq!(store.status(&id).unwrap().state, "EMPTY");
        // Re-append after refresh
        let r3 = store.append(&id, b"after", 2, "op-3", "admin").unwrap();
        assert_eq!(r3.confirmed_generation, 3);
        assert_eq!(store.export(&id).unwrap(), b"after");
        // Stale request from before refresh must fail
        assert_eq!(
            store.append(&id, b"old", 1, "op-old", "admin"),
            Err(ClearError::Stale)
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn credential_verification_and_namespace_separation() {
        let (store, root) = temp_store();
        assert!(store.verify_credential("admin", b"secret-admin", "admin").is_ok());
        assert!(store.verify_credential("admin", b"wrong", "admin").is_err());
        assert!(store.verify_credential("admin", b"secret-admin", "service").is_err());
        // Same uid allowed in separate namespace ("service" vs "admin")
        let u2 = store
            .add_credential("admin", "service", b"svc-secret", 1, "op-u1", "admin")
            .unwrap();
        assert_eq!(u2.generation, 2);
        assert!(store.verify_credential("admin", b"svc-secret", "service").is_ok());
        assert!(store.verify_credential("admin", b"secret-admin", "admin").is_ok());
        // Cannot remove last admin
        assert_eq!(
            store.remove_credential("admin", "admin", 2, "op-u2", "admin"),
            Err(ClearError::InvalidState)
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn tamper_and_cross_log_aad_rejected() {
        let (store, root) = temp_store();
        let id_a = CanonicalId::new(Kind::Mcp, b"alpha").unwrap();
        let id_b = CanonicalId::new(Kind::Mcp, b"beta").unwrap();
        store.append(&id_a, b"alpha-data", 0, "op-a", "admin").unwrap();
        store.append(&id_b, b"beta-data", 0, "op-b", "admin").unwrap();

        // Cross-log substitution: copy alpha's envelope into beta's path
        let alpha_bytes = fs::read(id_a.log_path(&root)).unwrap();
        assert!(store
            .with_key_scope(|master| {
                decrypt_envelope_checked(
                    master,
                    &alpha_bytes,
                    Purpose::Log,
                    Some(&store.instance),
                    Some(&id_b.bytes()),
                )
            })
            .unwrap()
            .is_err());

        // Single bit flip detected
        let mut tampered = alpha_bytes.clone();
        tampered[100] ^= 1;
        fs::write(id_a.log_path(&root), &tampered).unwrap();
        assert!(store.verify(&id_a).is_err());
        // Beta remains healthy (isolation)
        assert_eq!(store.export(&id_b).unwrap(), b"beta-data");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn duplicate_json_keys_rejected() {
        assert!(reject_duplicate_json_keys(r#"{"a":1,"b":2}"#).is_ok());
        assert!(reject_duplicate_json_keys(r#"{"a":1,"a":2}"#).is_err());
        assert!(reject_duplicate_json_keys(r#"{"a":{"x":1,"x":2}}"#).is_err());
    }
}
