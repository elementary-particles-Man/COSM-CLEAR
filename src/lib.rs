//! COSM-CLEAR OS-independent core (Rev.3 candidate).
//!
//! Deterministic, pure-Rust record store. No runtime dependency on
//! COSM-OS, TUFF-DB, CSE, Relay, or MLA. Records are the caller's
//! original byte strings, compressed with standard Zstd and sealed
//! with AES-256-GCM. No meaning interpretation, deduplication, or
//! search is performed.

use aes_gcm::{aead::{AeadInPlace, KeyInit}, Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use hkdf::Hkdf;
use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{compress_to_vec, CompressionLevel};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read as IoRead, Write as IoWrite};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MAGIC: &[u8; 8] = b"CLEAR002";
pub const VERSION: u16 = 2;
pub const MAX_NAME: usize = 100;
pub const MAX_APPEND: usize = 64 * 1024 * 1024;
pub const MAX_LOG: usize = 1024 * 1024 * 1024;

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
        self.name.iter().map(|b| format!("{:02x}", b)).collect()
    }

    pub fn dir(&self) -> &'static str {
        match self.kind {
            Kind::Mcp => "mcp",
            Kind::Process => "process",
        }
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClearError {
    InvalidId,
    InvalidEnvelope,
    AuthFailed,
    Stale,
    AlreadyCommitted,
    Unknown,
    NotFound,
    InvalidState,
    Integrity,
    Capacity,
    Io(String),
    Random,
}

impl ClearError {
    pub fn exit_code(&self) -> i32 {
        match self {
            ClearError::InvalidId => 2,
            ClearError::AuthFailed => 3,
            ClearError::NotFound => 4,
            ClearError::InvalidEnvelope => 5,
            ClearError::Integrity => 6,
            ClearError::Capacity => 7,
            ClearError::Unknown => 11,
            ClearError::Stale => 9,
            ClearError::AlreadyCommitted => 12,
            _ => 8,
        }
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], ClearError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| ClearError::Random)?;
    Ok(buf)
}

fn hkdf_sha256(key: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, ClearError> {
    let mut out = vec![0u8; len];
    Hkdf::<Sha256>::new(Some(salt), key)
        .expand(info, &mut out)
        .map_err(|_| ClearError::InvalidEnvelope)?;
    Ok(out)
}

fn derive_key(master: &[u8; 32], salt: &[u8; 32], purpose: Purpose, id: &[u8]) -> Result<[u8; 32], ClearError> {
    let mut info = Vec::new();
    info.extend_from_slice(b"COSM-CLEAR");
    info.push(purpose as u8);
    info.extend_from_slice(&(id.len() as u32).to_be_bytes());
    info.extend_from_slice(id);
    let out = hkdf_sha256(master, salt, &info, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    Ok(key)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn fsync_file(path: &Path) -> Result<(), ClearError> {
    let f = fs::File::options().write(true).open(path).map_err(|e| ClearError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
    Ok(())
}

fn fsync_dir(dir: &Path) -> Result<(), ClearError> {
    #[cfg(unix)]
    {
        let f = fs::File::open(dir).map_err(|e| ClearError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
    }
    #[cfg(windows)]
    {
        let _ = dir;
        // FlushFileBuffers equivalent is not available via std; durability
        // of directory entries on Windows is handled by the file sync above
        // and the replace operation. See Rev.3 §5 Windows candidate note.
    }
    Ok(())
}

fn atomic_replace(src: &Path, dst: &Path) -> Result<(), ClearError> {
    fs::rename(src, dst).map_err(|e| ClearError::Io(e.to_string()))?;
    Ok(())
}

/// Build a CLEAR002 envelope. When `compress` is true, `plaintext` is
/// stored as a single standard Zstd frame (no dictionary).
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
    let key = derive_key(master, &salt, purpose, id)?;
    let payload = if compress {
        // ruzstd CompressionLevel::Default is UNIMPLEMENTED in 0.9.1;
        // use Fastest (level-1 equivalent) and record this in the report.
        compress_to_vec(&plaintext[..], CompressionLevel::Fastest)
    } else {
        plaintext.to_vec()
    };
    let mut header = Vec::with_capacity(8 + 2 + 1 + 1 + 16 + 8 + 4 + 8 + 8 + 32 + 12);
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
    let mut ciphertext = payload;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut ciphertext)
        .map_err(|_| ClearError::InvalidEnvelope)?;
    let mut out = header;
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

pub struct EnvelopeInfo {
    pub generation: u64,
    pub purpose: Purpose,
    pub id: Vec<u8>,
    pub expanded_len: u64,
    pub ciphertext_len: u64,
}

pub fn parse_header(bytes: &[u8]) -> Result<EnvelopeInfo, ClearError> {
    if bytes.len() < 8 + 2 + 1 + 1 + 16 + 8 + 4 + 8 + 8 + 32 + 12 {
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
    let generation = u64::from_be_bytes(bytes[28..36].try_into().unwrap());
    let id_len = u32::from_be_bytes(bytes[36..40].try_into().unwrap()) as usize;
    let expanded_len = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
    let ciphertext_len = u64::from_be_bytes(bytes[48..56].try_into().unwrap());
    let header_end = 100 + id_len;
    if bytes.len() != header_end + ciphertext_len as usize + 16 {
        return Err(ClearError::InvalidEnvelope);
    }
    Ok(EnvelopeInfo {
        generation,
        purpose,
        id: bytes[100..header_end].to_vec(),
        expanded_len,
        ciphertext_len,
    })
}

pub fn decrypt_envelope(
    master: &[u8; 32],
    bytes: &[u8],
    expected_purpose: Purpose,
) -> Result<(Vec<u8>, EnvelopeInfo), ClearError> {
    let info = parse_header(bytes)?;
    if info.purpose != expected_purpose {
        return Err(ClearError::InvalidEnvelope);
    }
    let header_end = 100 + info.id.len();
    let salt = &bytes[56..88];
    let nonce = &bytes[88..100];
    let mut salt_arr = [0u8; 32]; salt_arr.copy_from_slice(salt); let key = derive_key(master, &salt_arr, expected_purpose, &info.id)?;
    let ciphertext = &bytes[header_end..header_end + info.ciphertext_len as usize];
    let tag = &bytes[header_end + info.ciphertext_len as usize..];
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ClearError::InvalidEnvelope)?;
    let mut plain = ciphertext.to_vec();
    let tag = aes_gcm::Tag::clone_from_slice(tag);
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(nonce), &bytes[..header_end], &mut plain, &tag)
        .map_err(|_| ClearError::InvalidEnvelope)?;
    Ok((plain, info))
}

pub fn decompress(payload: &[u8], expected_len: u64) -> Result<Vec<u8>, ClearError> {
    let cursor = std::io::Cursor::new(payload.to_vec());
    let mut decoder = StreamingDecoder::new(cursor).map_err(|_| ClearError::Integrity)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = decoder.read(&mut buf).map_err(|_| ClearError::Integrity)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() as u64 > expected_len {
            return Err(ClearError::Integrity);
        }
    }
    if out.len() as u64 != expected_len {
        return Err(ClearError::Integrity);
    }
    // Single-frame enforcement: the decoder must have consumed the whole
    // input. Cursor position after decoding must equal payload length.
    if decoder.get_ref().position() != payload.len() as u64 {
        return Err(ClearError::Integrity);
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Receipt {
    pub instance: String,
    pub target: String,
    pub operation_id: String,
    pub confirmed_generation: u64,
    pub added_bytes: Option<u64>,
    pub durable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CredentialEntry {
    pub uid: String,
    pub kind: String, // "admin" or "service"
    pub verifier: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsersFile {
    pub generation: u64,
    pub entries: Vec<CredentialEntry>,
}

fn credential_verifier(credential: &[u8], uid: &str) -> String {
    let mut domain = Vec::new();
    domain.extend_from_slice(b"COSM-CLEAR-credential");
    domain.extend_from_slice(&(uid.len() as u32).to_be_bytes());
    domain.extend_from_slice(uid.as_bytes());
    let mut mac: Hmac<Sha256> = Mac::new_from_slice(credential).expect("hmac");
    mac.update(&domain);
    hex_encode(&mac.finalize().into_bytes())
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, ClearError> {
    if s.len() % 2 != 0 {
        return Err(ClearError::InvalidState);
    }
    s.chars()
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|c| u8::from_str_radix(&c.iter().collect::<String>(), 16).map_err(|_| ClearError::InvalidState))
        .collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub struct ClearStore {
    pub root: PathBuf,
    master: [u8; 32],
    pub instance: [u8; 16],
}

impl ClearStore {
    pub fn init(
        root: &Path,
        admin_uid: &str,
        admin_credential: &[u8],
        recovery_secret: &[u8; 32],
    ) -> Result<Self, ClearError> {
        if root.exists() {
            return Err(ClearError::InvalidState);
        }
        let master = random_bytes::<32>()?;
        let instance = random_bytes::<16>()?;
        fs::create_dir_all(root.join("keys")).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::create_dir_all(root.join("logs").join("mcp")).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::create_dir_all(root.join("logs").join("process")).map_err(|e| ClearError::Io(e.to_string()))?;

        // Wrap master key with a key derived from the recovery secret.
        let wrap_key = hkdf_sha256(recovery_secret, b"COSM-CLEAR-wrap", b"master-wrap", 32)?;
        let mut wrap_key_arr = [0u8; 32];
        wrap_key_arr.copy_from_slice(&wrap_key);
        let wrapped = encrypt_envelope(&wrap_key_arr, &instance, 1, Purpose::Wrap, b"master", &master, false)?;
        fs::write(root.join("keys/master.wrap"), &wrapped).map_err(|e| ClearError::Io(e.to_string()))?;
        fsync_file(&root.join("keys/master.wrap"))?;

        let users = UsersFile {
            generation: 1,
            entries: vec![CredentialEntry {
                uid: admin_uid.to_string(),
                kind: "admin".into(),
                verifier: credential_verifier(admin_credential, admin_uid),
            }],
        };
        Self::write_users_file(root, &instance, &master, &users)?;
        Ok(Self { root: root.to_path_buf(), master, instance })
    }

    pub fn open(root: &Path, recovery_secret: &[u8; 32]) -> Result<Self, ClearError> {
        let wrapped = fs::read(root.join("keys/master.wrap")).map_err(|_| ClearError::NotFound)?;
        let wrap_key = hkdf_sha256(recovery_secret, b"COSM-CLEAR-wrap", b"master-wrap", 32)?;
        let mut wrap_key_arr = [0u8; 32];
        wrap_key_arr.copy_from_slice(&wrap_key);
        let (plain, _info) = decrypt_envelope(&wrap_key_arr, &wrapped, Purpose::Wrap)?;
        if plain.len() != 32 {
            return Err(ClearError::InvalidEnvelope);
        }
        let mut master = [0u8; 32];
        master.copy_from_slice(&plain);
        let instance = parse_header(&wrapped).map(|i| {
            let mut inst = [0u8; 16];
            inst.copy_from_slice(&wrapped[12..28]);
            inst
        }).map_err(|_| ClearError::InvalidEnvelope)?;
        Ok(Self { root: root.to_path_buf(), master, instance })
    }

    fn write_users_file(root: &Path, instance: &[u8; 16], master: &[u8; 32], users: &UsersFile) -> Result<(), ClearError> {
        let json = serde_json::to_string(users).map_err(|_| ClearError::Io("serialize".into()))?;
        let env = encrypt_envelope(master, instance, users.generation, Purpose::Users, b"users", json.as_bytes(), false)?;
        let path = root.join("control/users.AES");
        fs::create_dir_all(root.join("control")).map_err(|e| ClearError::Io(e.to_string()))?;
        fs::write(&path, &env).map_err(|e| ClearError::Io(e.to_string()))?;
        fsync_file(&path)?;
        Ok(())
    }

    /// Test-only accessor for the master key (never exposed via CLI).
    pub fn master_for_test(&self) -> [u8; 32] {
        self.master
    }

    pub fn read_users(&self) -> Result<UsersFile, ClearError> {
        let bytes = fs::read(self.root.join("control/users.AES")).map_err(|_| ClearError::NotFound)?;
        let (plain, _) = decrypt_envelope(&self.master, &bytes, Purpose::Users)?;
        serde_json::from_slice(&plain).map_err(|_| ClearError::InvalidState)
    }

    pub fn verify_credential(&self, uid: &str, credential: &[u8], kind: &str) -> Result<(), ClearError> {
        let users = self.read_users()?;
        let expected = users
            .entries
            .iter()
            .find(|e| e.uid == uid && e.kind == kind)
            .ok_or(ClearError::AuthFailed)?;
        let actual = credential_verifier(credential, uid);
        if !constant_time_eq(actual.as_bytes(), expected.verifier.as_bytes()) {
            return Err(ClearError::AuthFailed);
        }
        Ok(())
    }

    fn write_state(&self, id: &CanonicalId, state: &LogState, temp: bool) -> Result<PathBuf, ClearError> {
        let json = serde_json::to_string(state).map_err(|_| ClearError::Io("serialize".into()))?;
        let env = encrypt_envelope(&self.master, &self.instance, state.generation, Purpose::State, &id.bytes(), json.as_bytes(), false)?;
        let path = if temp {
            id.state_path(&self.root).with_file_name(format!(".tmp-state-{}", state.generation))
        } else {
            id.state_path(&self.root)
        };
        fs::write(&path, &env).map_err(|e| ClearError::Io(e.to_string()))?;
        fsync_file(&path)?;
        Ok(path)
    }

    fn read_state(&self, id: &CanonicalId) -> Result<Option<LogState>, ClearError> {
        let path = id.state_path(&self.root);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path).map_err(|e| ClearError::Io(e.to_string()))?;
        let (plain, info) = decrypt_envelope(&self.master, &bytes, Purpose::State)?;
        let state: LogState = serde_json::from_slice(&plain).map_err(|_| ClearError::InvalidState)?;
        if info.generation != state.generation {
            return Err(ClearError::InvalidState);
        }
        Ok(Some(state))
    }

    fn read_log(&self, id: &CanonicalId) -> Result<Vec<u8>, ClearError> {
        fs::read(&id.log_path(&self.root)).map_err(|e| ClearError::Io(e.to_string()))
    }

    fn current_content(&self, id: &CanonicalId) -> Result<Vec<u8>, ClearError> {
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        if state.state == "EMPTY" {
            return Ok(Vec::new());
        }
        let bytes = self.read_log(id)?;
        let (plain, info) = decrypt_envelope(&self.master, &bytes, Purpose::Log)?;
        decompress(&plain, info.expanded_len)
    }

    fn verify_log_state(&self, id: &CanonicalId) -> Result<LogState, ClearError> {
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        let bytes = self.read_log(id).map_err(|_| ClearError::Integrity)?;
        if state.state == "EMPTY" {
            if !bytes.is_empty() {
                return Err(ClearError::Integrity);
            }
            if state.ciphertext_sha256 != hex_encode(&sha256(&[])) {
                return Err(ClearError::Integrity);
            }
            return Ok(state);
        }
        let info = parse_header(&bytes).map_err(|_| ClearError::Integrity)?;
        if hex_encode(&sha256(&bytes)) != state.ciphertext_sha256 {
            return Err(ClearError::Integrity);
        }
        // AEAD authentication of the whole envelope.
        let (plain, _) = decrypt_envelope(&self.master, &bytes, Purpose::Log)?;
        let _ = decompress(&plain, info.expanded_len)?;
        Ok(state)
    }

    fn write_intent(&self, id: &CanonicalId, intent: &serde_json::Value) -> Result<PathBuf, ClearError> {
        let json = serde_json::to_string(intent).map_err(|_| ClearError::Io("serialize".into()))?;
        let env = encrypt_envelope(&self.master, &self.instance, 1, Purpose::Intent, &id.bytes(), json.as_bytes(), false)?;
        let tmp = id.intent_path(&self.root).with_file_name(format!(".tmp-intent-{}", id.hex()));
        fs::write(&tmp, &env).map_err(|e| ClearError::Io(e.to_string()))?;
        fsync_file(&tmp)?;
        atomic_replace(&tmp, &id.intent_path(&self.root))?;
        fsync_dir(&id.intent_path(&self.root).parent().unwrap())?;
        Ok(id.intent_path(&self.root))
    }

    pub fn append(
        &self,
        id: &CanonicalId,
        input: &[u8],
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<Receipt, ClearError> {
        if input.len() > MAX_APPEND {
            return Err(ClearError::Capacity);
        }
        let old_state = self.read_state(id)?;
        let current_generation = old_state.as_ref().map(|s| s.generation).unwrap_or(0);
        if current_generation != expected_generation {
            return Err(ClearError::Stale);
        }
        if let Some(state) = &old_state {
            if state.last_operation_id == operation_id
                && state.last_subject == subject
                && state.last_kind == "append"
                && state.last_result == "committed"
            {
                return Err(ClearError::AlreadyCommitted);
            }
        }
        let old_content = match &old_state {
            Some(s) if s.state == "NORMAL" => {
                let bytes = self.read_log(id)?;
                let (plain, info) = decrypt_envelope(&self.master, &bytes, Purpose::Log)?;
                decompress(&plain, info.expanded_len)?
            }
            _ => Vec::new(),
        };
        if old_content.len() + input.len() > MAX_LOG {
            return Err(ClearError::Capacity);
        }
        let mut new_content = old_content;
        new_content.extend_from_slice(input);

        let new_generation = current_generation + 1;
        let envelope = encrypt_envelope(&self.master, &self.instance, new_generation, Purpose::Log, &id.bytes(), &new_content, true)?;
        let new_state = LogState {
            kind: match id.kind { Kind::Mcp => "mcp", Kind::Process => "process" }.to_string(),
            name: String::from_utf8_lossy(&id.name).into_owned(),
            generation: new_generation,
            state: "NORMAL".into(),
            ciphertext_sha256: hex_encode(&sha256(&envelope)),
            last_operation_id: operation_id.to_string(),
            last_subject: subject.to_string(),
            last_kind: "append".into(),
            last_result: "committed".into(),
        };

        let log_path = id.log_path(&self.root); let dir = log_path.parent().unwrap();
        fs::create_dir_all(dir).map_err(|e| ClearError::Io(e.to_string()))?;
        let log_tmp = dir.join(format!(".tmp-log-{}", new_generation));
        fs::write(&log_tmp, &envelope).map_err(|e| ClearError::Io(e.to_string()))?;
        fsync_file(&log_tmp)?;
        let state_tmp = self.write_state(id, &new_state, true)?;
        fsync_dir(dir)?;

        let intent = serde_json::json!({
            "kind": "append",
            "operation_id": operation_id,
            "subject": subject,
            "new_generation": new_generation,
            "new_log_exists": true,
            "new_state_exists": true,
            "new_log_sha256": hex_encode(&sha256(&envelope)),
        });
        self.write_intent(id, &intent)?;

        atomic_replace(&log_tmp, &id.log_path(&self.root))?;
        fsync_file(&id.log_path(&self.root))?;
        fsync_dir(dir)?;
        atomic_replace(&state_tmp, &id.state_path(&self.root))?;
        fsync_file(&id.state_path(&self.root))?;
        fsync_dir(dir)?;
        let _ = fs::remove_file(&id.intent_path(&self.root));
        fsync_dir(dir)?;

        Ok(Receipt {
            instance: hex_encode(&self.instance),
            target: id.hex(),
            operation_id: operation_id.to_string(),
            confirmed_generation: new_generation,
            added_bytes: Some(input.len() as u64),
            durable: true,
        })
    }

    pub fn refresh(
        &self,
        id: &CanonicalId,
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<Receipt, ClearError> {
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        if state.generation != expected_generation {
            return Err(ClearError::Stale);
        }
        if state.last_operation_id == operation_id && state.last_kind == "refresh" {
            return Err(ClearError::AlreadyCommitted);
        }
        // Verify old control / ciphertext hash without expanding plaintext.
        let bytes = self.read_log(id).map_err(|_| ClearError::Integrity)?;
        if hex_encode(&sha256(&bytes)) != state.ciphertext_sha256 {
            return Err(ClearError::Integrity);
        }
        let new_generation = state.generation + 1;
        let new_state = LogState {
            kind: state.kind.clone(),
            name: state.name.clone(),
            generation: new_generation,
            state: "EMPTY".into(),
            ciphertext_sha256: hex_encode(&sha256(&[])),
            last_operation_id: operation_id.to_string(),
            last_subject: subject.to_string(),
            last_kind: "refresh".into(),
            last_result: "committed".into(),
        };
        let log_path = id.log_path(&self.root); let dir = log_path.parent().unwrap();
        let log_tmp = dir.join(format!(".tmp-log-{}", new_generation));
        fs::write(&log_tmp, b"").map_err(|e| ClearError::Io(e.to_string()))?;
        fsync_file(&log_tmp)?;
        let state_tmp = self.write_state(id, &new_state, true)?;
        fsync_dir(dir)?;
        let intent = serde_json::json!({
            "kind": "refresh",
            "operation_id": operation_id,
            "subject": subject,
            "new_generation": new_generation,
            "new_log_exists": true,
            "new_state_exists": true,
            "new_log_sha256": hex_encode(&sha256(&[])),
        });
        self.write_intent(id, &intent)?;
        atomic_replace(&log_tmp, &id.log_path(&self.root))?;
        fsync_file(&id.log_path(&self.root))?;
        fsync_dir(dir)?;
        atomic_replace(&state_tmp, &id.state_path(&self.root))?;
        fsync_file(&id.state_path(&self.root))?;
        fsync_dir(dir)?;
        let _ = fs::remove_file(&id.intent_path(&self.root));
        fsync_dir(dir)?;
        Ok(Receipt {
            instance: hex_encode(&self.instance),
            target: id.hex(),
            operation_id: operation_id.to_string(),
            confirmed_generation: new_generation,
            added_bytes: None,
            durable: true,
        })
    }

    pub fn export(&self, id: &CanonicalId) -> Result<Vec<u8>, ClearError> {
        self.verify_log_state(id)?;
        self.current_content(id)
    }

    pub fn verify(&self, id: &CanonicalId) -> Result<(), ClearError> {
        self.verify_log_state(id).map(|_| ())
    }

    pub fn status(&self, id: &CanonicalId) -> Result<LogState, ClearError> {
        self.verify_log_state(id)
    }

    pub fn receipt(&self, id: &CanonicalId, operation_id: &str) -> Result<Receipt, ClearError> {
        let state = self.read_state(id)?.ok_or(ClearError::NotFound)?;
        if state.last_operation_id == operation_id {
            Ok(Receipt {
                instance: hex_encode(&self.instance),
                target: id.hex(),
                operation_id: operation_id.to_string(),
                confirmed_generation: state.generation,
                added_bytes: if state.last_kind == "append" { Some(0) } else { None },
                durable: true,
            })
        } else {
            Err(ClearError::Unknown)
        }
    }

    pub fn recover_intents(&self) -> Vec<String> {
        let mut recovered = Vec::new();
        for kind_dir in ["mcp", "process"] {
            let dir = self.root.join("logs").join(kind_dir);
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.file_name().and_then(|n| n.to_str()).map(|n| n.ends_with(".intent.AES")).unwrap_or(false) {
                        let Ok(bytes) = fs::read(&path) else { continue; };
                        let Ok((plain, _)) = decrypt_envelope(&self.master, &bytes, Purpose::Intent) else {
                            let _ = fs::rename(&path, path.with_file_name(format!(".quarantine-{}", path.file_name().unwrap().to_string_lossy())));
                            continue;
                        };
                        let intent: serde_json::Value = serde_json::from_slice(&plain).unwrap_or_default();
                        let new_generation = intent.get("new_generation").and_then(|v| v.as_u64()).unwrap_or(0);
                        let stem = path.file_name().unwrap().to_string_lossy().to_string();
                        let stem = stem.strip_suffix(".intent.AES").unwrap_or(&stem);
                        let final_log = dir.join(format!("{}.AES", stem));
                        let final_state = dir.join(format!("{}.state.AES", stem));
                        let log_tmp = dir.join(format!(".tmp-log-{}", new_generation));
                        let state_tmp = dir.join(format!(".tmp-state-{}", new_generation));
                        // Forward-commit: replace in log-then-state order.
                        if log_tmp.exists() {
                            let _ = fs::rename(&log_tmp, &final_log);
                        }
                        if state_tmp.exists() {
                            let _ = fs::rename(&state_tmp, &final_state);
                        }
                        let _ = fs::remove_file(&path);
                        recovered.push(path.to_string_lossy().into_owned());
                    }
                }
            }
        }
        recovered
    }

    pub fn add_user(
        &self,
        uid: &str,
        kind: &str,
        credential: &[u8],
        expected_generation: u64,
        _operation_id: &str,
    ) -> Result<UsersFile, ClearError> {
        let users = self.read_users()?;
        if users.generation != expected_generation {
            return Err(ClearError::Stale);
        }
        let mut users = users;
        users.entries.push(CredentialEntry {
            uid: uid.to_string(),
            kind: kind.to_string(),
            verifier: credential_verifier(credential, uid),
        });
        users.generation += 1;
        Self::write_users_file(&self.root, &self.instance, &self.master, &users)?;
        Ok(users)
    }

    pub fn remove_user(
        &self,
        uid: &str,
        expected_generation: u64,
        _operation_id: &str,
    ) -> Result<UsersFile, ClearError> {
        let users = self.read_users()?;
        if users.generation != expected_generation {
            return Err(ClearError::Stale);
        }
        let remaining: Vec<_> = users
            .entries
            .iter()
            .filter(|e| e.uid != uid)
            .cloned()
            .collect();
        if remaining.iter().filter(|e| e.kind == "admin").count() == 0 {
            return Err(ClearError::InvalidState);
        }
        let mut users = users;
        users.entries = remaining;
        users.generation += 1;
        Self::write_users_file(&self.root, &self.instance, &self.master, &users)?;
        Ok(users)
    }
}

pub fn read_credential_from_stdin() -> Result<Vec<u8>, ClearError> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::io::stdin().lock().read_to_end(&mut buf).map_err(|_| ClearError::Io("stdin".into()))?;
    Ok(buf.trim_ascii().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_store() -> (ClearStore, PathBuf) {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("clear-test-{}-{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&root);
        let store = ClearStore::init(
            &root,
            "admin",
            b"secret-admin",
            &[0u8; 32],
        )
        .unwrap();
        (store, root)
    }

    #[test]
    fn append_verify_export_roundtrip() {
        let (store, _root) = temp_store();
        let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
        let receipt = store
            .append(&id, b"hello world", 0, "op-1", "admin")
            .unwrap();
        assert_eq!(receipt.confirmed_generation, 1);
        assert_eq!(store.export(&id).unwrap(), b"hello world");
        store.verify(&id).unwrap();
        assert!(store
            .append(&id, b"more", 0, "op-2", "admin")
            .is_err());
    }

    #[test]
    fn refresh_zeroizes() {
        let (store, _root) = temp_store();
        let id = CanonicalId::new(Kind::Process, b"worker").unwrap();
        store.append(&id, b"data", 0, "op-1", "admin").unwrap();
        store.refresh(&id, 1, "op-2", "admin").unwrap();
        assert_eq!(store.export(&id).unwrap(), Vec::<u8>::new());
        assert_eq!(store.status(&id).unwrap().state, "EMPTY");
    }

    #[test]
    fn credential_verification() {
        let (store, _root) = temp_store();
        assert!(store.verify_credential("admin", b"secret-admin", "admin").is_ok());
        assert!(store.verify_credential("admin", b"wrong", "admin").is_err());
        assert!(store.verify_credential("admin", b"secret-admin", "service").is_err());
    }

    #[test]
    fn tamper_detected() {
        let (store, _root) = temp_store();
        let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
        store.append(&id, b"data", 0, "op-1", "admin").unwrap();
        let path = store.root.join("logs/mcp/id-63616c6c6572.AES");
        let mut bytes = fs::read(&path).unwrap();
        bytes[100] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(store.verify(&id).is_err());
    }
}
