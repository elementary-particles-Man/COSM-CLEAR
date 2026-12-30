//! COSM-CLEAR Rev.4 `CLEAR003` append-only record format.
//!
//! Each `append` compresses ONLY the new input as a single standard Zstd frame
//! (`ruzstd 0.9.1`, `CompressionLevel::Fastest`), seals it directly with the
//! unified area-wide CLEAR key (`master: &[u8; 32]`, AES-256-GCM, 128-bit tag),
//! and chains it to the previous record's authenticated SHA-256 digest.
//!
//! Existing committed prefix bytes are never re-read, recompressed, re-encrypted,
//! or rewritten during `append`.
//!
//! Binary layout (all integers big-endian, entire header is GCM AAD):
//!   [0..8]               magic = b"CLEAR003"
//!   [8..10]              version = 3 (u16 BE)
//!   [10]                 purpose = 1 (Purpose::Log)
//!   [11]                 reserved = 0
//!   [12..28]             instance ([u8; 16])
//!   [28..36]             generation (u64 BE, 1-based monotonic)
//!   [36..40]             id_len (u32 BE)
//!   [40..48]             expanded_len (u64 BE, plaintext length)
//!   [48..56]             ciphertext_len (u64 BE, Zstd frame length)
//!   [56..88]             prev_chain ([u8; 32], all-zero for generation 1)
//!   [88..100]            nonce ([u8; 12], CSPRNG random 96-bit)
//!   [100..100+id_len]    canonical log id bytes
//!   [hdr_end..+ct_len]   ciphertext
//!   [..+16]              GCM tag
//!
//! P0 Nonce safety note (Rev.4 §3 / NIST SP 800-38D):
//!   With a 96-bit CSPRNG random nonce under a single 256-bit key, the birthday
//!   collision probability after `n` seals is approx `n^2 / 2^97`
//!   (`n = 2^24` => ~`2^-49`, `n = 2^32` => ~`2^-33`).
//!   Whether to introduce a persistent monotonic nonce or XChaCha20-Poly1305
//!   for unconditional uniqueness across restarts is recorded as a P0 decision.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce,
};
use ruzstd::encoding::{compress_to_vec, CompressionLevel};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::{
    constant_time_eq, decompress, random_bytes, sha256, zeroize_bytes, ClearError, Purpose,
    MAX_ID_BYTES, MAX_LOG, MAX_SEALED_LOG,
};

pub const MAGIC_V3: &[u8; 8] = b"CLEAR003";
pub const VERSION_V3: u16 = 3;
pub const FIXED_HEADER_LEN_V3: usize = 100;
pub const TAG_LEN_V3: usize = 16;
pub const ZERO_CHAIN: [u8; 32] = [0u8; 32];
/// Single-record ceiling aligned with MAX_APPEND + header/tag/Zstd overhead (A01).
pub const MAX_SINGLE_RECORD_V3: usize = 64 * 1024 * 1024 + 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordV3Header {
    pub instance: [u8; 16],
    pub generation: u64,
    pub purpose: Purpose,
    pub id: Vec<u8>,
    pub expanded_len: u64,
    pub ciphertext_len: u64,
    pub prev_chain: [u8; 32],
    pub nonce: [u8; 12],
    pub header_end: usize,
    pub total_len: usize,
}

pub fn parse_header_v3_prefix(fixed: &[u8]) -> Result<(usize, usize), ClearError> {
    if fixed.len() < FIXED_HEADER_LEN_V3 {
        return Err(ClearError::InvalidEnvelope);
    }
    if &fixed[0..8] != MAGIC_V3 {
        return Err(ClearError::InvalidEnvelope);
    }
    let version = u16::from_be_bytes([fixed[8], fixed[9]]);
    if version != VERSION_V3 || fixed[10] != Purpose::Log as u8 || fixed[11] != 0 {
        return Err(ClearError::InvalidEnvelope);
    }
    let id_len = u32::from_be_bytes(fixed[36..40].try_into().unwrap()) as usize;
    if id_len == 0 || id_len > MAX_ID_BYTES {
        return Err(ClearError::InvalidEnvelope);
    }
    let expanded_len = u64::from_be_bytes(fixed[40..48].try_into().unwrap());
    if expanded_len > MAX_LOG as u64 {
        return Err(ClearError::Capacity);
    }
    let ciphertext_len = u64::from_be_bytes(fixed[48..56].try_into().unwrap());
    if ciphertext_len > MAX_SEALED_LOG {
        return Err(ClearError::Capacity);
    }
    let header_end = FIXED_HEADER_LEN_V3
        .checked_add(id_len)
        .ok_or(ClearError::InvalidEnvelope)?;
    let ct_usize = usize::try_from(ciphertext_len).map_err(|_| ClearError::InvalidEnvelope)?;
    let total_len = header_end
        .checked_add(ct_usize)
        .and_then(|v| v.checked_add(TAG_LEN_V3))
        .ok_or(ClearError::InvalidEnvelope)?;
    Ok((header_end, total_len))
}

pub fn parse_header_v3(bytes: &[u8]) -> Result<RecordV3Header, ClearError> {
    if bytes.len() < FIXED_HEADER_LEN_V3 + TAG_LEN_V3 {
        return Err(ClearError::InvalidEnvelope);
    }
    let (header_end, total_len) = parse_header_v3_prefix(&bytes[..FIXED_HEADER_LEN_V3])?;
    if bytes.len() != total_len {
        return Err(ClearError::InvalidEnvelope);
    }
    let mut instance = [0u8; 16];
    instance.copy_from_slice(&bytes[12..28]);
    let generation = u64::from_be_bytes(bytes[28..36].try_into().unwrap());
    let expanded_len = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
    let ciphertext_len = u64::from_be_bytes(bytes[48..56].try_into().unwrap());
    let mut prev_chain = [0u8; 32];
    prev_chain.copy_from_slice(&bytes[56..88]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes[88..100]);
    let id = bytes[FIXED_HEADER_LEN_V3..header_end].to_vec();
    Ok(RecordV3Header {
        instance,
        generation,
        purpose: Purpose::Log,
        id,
        expanded_len,
        ciphertext_len,
        prev_chain,
        nonce,
        header_end,
        total_len,
    })
}

/// Compress ONLY `plaintext` with Zstd Fastest and seal directly under `master`
/// using the caller-supplied unique 96-bit monotonic `nonce` (IMPLEMENT-007 / A08).
pub fn seal_record_v3_with_nonce(
    master: &[u8; 32],
    instance: &[u8; 16],
    generation: u64,
    id: &[u8],
    prev_chain: &[u8; 32],
    nonce: [u8; 12],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), ClearError> {
    if id.is_empty() || id.len() > MAX_ID_BYTES {
        return Err(ClearError::InvalidId);
    }
    if plaintext.len() > MAX_LOG {
        return Err(ClearError::Capacity);
    }
    let mut payload = compress_to_vec(&plaintext[..], CompressionLevel::Fastest);

    let mut header = Vec::with_capacity(FIXED_HEADER_LEN_V3 + id.len());
    header.extend_from_slice(MAGIC_V3);
    header.extend_from_slice(&VERSION_V3.to_be_bytes());
    header.push(Purpose::Log as u8);
    header.push(0);
    header.extend_from_slice(instance);
    header.extend_from_slice(&generation.to_be_bytes());
    header.extend_from_slice(&(id.len() as u32).to_be_bytes());
    header.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
    header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    header.extend_from_slice(prev_chain);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(id);

    let cipher = Aes256Gcm::new_from_slice(master).map_err(|_| ClearError::InvalidEnvelope)?;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut payload)
        .map_err(|_| ClearError::InvalidEnvelope)?;

    let mut out = header;
    out.extend_from_slice(&payload);
    out.extend_from_slice(tag.as_slice());
    zeroize_bytes(&mut payload);

    let chain = sha256(&out);
    Ok((out, chain))
}

/// Compress ONLY `plaintext` with Zstd Fastest and seal directly under `master`.
/// Returns `(record_bytes, record_chain_sha256)`.
pub fn seal_record_v3(
    master: &[u8; 32],
    instance: &[u8; 16],
    generation: u64,
    id: &[u8],
    prev_chain: &[u8; 32],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), ClearError> {
    let nonce = random_bytes::<12>()?;
    seal_record_v3_with_nonce(master, instance, generation, id, prev_chain, nonce, plaintext)
}

/// Authenticate and optionally decompress one `CLEAR003` record.
pub fn open_record_v3(
    master: &[u8; 32],
    record_bytes: &[u8],
    expected_instance: &[u8; 16],
    expected_id: &[u8],
    expected_prev_chain: &[u8; 32],
    expand_zstd: bool,
) -> Result<(Option<Vec<u8>>, RecordV3Header, [u8; 32]), ClearError> {
    let hdr = parse_header_v3(record_bytes)?;
    if &hdr.instance != expected_instance {
        return Err(ClearError::Integrity);
    }
    if hdr.id.as_slice() != expected_id {
        return Err(ClearError::Integrity);
    }
    if !constant_time_eq(&hdr.prev_chain, expected_prev_chain) {
        return Err(ClearError::Integrity);
    }
    let ct_len = hdr.ciphertext_len as usize;
    let mut plain = record_bytes[hdr.header_end..hdr.header_end + ct_len].to_vec();
    let tag_bytes = &record_bytes[hdr.header_end + ct_len..];
    let tag = aes_gcm::Tag::clone_from_slice(tag_bytes);
    let cipher = Aes256Gcm::new_from_slice(master).map_err(|_| ClearError::InvalidEnvelope)?;
    if cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&hdr.nonce),
            &record_bytes[..hdr.header_end],
            &mut plain,
            &tag,
        )
        .is_err()
    {
        zeroize_bytes(&mut plain);
        return Err(ClearError::Integrity);
    }
    let chain = sha256(record_bytes);
    if expand_zstd {
        // A02: Always zeroize decrypted compressed buffer even if decompression fails.
        let res = decompress(&plain, hdr.expanded_len);
        zeroize_bytes(&mut plain);
        let decompressed = res?;
        Ok((Some(decompressed), hdr, chain))
    } else {
        zeroize_bytes(&mut plain);
        Ok((None, hdr, chain))
    }
}

/// Read one `CLEAR003` record starting at `offset` without loading the entire file.
/// A01: checks file remaining length, MAX_SINGLE_RECORD_V3, and fallible allocation
/// BEFORE allocating from unauthenticated header lengths.
pub fn read_record_at(file: &mut File, offset: u64, file_len: u64) -> Result<Vec<u8>, ClearError> {
    let remaining = file_len
        .checked_sub(offset)
        .ok_or(ClearError::Integrity)?;
    if remaining < (FIXED_HEADER_LEN_V3 + TAG_LEN_V3) as u64 {
        return Err(ClearError::Integrity);
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| ClearError::Io(e.to_string()))?;
    let mut fixed = [0u8; FIXED_HEADER_LEN_V3];
    file.read_exact(&mut fixed)
        .map_err(|_| ClearError::Integrity)?;
    let (_hdr_end, total_len) = parse_header_v3_prefix(&fixed)?;
    if total_len > MAX_SINGLE_RECORD_V3 {
        return Err(ClearError::Capacity);
    }
    if (total_len as u64) > remaining {
        return Err(ClearError::Integrity);
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(total_len)
        .map_err(|_| ClearError::Capacity)?;
    buf.resize(total_len, 0);
    buf[..FIXED_HEADER_LEN_V3].copy_from_slice(&fixed);
    file.read_exact(&mut buf[FIXED_HEADER_LEN_V3..])
        .map_err(|_| ClearError::Integrity)?;
    Ok(buf)
}

/// Detect whether a log file begins with legacy `CLEAR002` magic.
pub fn is_legacy_v2_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    &magic == crate::MAGIC
}

/// Verify all `CLEAR003` records sequentially in O(single record) memory.
/// Returns the total expanded plaintext byte length on success.
///
/// A06 detection timing: Same-length tampering inside an already-committed middle
/// record is NOT scanned during O(1) normal `append`; it is detected here during
/// `verify`, `export`, or startup chain verification.
pub fn verify_chain_file(
    master: &[u8; 32],
    instance: &[u8; 16],
    id_bytes: &[u8],
    log_path: &Path,
    committed_offset: u64,
    expected_generation: u64,
    expected_tail_chain: &[u8; 32],
    expand_zstd: bool,
) -> Result<u64, ClearError> {
    let mut file = File::open(log_path).map_err(|_| ClearError::Integrity)?;
    let file_len = file
        .metadata()
        .map_err(|e| ClearError::Io(e.to_string()))?
        .len();
    if file_len != committed_offset {
        return Err(ClearError::Integrity);
    }
    let mut offset = 0u64;
    let mut prev_chain = ZERO_CHAIN;
    let mut last_gen = 0u64;
    let mut total_expanded = 0u64;
    while offset < committed_offset {
        let mut rec = read_record_at(&mut file, offset, file_len)?;
        let (mut opt_plain, hdr, chain) = open_record_v3(
            master,
            &rec,
            instance,
            id_bytes,
            &prev_chain,
            expand_zstd,
        )?;
        if let Some(ref mut p) = opt_plain {
            zeroize_bytes(p);
        }
        zeroize_bytes(&mut rec);
        if hdr.generation <= last_gen {
            return Err(ClearError::Integrity);
        }
        total_expanded = total_expanded
            .checked_add(hdr.expanded_len)
            .ok_or(ClearError::Integrity)?;
        if total_expanded > MAX_LOG as u64 {
            return Err(ClearError::Capacity);
        }
        offset = offset
            .checked_add(hdr.total_len as u64)
            .ok_or(ClearError::Integrity)?;
        prev_chain = chain;
        last_gen = hdr.generation;
    }
    if offset != committed_offset {
        return Err(ClearError::Integrity);
    }
    if last_gen != expected_generation {
        return Err(ClearError::Integrity);
    }
    if !constant_time_eq(&prev_chain, expected_tail_chain) {
        return Err(ClearError::Integrity);
    }
    Ok(total_expanded)
}

/// Two-pass streaming export (Rev.4 §5 / Rev.5 A03):
///   Pass 1: verify every record, chain link, and tail offset without emitting bytes.
///   Pass 2: decrypt, decompress, and stream each record's plaintext to `writer`.
pub fn stream_export_chain_file<W: Write>(
    master: &[u8; 32],
    instance: &[u8; 16],
    id_bytes: &[u8],
    log_path: &Path,
    committed_offset: u64,
    expected_generation: u64,
    expected_tail_chain: &[u8; 32],
    writer: &mut W,
) -> Result<u64, ClearError> {
    let total_expanded = verify_chain_file(
        master,
        instance,
        id_bytes,
        log_path,
        committed_offset,
        expected_generation,
        expected_tail_chain,
        true,
    )?;
    stream_export_verified_chain_file(
        master,
        instance,
        id_bytes,
        log_path,
        committed_offset,
        writer,
    )?;
    Ok(total_expanded)
}

/// Pass 2 only (call ONLY after `verify_chain_file(..., true)` has succeeded).
pub fn stream_export_verified_chain_file<W: Write>(
    master: &[u8; 32],
    instance: &[u8; 16],
    id_bytes: &[u8],
    log_path: &Path,
    committed_offset: u64,
    writer: &mut W,
) -> Result<(), ClearError> {
    let mut file = File::open(log_path).map_err(|_| ClearError::Integrity)?;
    let file_len = file
        .metadata()
        .map_err(|e| ClearError::Io(e.to_string()))?
        .len();
    let mut offset = 0u64;
    let mut prev_chain = ZERO_CHAIN;
    while offset < committed_offset {
        let mut rec = read_record_at(&mut file, offset, file_len)?;
        let (opt_plain, hdr, chain) =
            open_record_v3(master, &rec, instance, id_bytes, &prev_chain, true)?;
        zeroize_bytes(&mut rec);
        if let Some(mut plain) = opt_plain {
            let res = writer.write_all(&plain);
            zeroize_bytes(&mut plain);
            res.map_err(|e| ClearError::Io(e.to_string()))?;
        }
        offset = offset
            .checked_add(hdr.total_len as u64)
            .ok_or(ClearError::Integrity)?;
        prev_chain = chain;
    }
    writer.flush().map_err(|e| ClearError::Io(e.to_string()))?;
    Ok(())
}
