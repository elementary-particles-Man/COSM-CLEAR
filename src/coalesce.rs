//! Rev.5 §3: SSD-level write coalescing scheduler for `CLEAR003` append-only records.
//!
//! Incoming plaintext is compressed with Zstd (`Fastest`) and sealed under the
//! unified CLEAR key IMMEDIATELY upon admission. Only ciphertext records are
//! held in per-destination memory buffers — plaintext is never retained.
//!
//! A batch flush writes each destination's concatenated ciphertext records with
//! a single append `write_all` + `sync_all`, updates each destination's state
//! atomically, and coalesces parent directory `fsync_dir` calls per directory.
//!
//! Durability contract:
//!   - `submit_async` returns a `PendingTicket` (`durable: false`) — NEVER a durable receipt.
//!   - `flush` returns durable `Receipt`s ONLY after file + state + dir syncs complete.
//!   - Existing synchronous `ClearStore::append` durable receipt contract is untouched.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::{
    atomic_replace, create_file_excl, fsync_dir, fsync_file, hex_decode, hex_encode,
    record_v3, remove_file_strict, sha256, CanonicalId, ClearError, ClearStore, IntentRecord,
    LogState, Receipt, DURABLE_ACK_SUPPORTED, MAX_APPEND, MAX_LOG, MAX_SEALED_LOG,
};

/// Experimental parameters (Rev.5 §3.2 — not frozen product constants).
#[derive(Clone, Copy, Debug)]
pub struct CoalesceConfig {
    pub max_buffer_bytes: usize,
    pub max_delay: Duration,
}

impl CoalesceConfig {
    pub fn with_params(max_buffer_bytes: usize, max_delay_ms: u64) -> Self {
        Self {
            max_buffer_bytes,
            max_delay: Duration::from_millis(max_delay_ms),
        }
    }
}

/// Returned by `submit_async`: explicitly NOT durable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTicket {
    pub target: String,
    pub operation_id: String,
    pub pending_generation: u64,
    pub durable: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CoalesceStats {
    pub logical_bytes: u64,
    pub sealed_bytes: u64,
    pub batches: u64,
    pub sync_calls: u64,
    pub flushed_ops: u64,
    pub max_retained_bytes: usize,
}

struct QueuedRecord {
    sealed_bytes: Vec<u8>,
    generation: u64,
    expected_generation: u64,
    operation_id: String,
    subject: String,
    added_bytes: u64,
    enqueued_at: Instant,
}

struct DestQueue {
    id: CanonicalId,
    base_log_exists: bool,
    base_state_exists: bool,
    base_state_sha256: Option<String>,
    base_offset: u64,
    base_generation: u64,
    base_tail_chain: [u8; 32],
    pending_offset: u64,
    pending_generation: u64,
    pending_expanded_bytes: u64,
    pending_tail_chain: [u8; 32],
    records: Vec<QueuedRecord>,
}

pub struct CoalescingScheduler {
    config: CoalesceConfig,
    queues: BTreeMap<String, DestQueue>,
    buffered_bytes: usize,
    oldest_enqueued: Option<Instant>,
    pub stats: CoalesceStats,
}

impl CoalescingScheduler {
    pub fn new(config: CoalesceConfig) -> Self {
        Self {
            config,
            queues: BTreeMap::new(),
            buffered_bytes: 0,
            oldest_enqueued: None,
            stats: CoalesceStats::default(),
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub fn pending_count(&self) -> usize {
        self.queues.values().map(|q| q.records.len()).sum()
    }

    pub fn should_flush(&self) -> bool {
        if self.buffered_bytes == 0 {
            return false;
        }
        if self.buffered_bytes >= self.config.max_buffer_bytes {
            return true;
        }
        self.oldest_enqueued
            .is_some_and(|t| t.elapsed() >= self.config.max_delay)
    }

    fn queue_key(id: &CanonicalId) -> String {
        format!("{}:{}", id.kind.as_str(), id.hex())
    }

    /// Compress and seal `input` immediately, enqueue ONLY ciphertext.
    /// Returns a non-durable `PendingTicket`.
    pub fn submit_async(
        &mut self,
        store: &ClearStore,
        id: &CanonicalId,
        input: &[u8],
        expected_generation: u64,
        operation_id: &str,
        subject: &str,
    ) -> Result<PendingTicket, ClearError> {
        store.check_ready_for_access(id)?;
        if operation_id.is_empty() {
            return Err(ClearError::InvalidArgument("empty operation_id".into()));
        }
        if input.len() > MAX_APPEND {
            return Err(ClearError::Capacity);
        }

        let key = Self::queue_key(id);
        if !self.queues.contains_key(&key) {
            let log_path = id.log_path(&store.root);
            let state_path = id.state_path(&store.root);
            let log_exists = log_path.exists();
            let state_exists = state_path.exists();
            if log_exists && record_v3::is_legacy_v2_file(&log_path) {
                return Err(ClearError::InvalidState);
            }
            let (base_state_sha, base_offset, base_gen, base_exp, base_chain) =
                if log_exists && state_exists {
                    let raw_state =
                        fs::read(&state_path).map_err(|e| ClearError::Io(e.to_string()))?;
                    let sha = hex_encode(&sha256(&raw_state));
                    let st = store.read_state_from_bytes(id, &raw_state)?;
                    if st.last_operation_id == operation_id
                        && st.last_subject == subject
                        && st.last_kind == "append"
                        && st.last_result == "committed"
                        && st.last_expected_generation == expected_generation
                    {
                        return Err(ClearError::AlreadyCommitted);
                    }
                    if st.generation != expected_generation {
                        return Err(ClearError::Stale);
                    }
                    if st.state == "EMPTY" {
                        let len = fs::metadata(&log_path)
                            .map_err(|_| ClearError::Integrity)?
                            .len();
                        if len != 0 {
                            return Err(ClearError::Integrity);
                        }
                        (Some(sha), 0u64, st.generation, 0u64, record_v3::ZERO_CHAIN)
                    } else if st.format_version == record_v3::VERSION_V3 && st.state == "NORMAL" {
                        let len = fs::metadata(&log_path)
                            .map_err(|_| ClearError::Integrity)?
                            .len();
                        if len != st.committed_offset {
                            return Err(ClearError::Integrity);
                        }
                        let tv = hex_decode(&st.tail_chain).map_err(|_| ClearError::Integrity)?;
                        if tv.len() != 32 {
                            return Err(ClearError::Integrity);
                        }
                        let mut c = [0u8; 32];
                        c.copy_from_slice(&tv);
                        (
                            Some(sha),
                            st.committed_offset,
                            st.generation,
                            st.cumulative_expanded_bytes,
                            c,
                        )
                    } else {
                        return Err(ClearError::InvalidState);
                    }
                } else if !log_exists && !state_exists {
                    if expected_generation != 0 {
                        return Err(ClearError::Stale);
                    }
                    (None, 0u64, 0u64, 0u64, record_v3::ZERO_CHAIN)
                } else {
                    return Err(ClearError::Integrity);
                };

            self.queues.insert(
                key.clone(),
                DestQueue {
                    id: id.clone(),
                    base_log_exists: log_exists,
                    base_state_exists: state_exists,
                    base_state_sha256: base_state_sha,
                    base_offset,
                    base_generation: base_gen,
                    base_tail_chain: base_chain,
                    pending_offset: base_offset,
                    pending_generation: base_gen,
                    pending_expanded_bytes: base_exp,
                    pending_tail_chain: base_chain,
                    records: Vec::new(),
                },
            );
        }

        let q = self.queues.get_mut(&key).unwrap();
        // Check duplicate in-batch op_id
        if q.records.iter().any(|r| {
            r.operation_id == operation_id
                && r.subject == subject
                && r.expected_generation == expected_generation
        }) {
            return Err(ClearError::AlreadyCommitted);
        }
        if q.pending_generation != expected_generation {
            return Err(ClearError::Stale);
        }
        let next_gen = q
            .pending_generation
            .checked_add(1)
            .ok_or(ClearError::Capacity)?;
        let next_exp = q
            .pending_expanded_bytes
            .checked_add(input.len() as u64)
            .ok_or(ClearError::Capacity)?;
        if next_exp > MAX_LOG as u64 {
            return Err(ClearError::Capacity);
        }

        // Compress and seal IMMEDIATELY — plaintext is dropped as soon as this returns.
        let (sealed_bytes, chain) = record_v3::seal_record_v3(
            &store.master_for_test(),
            &store.instance,
            next_gen,
            &id.bytes(),
            &q.pending_tail_chain,
            input,
        )?;
        let next_offset = q
            .pending_offset
            .checked_add(sealed_bytes.len() as u64)
            .ok_or(ClearError::Capacity)?;
        if next_offset > MAX_SEALED_LOG {
            return Err(ClearError::Capacity);
        }

        let now = Instant::now();
        let sealed_len = sealed_bytes.len();
        q.records.push(QueuedRecord {
            sealed_bytes,
            generation: next_gen,
            expected_generation,
            operation_id: operation_id.to_string(),
            subject: subject.to_string(),
            added_bytes: input.len() as u64,
            enqueued_at: now,
        });
        q.pending_offset = next_offset;
        q.pending_generation = next_gen;
        q.pending_expanded_bytes = next_exp;
        q.pending_tail_chain = chain;

        self.buffered_bytes = self.buffered_bytes.saturating_add(sealed_len);
        if self.buffered_bytes > self.stats.max_retained_bytes {
            self.stats.max_retained_bytes = self.buffered_bytes;
        }
        if self.oldest_enqueued.is_none() {
            self.oldest_enqueued = Some(now);
        }
        self.stats.logical_bytes = self.stats.logical_bytes.saturating_add(input.len() as u64);
        self.stats.sealed_bytes = self.stats.sealed_bytes.saturating_add(sealed_len as u64);

        Ok(PendingTicket {
            target: id.hex(),
            operation_id: operation_id.to_string(),
            pending_generation: next_gen,
            durable: false,
        })
    }

    /// Flush all buffered encrypted batches to disk with coalesced fsyncs.
    /// Returns `(receipt, enqueue_latency)` for every flushed operation ONLY
    /// after all file, state, and directory syncs succeed.
    pub fn flush(&mut self, store: &ClearStore) -> Result<Vec<(Receipt, Duration)>, ClearError> {
        if self.queues.is_empty() {
            return Ok(Vec::new());
        }
        let queues = std::mem::take(&mut self.queues);
        self.buffered_bytes = 0;
        self.oldest_enqueued = None;

        struct PreparedBatch {
            q: DestQueue,
            concat: Vec<u8>,
            rec_tmp: PathBuf,
            state_tmp: PathBuf,
            log_path: PathBuf,
            state_path: PathBuf,
        }

        let mut prepared = Vec::with_capacity(queues.len());
        let mut dirty_dirs: HashSet<PathBuf> = HashSet::new();

        // Phase 1: stage concatenated ciphertext + new state per destination
        for (_, q) in queues {
            if q.records.is_empty() {
                continue;
            }
            let total_ct: usize = q.records.iter().map(|r| r.sealed_bytes.len()).sum();
            let mut concat = Vec::with_capacity(total_ct);
            for r in &q.records {
                concat.extend_from_slice(&r.sealed_bytes);
            }
            let last = q.records.last().unwrap();
            let new_state = LogState {
                kind: q.id.kind.as_str().to_string(),
                name: String::from_utf8_lossy(&q.id.name).into_owned(),
                generation: last.generation,
                state: "NORMAL".into(),
                ciphertext_sha256: String::new(),
                last_operation_id: last.operation_id.clone(),
                last_subject: last.subject.clone(),
                last_kind: "append".into(),
                last_result: "committed".into(),
                last_expected_generation: last.expected_generation,
                last_added_bytes: Some(last.added_bytes),
                format_version: record_v3::VERSION_V3,
                committed_offset: q.pending_offset,
                tail_chain: hex_encode(&q.pending_tail_chain),
                cumulative_expanded_bytes: q.pending_expanded_bytes,
            };
            let state_env = store.build_state_envelope(&q.id, &new_state)?;
            let new_state_sha = hex_encode(&sha256(&state_env));
            let rec_sha = hex_encode(&sha256(&concat));

            let log_path = q.id.log_path(&store.root);
            let state_path = q.id.state_path(&store.root);
            let dir = log_path.parent().unwrap().to_path_buf();
            fs::create_dir_all(&dir).map_err(|e| ClearError::Io(e.to_string()))?;
            let rec_tmp = q.id.tmp_rec_path(&store.root, last.generation);
            let state_tmp = q.id.tmp_state_path(&store.root, last.generation);

            create_file_excl(&rec_tmp, &concat)?;
            self.stats.sync_calls += 1;
            create_file_excl(&state_tmp, &state_env)?;
            self.stats.sync_calls += 1;
            dirty_dirs.insert(dir.clone());

            let intent = IntentRecord {
                kind: "append_v3".into(),
                operation_id: last.operation_id.clone(),
                subject: last.subject.clone(),
                old_generation: q.base_generation,
                new_generation: last.generation,
                old_log_exists: q.base_log_exists,
                old_state_exists: q.base_state_exists,
                old_log_sha256: None,
                old_state_sha256: q.base_state_sha256.clone(),
                new_log_exists: true,
                new_state_exists: true,
                new_log_sha256: None,
                new_state_sha256: Some(new_state_sha),
                old_offset: q.base_offset,
                new_offset: q.pending_offset,
                old_tail_chain: Some(hex_encode(&q.base_tail_chain)),
                new_tail_chain: Some(hex_encode(&q.pending_tail_chain)),
                new_record_sha256: Some(rec_sha),
            };
            store.publish_intent_no_dirsync(&q.id, &intent)?;
            self.stats.sync_calls += 1; // intent file sync

            prepared.push(PreparedBatch {
                q,
                concat,
                rec_tmp,
                state_tmp,
                log_path,
                state_path,
            });
        }

        // Coalesced parent dir sync after all staging + intents are published
        for d in &dirty_dirs {
            fsync_dir(d).map_err(|e| ClearError::UnknownCommit(format!("dir sync: {:?}", e)))?;
            self.stats.sync_calls += 1;
        }

        // Phase 2: single append + sync per destination log
        for p in &prepared {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .open(&p.log_path)
                .map_err(|e| {
                    store.mark_unknown_commit(&p.q.id);
                    ClearError::UnknownCommit(format!("log open: {:?}", e))
                })?;
            f.seek(SeekFrom::Start(p.q.base_offset)).map_err(|e| {
                store.mark_unknown_commit(&p.q.id);
                ClearError::UnknownCommit(format!("log seek: {:?}", e))
            })?;
            f.write_all(&p.concat).map_err(|e| {
                store.mark_unknown_commit(&p.q.id);
                ClearError::UnknownCommit(format!("log append: {:?}", e))
            })?;
            f.sync_all().map_err(|e| {
                store.mark_unknown_commit(&p.q.id);
                ClearError::UnknownCommit(format!("log sync: {:?}", e))
            })?;
            self.stats.sync_calls += 1;
        }

        // Phase 3: atomic state replace + sync per destination
        for p in &prepared {
            atomic_replace(&p.state_tmp, &p.state_path).map_err(|e| {
                store.mark_unknown_commit(&p.q.id);
                ClearError::UnknownCommit(format!("state replace: {:?}", e))
            })?;
            fsync_file(&p.state_path).map_err(|e| {
                store.mark_unknown_commit(&p.q.id);
                ClearError::UnknownCommit(format!("state fsync: {:?}", e))
            })?;
            self.stats.sync_calls += 1;
        }

        // Coalesced dir sync for log creation + state replacements
        for d in &dirty_dirs {
            fsync_dir(d).map_err(|e| ClearError::UnknownCommit(format!("dir sync: {:?}", e)))?;
            self.stats.sync_calls += 1;
        }

        // Phase 4: remove intents and stage files, final coalesced dir sync
        let mut results = Vec::new();
        for p in &prepared {
            remove_file_strict(&p.q.id.intent_path(&store.root)).map_err(|e| {
                store.mark_unknown_commit(&p.q.id);
                ClearError::UnknownCommit(format!("intent remove: {:?}", e))
            })?;
            let _ = fs::remove_file(&p.rec_tmp);
            for r in &p.q.records {
                results.push((
                    Receipt {
                        instance: hex_encode(&store.instance),
                        target: p.q.id.hex(),
                        operation_id: r.operation_id.clone(),
                        confirmed_generation: r.generation,
                        added_bytes: Some(r.added_bytes),
                        durable: DURABLE_ACK_SUPPORTED,
                    },
                    r.enqueued_at.elapsed(),
                ));
            }
            self.stats.flushed_ops += p.q.records.len() as u64;
        }
        for d in &dirty_dirs {
            fsync_dir(d).map_err(|e| ClearError::UnknownCommit(format!("final dir sync: {:?}", e)))?;
            self.stats.sync_calls += 1;
        }
        self.stats.batches += 1;

        Ok(results)
    }
}
