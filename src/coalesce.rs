//! Rev.5/Rev.6: SSD-level write coalescing scheduler for `CLEAR003` append-only records.
//!
//! B02: Pending duplicate requests return `ClearError::Busy` (never `AlreadyCommitted`).
//! B03: Pre-intent flush failures restore pending queues (no silent drop);
//!      post-intent failures record unresolved ops and return `UnknownCommit`.
//! B04: Post-intent failures quarantine ALL affected batch targets via `mark_unknown_commit`.
//! B05: `max_buffer_bytes` is strictly enforced on admission; `peak_concat_bytes` is tracked.
//! B06: Driven by a background timer thread in `ipc.rs` so idle batches flush at `max_delay`.
//! B07: Re-verifies base state/generation/offset immediately before flushing;
//!      sync `append`, `refresh`, credential changes, and shutdown flush first.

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

/// Rev.6 P1 default product settings (configurable at daemon startup).
pub const DEFAULT_COALESCE_BYTES: usize = 1024 * 1024; // 1 MiB
pub const DEFAULT_COALESCE_DELAY_MS: u64 = 100; // 100 ms

#[derive(Clone, Copy, Debug)]
pub struct CoalesceConfig {
    pub max_buffer_bytes: usize,
    pub max_delay: Duration,
}

impl Default for CoalesceConfig {
    fn default() -> Self {
        Self {
            max_buffer_bytes: DEFAULT_COALESCE_BYTES,
            max_delay: Duration::from_millis(DEFAULT_COALESCE_DELAY_MS),
        }
    }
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
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingTicket {
    pub target: String,
    pub operation_id: String,
    pub pending_generation: u64,
    pub durable: bool,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct CoalesceStats {
    pub logical_bytes: u64,
    pub sealed_bytes: u64,
    pub batches: u64,
    pub sync_calls: u64,
    pub flushed_ops: u64,
    pub max_retained_bytes: usize,
    pub peak_concat_bytes: usize,
    pub time_flushes: u64,
    pub capacity_flushes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedOp {
    pub target: String,
    pub operation_id: String,
    pub pending_generation: u64,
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
    unresolved_ops: Vec<UnresolvedOp>,
    pub stats: CoalesceStats,
}

impl CoalescingScheduler {
    pub fn new(config: CoalesceConfig) -> Self {
        Self {
            config,
            queues: BTreeMap::new(),
            buffered_bytes: 0,
            oldest_enqueued: None,
            unresolved_ops: Vec::new(),
            stats: CoalesceStats::default(),
        }
    }

    pub fn config(&self) -> CoalesceConfig {
        self.config
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub fn pending_count(&self) -> usize {
        self.queues.values().map(|q| q.records.len()).sum()
    }

    pub fn unresolved_ops(&self) -> &[UnresolvedOp] {
        &self.unresolved_ops
    }

    pub fn clear_unresolved_after_recovery(&mut self) {
        self.unresolved_ops.clear();
    }

    pub fn should_flush_capacity(&self, next_sealed_len: usize) -> bool {
        self.buffered_bytes
            .checked_add(next_sealed_len)
            .is_none_or(|v| v > self.config.max_buffer_bytes)
    }

    pub fn should_flush_time(&self) -> bool {
        self.buffered_bytes > 0
            && self
                .oldest_enqueued
                .is_some_and(|t| t.elapsed() >= self.config.max_delay)
    }

    pub fn should_flush(&self) -> bool {
        if self.buffered_bytes == 0 {
            return false;
        }
        self.buffered_bytes >= self.config.max_buffer_bytes || self.should_flush_time()
    }

    fn queue_key(id: &CanonicalId) -> String {
        format!("{}:{}", id.kind.as_str(), id.hex())
    }

    fn recompute_accounting(&mut self) {
        self.buffered_bytes = self
            .queues
            .values()
            .flat_map(|q| q.records.iter())
            .map(|r| r.sealed_bytes.len())
            .sum();
        self.oldest_enqueued = self
            .queues
            .values()
            .flat_map(|q| q.records.iter())
            .map(|r| r.enqueued_at)
            .min();
    }

    /// Compress and seal `input` immediately, enqueue ONLY ciphertext.
    /// Returns a non-durable `PendingTicket`.
    /// B05: strictly enforces `max_buffer_bytes` before admitting.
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
        let (next_gen, next_exp, prev_chain, existing_queue_offset) = if let Some(q) = self.queues.get(&key) {
            // B02: Pending duplicate returns Busy (NEVER AlreadyCommitted!)
            if q.records.iter().any(|r| {
                r.operation_id == operation_id
                    && r.subject == subject
                    && r.expected_generation == expected_generation
            }) {
                return Err(ClearError::Busy);
            }
            if q.pending_generation != expected_generation {
                return Err(ClearError::Stale);
            }
            let ng = q.pending_generation.checked_add(1).ok_or(ClearError::Capacity)?;
            let ne = q
                .pending_expanded_bytes
                .checked_add(input.len() as u64)
                .ok_or(ClearError::Capacity)?;
            if ne > MAX_LOG as u64 {
                return Err(ClearError::Capacity);
            }
            (ng, ne, q.pending_tail_chain, q.pending_offset)
        } else {
            let log_path = id.log_path(&store.root);
            let state_path = id.state_path(&store.root);
            let log_exists = log_path.exists();
            let state_exists = state_path.exists();
            if log_exists && record_v3::is_legacy_v2_file(&log_path) {
                return Err(ClearError::InvalidState);
            }
            let (base_offset, base_gen, base_exp, base_chain) = if log_exists && state_exists {
                let raw_state = fs::read(&state_path).map_err(|e| ClearError::Io(e.to_string()))?;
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
                    let len = fs::metadata(&log_path).map_err(|_| ClearError::Integrity)?.len();
                    if len != 0 {
                        return Err(ClearError::Integrity);
                    }
                    (0u64, st.generation, 0u64, record_v3::ZERO_CHAIN)
                } else if st.format_version == record_v3::VERSION_V3 && st.state == "NORMAL" {
                    let len = fs::metadata(&log_path).map_err(|_| ClearError::Integrity)?.len();
                    if len != st.committed_offset {
                        return Err(ClearError::Integrity);
                    }
                    let tv = hex_decode(&st.tail_chain).map_err(|_| ClearError::Integrity)?;
                    if tv.len() != 32 {
                        return Err(ClearError::Integrity);
                    }
                    let mut c = [0u8; 32];
                    c.copy_from_slice(&tv);
                    (st.committed_offset, st.generation, st.cumulative_expanded_bytes, c)
                } else {
                    return Err(ClearError::InvalidState);
                }
            } else if !log_exists && !state_exists {
                if expected_generation != 0 {
                    return Err(ClearError::Stale);
                }
                (0u64, 0u64, 0u64, record_v3::ZERO_CHAIN)
            } else {
                return Err(ClearError::Integrity);
            };
            let ng = base_gen.checked_add(1).ok_or(ClearError::Capacity)?;
            let ne = base_exp
                .checked_add(input.len() as u64)
                .ok_or(ClearError::Capacity)?;
            if ne > MAX_LOG as u64 {
                return Err(ClearError::Capacity);
            }
            (ng, ne, base_chain, base_offset)
        };

        // Allocate persistent monotonic 96-bit nonce BEFORE encrypting (IMPLEMENT-007 / A08).
        let nonce = store.next_nonce()?;
        // Compress and seal IMMEDIATELY inside CMG key scope — plaintext is dropped as soon as this returns.
        let (sealed_bytes, chain) = store.with_key_scope(|master| {
            record_v3::seal_record_v3_with_nonce(
                master,
                &store.instance,
                next_gen,
                &id.bytes(),
                &prev_chain,
                nonce,
                input,
            )
        })??;
        let sealed_len = sealed_bytes.len();

        // B05: Strict buffer capacity enforcement BEFORE inserting into queue.
        let new_buffered = self
            .buffered_bytes
            .checked_add(sealed_len)
            .ok_or(ClearError::Capacity)?;
        if new_buffered > self.config.max_buffer_bytes {
            return Err(ClearError::Capacity);
        }

        let next_offset = existing_queue_offset
            .checked_add(sealed_len as u64)
            .ok_or(ClearError::Capacity)?;
        if next_offset > MAX_SEALED_LOG {
            return Err(ClearError::Capacity);
        }

        // Insert DestQueue if not yet present
        if !self.queues.contains_key(&key) {
            let log_path = id.log_path(&store.root);
            let state_path = id.state_path(&store.root);
            let log_exists = log_path.exists();
            let state_exists = state_path.exists();
            let base_state_sha = if state_exists {
                let raw = fs::read(&state_path).map_err(|e| ClearError::Io(e.to_string()))?;
                Some(hex_encode(&sha256(&raw)))
            } else {
                None
            };
            self.queues.insert(
                key.clone(),
                DestQueue {
                    id: id.clone(),
                    base_log_exists: log_exists,
                    base_state_exists: state_exists,
                    base_state_sha256: base_state_sha,
                    base_offset: existing_queue_offset,
                    base_generation: next_gen - 1,
                    base_tail_chain: prev_chain,
                    pending_offset: existing_queue_offset,
                    pending_generation: next_gen - 1,
                    pending_expanded_bytes: next_exp - (input.len() as u64),
                    pending_tail_chain: prev_chain,
                    records: Vec::new(),
                },
            );
        }

        let now = Instant::now();
        let q = self.queues.get_mut(&key).unwrap();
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

        self.buffered_bytes = new_buffered;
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

    fn verify_base_state_before_flush(store: &ClearStore, q: &DestQueue) -> Result<(), ClearError> {
        store.check_ready_for_access(&q.id)?;
        let log_path = q.id.log_path(&store.root);
        let state_path = q.id.state_path(&store.root);
        if log_path.exists() != q.base_log_exists || state_path.exists() != q.base_state_exists {
            return Err(ClearError::Stale);
        }
        if q.base_state_exists {
            let raw = fs::read(&state_path).map_err(|e| ClearError::Io(e.to_string()))?;
            let sha = hex_encode(&sha256(&raw));
            if Some(sha) != q.base_state_sha256 {
                return Err(ClearError::Stale);
            }
            let st = store.read_state_from_bytes(&q.id, &raw)?;
            if st.generation != q.base_generation {
                return Err(ClearError::Stale);
            }
            let len = fs::metadata(&log_path).map_err(|_| ClearError::Integrity)?.len();
            if len != q.base_offset {
                return Err(ClearError::Integrity);
            }
        }
        Ok(())
    }

    /// Flush all buffered encrypted batches to disk with coalesced fsyncs.
    ///
    /// B03: Pre-intent errors restore `self.queues` without dropping operations.
    /// B04: Post-intent errors quarantine ALL affected batch targets.
    /// B07: Re-verifies every destination's base state/generation/offset first.
    pub fn flush(&mut self, store: &ClearStore) -> Result<Vec<(Receipt, Duration)>, ClearError> {
        if self.queues.is_empty() {
            return Ok(Vec::new());
        }

        // B07: Re-verify every destination's base state BEFORE touching disk.
        for q in self.queues.values() {
            Self::verify_base_state_before_flush(store, q)?;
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

        let mut prepared: Vec<PreparedBatch> = Vec::with_capacity(queues.len());
        let mut dirty_dirs: HashSet<PathBuf> = HashSet::new();
        let mut intent_publish_started = false;

        // Helper to mark ALL prepared targets on post-intent failure (B03/B04)
        let quarantine_all = |prep: &[PreparedBatch], store: &ClearStore, unresolved: &mut Vec<UnresolvedOp>| {
            for p in prep {
                store.mark_unknown_commit(&p.q.id);
                for r in &p.q.records {
                    unresolved.push(UnresolvedOp {
                        target: p.q.id.hex(),
                        operation_id: r.operation_id.clone(),
                        pending_generation: r.generation,
                    });
                }
            }
        };

        // Helper to restore queues on pre-intent failure (B03)
        let restore_pre_intent = |prep: Vec<PreparedBatch>,
                                  remaining: std::collections::btree_map::IntoIter<String, DestQueue>,
                                  target: &mut CoalescingScheduler| {
            for p in prep {
                let _ = fs::remove_file(&p.rec_tmp);
                let _ = fs::remove_file(&p.state_tmp);
                let k = Self::queue_key(&p.q.id);
                target.queues.insert(k, p.q);
            }
            for (k, q) in remaining {
                target.queues.insert(k, q);
            }
            target.recompute_accounting();
        };

        // Phase 1a: stage concatenated ciphertext + new state (NO intent published yet)
        let mut iter = queues.into_iter();
        while let Some((_k, q)) = iter.next() {
            if q.records.is_empty() {
                continue;
            }
            let total_ct: usize = q.records.iter().map(|r| r.sealed_bytes.len()).sum();
            if total_ct > self.stats.peak_concat_bytes {
                self.stats.peak_concat_bytes = total_ct;
            }
            let mut concat = Vec::new();
            if concat.try_reserve_exact(total_ct).is_err() {
                let mut rest = vec![(_k, q)];
                rest.extend(iter);
                for (rk, rq) in rest {
                    self.queues.insert(rk, rq);
                }
                restore_pre_intent(prepared, BTreeMap::new().into_iter(), self);
                return Err(ClearError::Capacity);
            }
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
            let state_env = match store.build_state_envelope(&q.id, &new_state) {
                Ok(e) => e,
                Err(err) => {
                    let mut m = BTreeMap::new();
                    m.insert(_k, q);
                    for (rk, rq) in iter {
                        m.insert(rk, rq);
                    }
                    restore_pre_intent(prepared, m.into_iter(), self);
                    return Err(err);
                }
            };

            let log_path = q.id.log_path(&store.root);
            let state_path = q.id.state_path(&store.root);
            let dir = log_path.parent().unwrap().to_path_buf();
            if let Err(err) = fs::create_dir_all(&dir).map_err(|e| ClearError::Io(e.to_string())) {
                let mut m = BTreeMap::new();
                m.insert(_k, q);
                for (rk, rq) in iter {
                    m.insert(rk, rq);
                }
                restore_pre_intent(prepared, m.into_iter(), self);
                return Err(err);
            }
            let rec_tmp = q.id.tmp_rec_path(&store.root, last.generation);
            let state_tmp = q.id.tmp_state_path(&store.root, last.generation);

            if let Err(err) = create_file_excl(&rec_tmp, &concat) {
                let _ = fs::remove_file(&rec_tmp);
                let mut m = BTreeMap::new();
                m.insert(_k, q);
                for (rk, rq) in iter {
                    m.insert(rk, rq);
                }
                restore_pre_intent(prepared, m.into_iter(), self);
                return Err(err);
            }
            self.stats.sync_calls += 1;
            if let Err(err) = create_file_excl(&state_tmp, &state_env) {
                let _ = fs::remove_file(&rec_tmp);
                let _ = fs::remove_file(&state_tmp);
                let mut m = BTreeMap::new();
                m.insert(_k, q);
                for (rk, rq) in iter {
                    m.insert(rk, rq);
                }
                restore_pre_intent(prepared, m.into_iter(), self);
                return Err(err);
            }
            self.stats.sync_calls += 1;
            dirty_dirs.insert(dir);

            prepared.push(PreparedBatch {
                q,
                concat,
                rec_tmp,
                state_tmp,
                log_path,
                state_path,
            });
        }

        // Pre-intent directory sync for staged files
        for d in &dirty_dirs {
            if let Err(err) = fsync_dir(d) {
                restore_pre_intent(prepared, BTreeMap::new().into_iter(), self);
                return Err(err);
            }
            self.stats.sync_calls += 1;
        }

        // Phase 1b: publish authenticated intents (NO-REPLACE)
        for p in &prepared {
            let last = p.q.records.last().unwrap();
            let state_sha = match crate::sha256_file(&p.state_tmp) {
                Ok(s) => s,
                Err(err) => {
                    if intent_publish_started {
                        quarantine_all(&prepared, store, &mut self.unresolved_ops);
                        return Err(ClearError::UnknownCommit(format!("intent stage hash: {:?}", err)));
                    } else {
                        restore_pre_intent(prepared, BTreeMap::new().into_iter(), self);
                        return Err(err);
                    }
                }
            };
            let rec_sha = hex_encode(&sha256(&p.concat));
            let intent = IntentRecord {
                kind: "append_v3".into(),
                operation_id: last.operation_id.clone(),
                subject: last.subject.clone(),
                old_generation: p.q.base_generation,
                new_generation: last.generation,
                old_log_exists: p.q.base_log_exists,
                old_state_exists: p.q.base_state_exists,
                old_log_sha256: None,
                old_state_sha256: p.q.base_state_sha256.clone(),
                new_log_exists: true,
                new_state_exists: true,
                new_log_sha256: None,
                new_state_sha256: state_sha,
                old_offset: p.q.base_offset,
                new_offset: p.q.pending_offset,
                old_tail_chain: Some(hex_encode(&p.q.base_tail_chain)),
                new_tail_chain: Some(hex_encode(&p.q.pending_tail_chain)),
                new_record_sha256: Some(rec_sha),
            };
            intent_publish_started = true;
            if let Err(err) = store.publish_intent_no_dirsync(&p.q.id, &intent) {
                quarantine_all(&prepared, store, &mut self.unresolved_ops);
                return Err(err);
            }
            self.stats.sync_calls += 1;
        }

        // Coalesced dir sync for published intents
        for d in &dirty_dirs {
            if let Err(err) = fsync_dir(d) {
                quarantine_all(&prepared, store, &mut self.unresolved_ops);
                return Err(ClearError::UnknownCommit(format!("intent dir sync: {:?}", err)));
            }
            self.stats.sync_calls += 1;
        }

        // Phase 2: single append + sync per destination log
        for p in &prepared {
            let res = (|| -> Result<(), ClearError> {
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .open(&p.log_path)
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.seek(SeekFrom::Start(p.q.base_offset))
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.write_all(&p.concat)
                    .map_err(|e| ClearError::Io(e.to_string()))?;
                f.sync_all().map_err(|e| ClearError::Io(e.to_string()))?;
                Ok(())
            })();
            if let Err(err) = res {
                quarantine_all(&prepared, store, &mut self.unresolved_ops);
                return Err(ClearError::UnknownCommit(format!("log append: {:?}", err)));
            }
            self.stats.sync_calls += 1;
        }

        // Phase 3: atomic state replace + sync per destination
        for p in &prepared {
            if let Err(err) = atomic_replace(&p.state_tmp, &p.state_path)
                .and_then(|_| fsync_file(&p.state_path))
            {
                quarantine_all(&prepared, store, &mut self.unresolved_ops);
                return Err(ClearError::UnknownCommit(format!("state replace: {:?}", err)));
            }
            self.stats.sync_calls += 1;
        }

        // Coalesced dir sync for log creation + state replacements
        for d in &dirty_dirs {
            if let Err(err) = fsync_dir(d) {
                quarantine_all(&prepared, store, &mut self.unresolved_ops);
                return Err(ClearError::UnknownCommit(format!("post-state dir sync: {:?}", err)));
            }
            self.stats.sync_calls += 1;
        }

        // Phase 4: remove intents and stage files, final coalesced dir sync
        let mut results = Vec::new();
        for p in &prepared {
            if let Err(err) = remove_file_strict(&p.q.id.intent_path(&store.root)) {
                quarantine_all(&prepared, store, &mut self.unresolved_ops);
                return Err(ClearError::UnknownCommit(format!("intent remove: {:?}", err)));
            }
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
            if let Err(err) = fsync_dir(d) {
                quarantine_all(&prepared, store, &mut self.unresolved_ops);
                return Err(ClearError::UnknownCommit(format!("final dir sync: {:?}", err)));
            }
            self.stats.sync_calls += 1;
        }
        self.stats.batches += 1;

        Ok(results)
    }
}
