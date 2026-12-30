use cosm_clear::coalesce::{CoalesceConfig, CoalescingScheduler};
use cosm_clear::*;
use std::fs::{self, File};
use std::path::PathBuf;

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn temp_store(tag: &str) -> (ClearStore, PathBuf) {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("clear-rev5-{}-{}-{}", tag, std::process::id(), n));
    let _ = fs::remove_dir_all(&root);
    let store = ClearStore::init(&root, "admin", b"secret-admin", &[0x5au8; 32]).unwrap();
    (store, root)
}

#[test]
fn a01_rejects_oversized_unauthenticated_header_without_oom() {
    let (_store, root) = temp_store("a01");
    let bad_path = root.join("bad_v3.AES");
    let mut fake = Vec::new();
    fake.extend_from_slice(record_v3::MAGIC_V3);
    fake.extend_from_slice(&record_v3::VERSION_V3.to_be_bytes());
    fake.push(Purpose::Log as u8);
    fake.push(0);
    fake.extend_from_slice(&[0u8; 16]); // instance
    fake.extend_from_slice(&1u64.to_be_bytes()); // gen
    fake.extend_from_slice(&8u32.to_be_bytes()); // id_len
    fake.extend_from_slice(&10u64.to_be_bytes()); // expanded_len
    fake.extend_from_slice(&(1024u64 * 1024 * 1024).to_be_bytes()); // forged 1 GiB ciphertext_len
    fake.extend_from_slice(&[0u8; 32]); // prev_chain
    fake.extend_from_slice(&[0u8; 12]); // nonce
    fake.extend_from_slice(b"12345678");
    fake.extend_from_slice(&[0u8; 16]); // dummy tag
    fs::write(&bad_path, &fake).unwrap();

    let mut f = File::open(&bad_path).unwrap();
    let len = f.metadata().unwrap().len();
    assert!(record_v3::read_record_at(&mut f, 0, len).is_err());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a03_streaming_export_to_writer_matches_original() {
    let (store, root) = temp_store("a03");
    let id = CanonicalId::new(Kind::Mcp, b"stream-exp").unwrap();
    store.append(&id, b"chunk-1|", 0, "op-1", "admin").unwrap();
    store.append(&id, b"chunk-2|", 1, "op-2", "admin").unwrap();
    store.append(&id, b"chunk-3", 2, "op-3", "admin").unwrap();

    let mut out = Vec::new();
    let n = store.export_to_writer(&id, &mut out).unwrap();
    assert_eq!(n, out.len() as u64);
    assert_eq!(out, b"chunk-1|chunk-2|chunk-3");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a04_initial_append_retry_returns_already_committed_before_stale() {
    let (store, root) = temp_store("a04");
    let id = CanonicalId::new(Kind::Mcp, b"init-retry").unwrap();
    let r1 = store.append(&id, b"hello", 0, "op-init-1", "admin").unwrap();
    assert_eq!(r1.confirmed_generation, 1);
    // Exact retry with expected_generation=0 must be ALREADY_COMMITTED, not STALE.
    assert_eq!(
        store.append(&id, b"hello", 0, "op-init-1", "admin"),
        Err(ClearError::AlreadyCommitted)
    );
    // Different op_id with expected_generation=0 must still be STALE.
    assert_eq!(
        store.append(&id, b"other", 0, "op-other", "admin"),
        Err(ClearError::Stale)
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a05_cumulative_expanded_bytes_tracked_accurately() {
    let (store, root) = temp_store("a05");
    let id = CanonicalId::new(Kind::Mcp, b"cum-exp").unwrap();
    store.append(&id, b"12345", 0, "op-1", "admin").unwrap();
    store.append(&id, b"6789012", 1, "op-2", "admin").unwrap();
    let st = store.status(&id).unwrap();
    assert_eq!(st.cumulative_expanded_bytes, 12);
    assert_eq!(store.export(&id).unwrap().len(), 12);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a07_unknown_commit_locks_target_until_recovery() {
    let (store, root) = temp_store("a07");
    let id = CanonicalId::new(Kind::Mcp, b"locked").unwrap();
    store.append(&id, b"safe", 0, "op-1", "admin").unwrap();
    store.mark_unknown_commit(&id);
    assert!(matches!(
        store.append(&id, b"more", 1, "op-2", "admin"),
        Err(ClearError::UnknownCommit(_))
    ));
    assert!(matches!(
        store.export(&id),
        Err(ClearError::UnknownCommit(_))
    ));
    // Recovery clears lock
    store.recover_intents().unwrap();
    assert_eq!(store.export(&id).unwrap(), b"safe");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn coalescing_scheduler_batches_multiple_destinations_and_reduces_syncs() {
    let (store, root) = temp_store("coalesce");
    let mut sched = CoalescingScheduler::new(CoalesceConfig::with_params(256 * 1024, 100));

    let ids: Vec<CanonicalId> = (0..4)
        .map(|i| CanonicalId::new(Kind::Mcp, format!("dest-{}", i).as_bytes()).unwrap())
        .collect();

    let mut expected_bytes: Vec<Vec<u8>> = vec![Vec::new(); 4];
    for round in 0..10u64 {
        for (idx, id) in ids.iter().enumerate() {
            let payload = format!("d{}-r{}-data|", idx, round).into_bytes();
            let ticket = sched
                .submit_async(
                    &store,
                    id,
                    &payload,
                    round,
                    &format!("op-{}-{}", idx, round),
                    "admin",
                )
                .unwrap();
            // Async ticket must NEVER claim durable before flush!
            assert!(!ticket.durable);
            assert_eq!(ticket.pending_generation, round + 1);
            expected_bytes[idx].extend_from_slice(&payload);
        }
    }
    assert_eq!(sched.pending_count(), 40);

    // Flush all 40 records across 4 destinations in a single batch
    let receipts = sched.flush(&store).unwrap();
    assert_eq!(receipts.len(), 40);
    assert_eq!(sched.pending_count(), 0);
    assert_eq!(sched.buffered_bytes(), 0);
    for (r, _lat) in &receipts {
        assert_eq!(r.durable, DURABLE_ACK_SUPPORTED);
    }

    // Sync calls for 40 ops across 4 destinations is far lower than 40 * 8 = 320
    assert!(
        sched.stats.sync_calls < 40,
        "expected coalesced syncs < 40, got {}",
        sched.stats.sync_calls
    );

    // Verify byte parity for every destination
    for (idx, id) in ids.iter().enumerate() {
        assert_eq!(store.export(id).unwrap(), expected_bytes[idx]);
        assert_eq!(store.status(id).unwrap().generation, 10);
    }

    let _ = fs::remove_dir_all(root);
}
