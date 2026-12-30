use cosm_clear::*;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn temp_store(tag: &str) -> (ClearStore, PathBuf) {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("clear-rev4-{}-{}-{}", tag, std::process::id(), n));
    let _ = fs::remove_dir_all(&root);
    let store = ClearStore::init(&root, "admin", b"secret-admin", &[0x99u8; 32]).unwrap();
    (store, root)
}

#[test]
fn rev4_append_preserves_committed_prefix_bytes_verbatim() {
    let (store, root) = temp_store("prefix");
    let id = CanonicalId::new(Kind::Mcp, b"appendonly").unwrap();

    store.append(&id, b"first-record", 0, "op-1", "admin").unwrap();
    let log_path = id.log_path(&root);
    let prefix1 = fs::read(&log_path).unwrap();
    assert!(prefix1.starts_with(record_v3::MAGIC_V3));

    store.append(&id, b"second-record", 1, "op-2", "admin").unwrap();
    let after2 = fs::read(&log_path).unwrap();
    assert!(after2.len() > prefix1.len());
    assert_eq!(&after2[..prefix1.len()], prefix1.as_slice(), "prefix1 mutated!");

    store.append(&id, b"-third", 2, "op-3", "admin").unwrap();
    let after3 = fs::read(&log_path).unwrap();
    assert_eq!(&after3[..after2.len()], after2.as_slice(), "prefix2 mutated!");

    assert_eq!(store.export(&id).unwrap(), b"first-recordsecond-record-third");
    store.verify(&id).unwrap();

    let st = store.status(&id).unwrap();
    assert_eq!(st.format_version, 3);
    assert_eq!(st.committed_offset, after3.len() as u64);
    assert_eq!(st.generation, 3);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn rev4_rejects_unknown_suffix_tamper_and_cross_log_reuse() {
    let (store, root) = temp_store("tamper");
    let id = CanonicalId::new(Kind::Mcp, b"chain").unwrap();
    store.append(&id, b"aaa", 0, "op-1", "admin").unwrap();
    store.append(&id, b"bbb", 1, "op-2", "admin").unwrap();
    let log_path = id.log_path(&root);
    let original = fs::read(&log_path).unwrap();

    // 1. Unknown suffix without intent must NOT be silently truncated
    {
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(b"unknown-suffix").unwrap();
    }
    assert_eq!(store.verify(&id), Err(ClearError::Integrity));
    assert_eq!(store.append(&id, b"ccc", 2, "op-3", "admin"), Err(ClearError::Integrity));
    assert!(fs::read(&log_path).unwrap().ends_with(b"unknown-suffix"));

    // 2. Restore original, flip a byte in record 1 -> detected by verify/export
    fs::write(&log_path, &original).unwrap();
    let mut bad = original.clone();
    bad[10] ^= 0xff;
    fs::write(&log_path, &bad).unwrap();
    assert!(matches!(
        store.verify(&id),
        Err(ClearError::Integrity | ClearError::InvalidEnvelope)
    ));
    assert!(matches!(
        store.export(&id),
        Err(ClearError::Integrity | ClearError::InvalidEnvelope)
    ));

    // 3. Cross-log record reuse rejected
    let other = CanonicalId::new(Kind::Mcp, b"other").unwrap();
    let (rec_other, _) = store
        .with_key_scope(|master| {
            record_v3::seal_record_v3(
                master,
                &store.instance,
                1,
                &other.bytes(),
                &record_v3::ZERO_CHAIN,
                b"x",
            )
        })
        .unwrap()
        .unwrap();
    assert!(store
        .with_key_scope(|master| {
            record_v3::open_record_v3(
                master,
                &rec_other,
                &store.instance,
                &id.bytes(),
                &record_v3::ZERO_CHAIN,
                true,
            )
        })
        .unwrap()
        .is_err());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn rev4_legacy_clear002_preserved_and_mixing_forbidden() {
    let (store, root) = temp_store("legacy");
    let id = CanonicalId::new(Kind::Process, b"legacy-v2").unwrap();
    let dir = id.log_path(&root).parent().unwrap().to_path_buf();
    fs::create_dir_all(&dir).unwrap();

    // Synthesize a valid legacy CLEAR002 log + state
    let v2_env = store
        .with_key_scope(|master| {
            encrypt_envelope(
                master,
                &store.instance,
                1,
                Purpose::Log,
                &id.bytes(),
                b"legacy-payload",
                true,
            )
        })
        .unwrap()
        .unwrap();
    fs::write(id.log_path(&root), &v2_env).unwrap();
    let v2_state = LogState {
        kind: "process".into(),
        name: "legacy-v2".into(),
        generation: 1,
        state: "NORMAL".into(),
        ciphertext_sha256: hex_encode(&sha256(&v2_env)),
        last_operation_id: "op-v2".into(),
        last_subject: "admin".into(),
        last_kind: "append".into(),
        last_result: "committed".into(),
        last_expected_generation: 0,
        last_added_bytes: Some(14),
        format_version: 2,
        committed_offset: 0,
        tail_chain: String::new(),
        cumulative_expanded_bytes: 0,
    };
    let state_env = store
        .with_key_scope(|master| {
            encrypt_envelope(
                master,
                &store.instance,
                1,
                Purpose::State,
                &id.bytes(),
                &serde_json::to_vec(&v2_state).unwrap(),
                false,
            )
        })
        .unwrap()
        .unwrap();
    fs::write(id.state_path(&root), &state_env).unwrap();

    // Legacy read works
    assert_eq!(store.export(&id).unwrap(), b"legacy-payload");
    store.verify(&id).unwrap();

    // Mixing CLEAR003 append into CLEAR002 log is forbidden
    assert_eq!(
        store.append(&id, b"new", 1, "op-mix", "admin"),
        Err(ClearError::InvalidState)
    );
    // Legacy file untouched
    assert_eq!(fs::read(id.log_path(&root)).unwrap(), v2_env);

    let _ = fs::remove_dir_all(root);
}

fn setup_v3_intent(
    store: &ClearStore,
    id: &CanonicalId,
    old_offset: u64,
    prev_chain: [u8; 32],
    new_gen: u64,
    new_payload: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>, IntentRecord) {
    let old_state_sha = sha256_file(&id.state_path(&store.root)).unwrap();
    let (rec_bytes, new_chain) = store
        .with_key_scope(|master| {
            record_v3::seal_record_v3(
                master,
                &store.instance,
                new_gen,
                &id.bytes(),
                &prev_chain,
                new_payload,
            )
        })
        .unwrap()
        .unwrap();
    let new_offset = old_offset + rec_bytes.len() as u64;
    let new_state = LogState {
        kind: id.kind.as_str().into(),
        name: String::from_utf8_lossy(&id.name).into_owned(),
        generation: new_gen,
        state: "NORMAL".into(),
        ciphertext_sha256: String::new(),
        last_operation_id: format!("op-{}", new_gen),
        last_subject: "admin".into(),
        last_kind: "append".into(),
        last_result: "committed".into(),
        last_expected_generation: new_gen - 1,
        last_added_bytes: Some(new_payload.len() as u64),
        format_version: 3,
        committed_offset: new_offset,
        tail_chain: hex_encode(&new_chain),
        cumulative_expanded_bytes: new_payload.len() as u64,
    };
    let state_env = store
        .with_key_scope(|master| {
            encrypt_envelope(
                master,
                &store.instance,
                new_gen,
                Purpose::State,
                &id.bytes(),
                &serde_json::to_vec(&new_state).unwrap(),
                false,
            )
        })
        .unwrap()
        .unwrap();
    let intent = IntentRecord {
        kind: "append_v3".into(),
        operation_id: format!("op-{}", new_gen),
        subject: "admin".into(),
        old_generation: new_gen - 1,
        new_generation: new_gen,
        old_log_exists: true,
        old_state_exists: true,
        old_log_sha256: None,
        old_state_sha256: old_state_sha,
        new_log_exists: true,
        new_state_exists: true,
        new_log_sha256: None,
        new_state_sha256: Some(hex_encode(&sha256(&state_env))),
        old_offset,
        new_offset,
        old_tail_chain: Some(hex_encode(&prev_chain)),
        new_tail_chain: Some(hex_encode(&new_chain)),
        new_record_sha256: Some(hex_encode(&sha256(&rec_bytes))),
    };
    let intent_env = store
        .with_key_scope(|master| {
            encrypt_envelope(
                master,
                &store.instance,
                new_gen,
                Purpose::Intent,
                &id.bytes(),
                &serde_json::to_vec(&intent).unwrap(),
                false,
            )
        })
        .unwrap()
        .unwrap();
    (rec_bytes, state_env, intent_env, intent)
}

#[test]
fn rev4_recovery_partial_matching_suffix_rolls_back_and_commits() {
    let (store, root) = temp_store("partial-ok");
    let id = CanonicalId::new(Kind::Mcp, b"partial-ok").unwrap();
    store.append(&id, b"prefix!", 0, "op-1", "admin").unwrap();
    let st1 = store.status(&id).unwrap();
    let prefix = fs::read(id.log_path(&root)).unwrap();
    let mut prev_chain = [0u8; 32];
    prev_chain.copy_from_slice(&hex_decode(&st1.tail_chain).unwrap());

    let (rec2, state2, intent2, _) = setup_v3_intent(&store, &id, st1.committed_offset, prev_chain, 2, b"part2-data");
    // Simulate crash mid-append: half of rec2 written
    {
        let mut f = OpenOptions::new().append(true).open(id.log_path(&root)).unwrap();
        f.write_all(&rec2[..rec2.len() / 2]).unwrap();
    }
    fs::write(id.tmp_rec_path(&root, 2), &rec2).unwrap();
    fs::write(id.tmp_state_path(&root, 2), &state2).unwrap();
    fs::write(id.intent_path(&root), &intent2).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.committed.len(), 1);
    assert!(rep.quarantined.is_empty());
    let after = fs::read(id.log_path(&root)).unwrap();
    assert_eq!(&after[..prefix.len()], prefix.as_slice());
    assert_eq!(store.export(&id).unwrap(), b"prefix!part2-data");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn rev4_recovery_partial_mismatch_suffix_quarantines() {
    let (store, root) = temp_store("partial-bad");
    let id = CanonicalId::new(Kind::Mcp, b"partial-bad").unwrap();
    store.append(&id, b"prefix!", 0, "op-1", "admin").unwrap();
    let st1 = store.status(&id).unwrap();
    let mut prev_chain = [0u8; 32];
    prev_chain.copy_from_slice(&hex_decode(&st1.tail_chain).unwrap());

    let (rec2, state2, intent2, _) = setup_v3_intent(&store, &id, st1.committed_offset, prev_chain, 2, b"part2-data");
    {
        let mut f = OpenOptions::new().append(true).open(id.log_path(&root)).unwrap();
        f.write_all(b"CORRUPT-PART").unwrap();
    }
    fs::write(id.tmp_rec_path(&root, 2), &rec2).unwrap();
    fs::write(id.tmp_state_path(&root, 2), &state2).unwrap();
    fs::write(id.intent_path(&root), &intent2).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.quarantined.len(), 1);
    assert_eq!(store.verify(&id), Err(ClearError::Quarantined));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn rev4_recovery_truncated_prefix_quarantines() {
    let (store, root) = temp_store("trunc");
    let id = CanonicalId::new(Kind::Mcp, b"trunc").unwrap();
    store.append(&id, b"prefix-long-data", 0, "op-1", "admin").unwrap();
    let st1 = store.status(&id).unwrap();
    let mut prev_chain = [0u8; 32];
    prev_chain.copy_from_slice(&hex_decode(&st1.tail_chain).unwrap());

    let (rec2, state2, intent2, _) = setup_v3_intent(&store, &id, st1.committed_offset, prev_chain, 2, b"next");
    // Truncate committed prefix below old_offset
    let f = OpenOptions::new().write(true).open(id.log_path(&root)).unwrap();
    f.set_len(st1.committed_offset - 5).unwrap();
    fs::write(id.tmp_rec_path(&root, 2), &rec2).unwrap();
    fs::write(id.tmp_state_path(&root, 2), &state2).unwrap();
    fs::write(id.intent_path(&root), &intent2).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.quarantined.len(), 1);
    assert_eq!(store.verify(&id), Err(ClearError::Quarantined));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn rev4_refresh_zeroizes_and_allows_fresh_v3_append() {
    let (store, root) = temp_store("refresh");
    let id = CanonicalId::new(Kind::Process, b"rlog").unwrap();
    store.append(&id, b"before", 0, "op-1", "admin").unwrap();
    store.refresh(&id, 1, "op-2", "admin").unwrap();
    assert_eq!(fs::metadata(id.log_path(&root)).unwrap().len(), 0);
    assert_eq!(store.export(&id).unwrap(), Vec::<u8>::new());
    store.append(&id, b"after", 2, "op-3", "admin").unwrap();
    assert_eq!(store.export(&id).unwrap(), b"after");
    let _ = fs::remove_dir_all(root);
}
