use cosm_clear::*;
use std::fs;
use std::path::PathBuf;

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn init_store() -> (ClearStore, PathBuf) {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!(
        "clear-intent-{}-{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&root);
    let store = ClearStore::init(&root, "admin", b"secret", &[0x11u8; 32]).unwrap();
    (store, root)
}

struct PreparedTransition {
    new_log_env: Vec<u8>,
    new_state_env: Vec<u8>,
    intent: IntentRecord,
    intent_env: Vec<u8>,
}

fn prepare_append_transition(
    store: &ClearStore,
    id: &CanonicalId,
    new_gen: u64,
    new_plain: &[u8],
    op_id: &str,
) -> PreparedTransition {
    let old_log_exists = id.log_path(&store.root).exists();
    let old_state_exists = id.state_path(&store.root).exists();
    let old_log_sha = sha256_file(&id.log_path(&store.root)).unwrap();
    let old_state_sha = sha256_file(&id.state_path(&store.root)).unwrap();

    let new_log_env = store
        .with_key_scope(|master| {
            encrypt_envelope(
                master,
                &store.instance,
                new_gen,
                Purpose::Log,
                &id.bytes(),
                new_plain,
                true,
            )
        })
        .unwrap()
        .unwrap();
    let new_log_sha = hex_encode(&sha256(&new_log_env));
    let new_state = LogState {
        kind: id.kind.as_str().into(),
        name: String::from_utf8_lossy(&id.name).into_owned(),
        generation: new_gen,
        state: "NORMAL".into(),
        ciphertext_sha256: new_log_sha.clone(),
        last_operation_id: op_id.into(),
        last_subject: "admin".into(),
        last_kind: "append".into(),
        last_result: "committed".into(),
        last_expected_generation: new_gen - 1,
        last_added_bytes: Some(new_plain.len() as u64),
        format_version: 2,
        committed_offset: 0,
        tail_chain: String::new(),
        cumulative_expanded_bytes: 0,
    };
    let new_state_env = store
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
    let new_state_sha = hex_encode(&sha256(&new_state_env));

    let intent = IntentRecord {
        kind: "append".into(),
        operation_id: op_id.into(),
        subject: "admin".into(),
        old_generation: new_gen - 1,
        new_generation: new_gen,
        old_log_exists,
        old_state_exists,
        old_log_sha256: old_log_sha,
        old_state_sha256: old_state_sha,
        new_log_exists: true,
        new_state_exists: true,
        new_log_sha256: Some(new_log_sha),
        new_state_sha256: Some(new_state_sha),
        old_offset: 0,
        new_offset: 0,
        old_tail_chain: None,
        new_tail_chain: None,
        new_record_sha256: None,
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
    PreparedTransition {
        new_log_env,
        new_state_env,
        intent,
        intent_env,
    }
}

#[test]
fn recovery_old_old_forward_commits() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();
    let tr = prepare_append_transition(&store, &id, 2, b"v1v2", "op-2");
    fs::write(id.tmp_log_path(&root, 2), &tr.new_log_env).unwrap();
    fs::write(id.tmp_state_path(&root, 2), &tr.new_state_env).unwrap();
    fs::write(id.intent_path(&root), &tr.intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.committed.len(), 1);
    assert!(rep.quarantined.is_empty());
    assert!(!id.intent_path(&root).exists());
    assert_eq!(store.export(&id).unwrap(), b"v1v2");
    assert_eq!(store.status(&id).unwrap().generation, 2);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_new_old_forward_commits_even_without_tmp_log() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();
    let tr = prepare_append_transition(&store, &id, 2, b"v1v2", "op-2");
    // Log already replaced, tmp log already gone, state still old
    fs::write(id.log_path(&root), &tr.new_log_env).unwrap();
    fs::write(id.tmp_state_path(&root, 2), &tr.new_state_env).unwrap();
    fs::write(id.intent_path(&root), &tr.intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.committed.len(), 1);
    assert!(rep.quarantined.is_empty());
    assert!(!id.intent_path(&root).exists());
    assert_eq!(store.export(&id).unwrap(), b"v1v2");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_new_new_removes_intent_without_temp_files() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();
    let tr = prepare_append_transition(&store, &id, 2, b"v1v2", "op-2");
    // Both log and state replaced, all temp files removed
    fs::write(id.log_path(&root), &tr.new_log_env).unwrap();
    fs::write(id.state_path(&root), &tr.new_state_env).unwrap();
    fs::write(id.intent_path(&root), &tr.intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.committed.len(), 1);
    assert!(rep.quarantined.is_empty());
    assert!(!id.intent_path(&root).exists());
    assert_eq!(store.export(&id).unwrap(), b"v1v2");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_old_new_quarantines_and_isolates() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
    let other = CanonicalId::new(Kind::Mcp, b"healthy").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();
    store.append(&other, b"ok", 0, "op-h", "admin").unwrap();
    let tr = prepare_append_transition(&store, &id, 2, b"v1v2", "op-2");
    // State replaced ahead of log (forbidden old/new)
    fs::write(id.state_path(&root), &tr.new_state_env).unwrap();
    fs::write(id.intent_path(&root), &tr.intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.quarantined.len(), 1);
    assert_eq!(store.verify(&id), Err(ClearError::Quarantined));
    assert_eq!(store.export(&other).unwrap(), b"ok");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_mismatch_quarantines() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();
    let tr = prepare_append_transition(&store, &id, 2, b"v1v2", "op-2");
    // Corrupt current log to match neither old nor new
    fs::write(id.log_path(&root), b"garbage-bytes").unwrap();
    fs::write(id.intent_path(&root), &tr.intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.quarantined.len(), 1);
    assert_eq!(store.status(&id), Err(ClearError::Quarantined));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_old_old_missing_required_tmp_quarantines() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();
    let tr = prepare_append_transition(&store, &id, 2, b"v1v2", "op-2");
    // Only write tmp_state, omit required tmp_log
    fs::write(id.tmp_state_path(&root, 2), &tr.new_state_env).unwrap();
    fs::write(id.intent_path(&root), &tr.intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.quarantined.len(), 1);
    assert_eq!(store.verify(&id), Err(ClearError::Quarantined));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_old_old_corrupt_tmp_quarantines() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();
    let tr = prepare_append_transition(&store, &id, 2, b"v1v2", "op-2");
    let mut bad = tr.new_log_env.clone();
    bad[0] ^= 0xff;
    fs::write(id.tmp_log_path(&root, 2), &bad).unwrap();
    fs::write(id.tmp_state_path(&root, 2), &tr.new_state_env).unwrap();
    fs::write(id.intent_path(&root), &tr.intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.quarantined.len(), 1);
    assert_eq!(store.verify(&id), Err(ClearError::Quarantined));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_empty_to_empty_refresh_updates_state_only() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Process, b"emptylog").unwrap();
    store.append(&id, b"x", 0, "op-1", "admin").unwrap();
    store.refresh(&id, 1, "op-2", "admin").unwrap();
    assert_eq!(fs::metadata(id.log_path(&root)).unwrap().len(), 0);

    let empty_sha = hex_encode(&sha256(&[]));
    let old_state_sha = sha256_file(&id.state_path(&root)).unwrap();
    let new_state = LogState {
        kind: "process".into(),
        name: "emptylog".into(),
        generation: 3,
        state: "EMPTY".into(),
        ciphertext_sha256: empty_sha.clone(),
        last_operation_id: "op-3".into(),
        last_subject: "admin".into(),
        last_kind: "refresh".into(),
        last_result: "committed".into(),
        last_expected_generation: 2,
        last_added_bytes: None,
        format_version: 3,
        committed_offset: 0,
        tail_chain: hex_encode(&record_v3::ZERO_CHAIN),
        cumulative_expanded_bytes: 0,
    };
    let new_state_env = store
        .with_key_scope(|master| {
            encrypt_envelope(
                master,
                &store.instance,
                3,
                Purpose::State,
                &id.bytes(),
                &serde_json::to_vec(&new_state).unwrap(),
                false,
            )
        })
        .unwrap()
        .unwrap();
    let new_state_sha = hex_encode(&sha256(&new_state_env));
    let intent = IntentRecord {
        kind: "refresh".into(),
        operation_id: "op-3".into(),
        subject: "admin".into(),
        old_generation: 2,
        new_generation: 3,
        old_log_exists: true,
        old_state_exists: true,
        old_log_sha256: Some(empty_sha.clone()),
        old_state_sha256: old_state_sha,
        new_log_exists: true,
        new_state_exists: true,
        new_log_sha256: Some(empty_sha),
        new_state_sha256: Some(new_state_sha),
        old_offset: 0,
        new_offset: 0,
        old_tail_chain: None,
        new_tail_chain: None,
        new_record_sha256: None,
    };
    let intent_env = store
        .with_key_scope(|master| {
            encrypt_envelope(
                master,
                &store.instance,
                3,
                Purpose::Intent,
                &id.bytes(),
                &serde_json::to_vec(&intent).unwrap(),
                false,
            )
        })
        .unwrap()
        .unwrap();
    // Log matches BOTH old and new (0 bytes); state is old; no tmp_log needed
    fs::write(id.tmp_state_path(&root, 3), &new_state_env).unwrap();
    fs::write(id.intent_path(&root), &intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.committed.len(), 1);
    assert!(rep.quarantined.is_empty());
    assert_eq!(store.status(&id).unwrap().generation, 3);
    assert_eq!(store.status(&id).unwrap().state, "EMPTY");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_new_log_create_from_absent() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"brandnew").unwrap();
    let tr = prepare_append_transition(&store, &id, 1, b"first", "op-1");
    assert!(!tr.intent.old_log_exists && !tr.intent.old_state_exists);
    fs::write(id.tmp_log_path(&root, 1), &tr.new_log_env).unwrap();
    fs::write(id.tmp_state_path(&root, 1), &tr.new_state_env).unwrap();
    fs::write(id.intent_path(&root), &tr.intent_env).unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.committed.len(), 1);
    assert_eq!(store.export(&id).unwrap(), b"first");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_bad_intent_auth_quarantines() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"badintent").unwrap();
    fs::write(id.intent_path(&root), b"not-a-valid-envelope").unwrap();

    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.quarantined.len(), 1);
    assert_eq!(store.verify(&id), Err(ClearError::Quarantined));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recovery_cleans_orphan_temps_without_intent() {
    let (store, root) = init_store();
    let orphan = root.join("logs/mcp/.tmp-deadbeef-log-99");
    fs::write(&orphan, b"leftover").unwrap();
    let rep = store.recover_intents().unwrap();
    assert_eq!(rep.cleaned_temps.len(), 1);
    assert!(!orphan.exists());
    let _ = fs::remove_dir_all(root);
}
