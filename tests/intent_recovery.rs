use cosm_clear::*;
use std::fs;

fn init_store() -> (ClearStore, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "clear-intent-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = ClearStore::init(&root, "admin", b"secret", &[0u8; 32]).unwrap();
    (store, root)
}

#[test]
fn intent_recovery_forward_commits() {
    let (store, root) = init_store();
    let id = CanonicalId::new(Kind::Mcp, b"caller").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();

    // Simulate a crash after intent publication: create temp log/state
    // for generation 2 and a valid intent envelope.
    let dir = root.join("logs/mcp");
    let envelope = encrypt_envelope(
        &store.master_for_test(),
        &store.instance,
        2,
        Purpose::Log,
        &id.bytes(),
        b"v1v2",
        true,
    )
    .unwrap();
    fs::write(dir.join(".tmp-log-2"), &envelope).unwrap();
    let state = LogState {
        kind: "mcp".into(),
        name: "caller".into(),
        generation: 2,
        state: "NORMAL".into(),
        ciphertext_sha256: hex_encode(&sha256(&envelope)),
        last_operation_id: "op-2".into(),
        last_subject: "admin".into(),
        last_kind: "append".into(),
        last_result: "committed".into(),
    };
    let state_json = serde_json::to_string(&state).unwrap();
    let state_env = encrypt_envelope(
        &store.master_for_test(),
        &store.instance,
        2,
        Purpose::State,
        &id.bytes(),
        state_json.as_bytes(),
        false,
    )
    .unwrap();
    fs::write(dir.join(".tmp-state-2"), &state_env).unwrap();
    let intent_json = serde_json::json!({"kind":"append","operation_id":"op-2","new_generation":2});
    let intent_env = encrypt_envelope(
        &store.master_for_test(),
        &store.instance,
        1,
        Purpose::Intent,
        &id.bytes(),
        serde_json::to_string(&intent_json).unwrap().as_bytes(),
        false,
    )
    .unwrap();
    fs::write(dir.join("id-63616c6c6572.intent.AES"), &intent_env).unwrap();

    let recovered = store.recover_intents();
    assert_eq!(recovered.len(), 1);
    assert_eq!(store.export(&id).unwrap(), b"v1v2");
    assert_eq!(store.status(&id).unwrap().generation, 2);
}
