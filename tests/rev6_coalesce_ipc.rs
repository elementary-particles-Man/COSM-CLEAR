use cosm_clear::coalesce::{CoalesceConfig, CoalescingScheduler};
use cosm_clear::ipc::{self, IpcRequest};
use cosm_clear::*;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn temp_store(tag: &str) -> (ClearStore, PathBuf) {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("clear-rev6-{}-{}-{}", tag, std::process::id(), n));
    let _ = fs::remove_dir_all(&root);
    let store = ClearStore::init(&root, "admin", b"secret-admin", &[0x66u8; 32]).unwrap();
    (store, root)
}

#[test]
fn b02_pending_duplicate_returns_busy_not_already_committed() {
    let (store, root) = temp_store("b02");
    let mut sched = CoalescingScheduler::new(CoalesceConfig::with_params(1024 * 1024, 100));
    let id = CanonicalId::new(Kind::Mcp, b"dup").unwrap();

    let t = sched
        .submit_async(&store, &id, b"data", 0, "op-dup", "admin")
        .unwrap();
    assert!(!t.durable);
    // Duplicate while still Pending must return Busy (NOT AlreadyCommitted).
    assert_eq!(
        sched.submit_async(&store, &id, b"data", 0, "op-dup", "admin"),
        Err(ClearError::Busy)
    );
    // After flush commits it, exact retry returns AlreadyCommitted.
    let receipts = sched.flush(&store).unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        sched.submit_async(&store, &id, b"data", 0, "op-dup", "admin"),
        Err(ClearError::AlreadyCommitted)
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn b05_strictly_enforces_max_buffer_bytes_and_tracks_peak_concat() {
    let (store, root) = temp_store("b05");
    let mut sched = CoalescingScheduler::new(CoalesceConfig::with_params(512, 100));
    let id = CanonicalId::new(Kind::Mcp, b"cap").unwrap();

    // First small record fits (< 512B sealed)
    sched
        .submit_async(&store, &id, b"small-1", 0, "op-1", "admin")
        .unwrap();
    assert!(sched.buffered_bytes() <= 512);

    // Incompressible 1024B record must be rejected BEFORE buffering (> 512B sealed)
    let mut x = 0x1234_5678_9abc_def0u64;
    let uncomp: Vec<u8> = (0..1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x & 0xff) as u8
        })
        .collect();
    assert_eq!(
        sched.submit_async(&store, &id, &uncomp, 1, "op-big", "admin"),
        Err(ClearError::Capacity)
    );
    assert!(sched.buffered_bytes() <= 512);

    sched.flush(&store).unwrap();
    assert!(sched.stats.peak_concat_bytes > 0);
    assert!(sched.stats.peak_concat_bytes <= 512);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn b03_b04_post_intent_failure_quarantines_all_batch_targets() {
    let (store, root) = temp_store("b03b04");
    let mut sched = CoalescingScheduler::new(CoalesceConfig::with_params(1024 * 1024, 100));
    let id_a = CanonicalId::new(Kind::Mcp, b"batch-a").unwrap();
    let id_b = CanonicalId::new(Kind::Mcp, b"batch-b").unwrap();

    sched
        .submit_async(&store, &id_a, b"aaa", 0, "op-a1", "admin")
        .unwrap();
    sched
        .submit_async(&store, &id_b, b"bbb", 0, "op-b1", "admin")
        .unwrap();

    // Fault injection: pre-create id_b's intent file so no-replace publish fails
    // AFTER id_a's intent has already been published!
    let dir = id_b.intent_path(&root).parent().unwrap().to_path_buf();
    fs::create_dir_all(&dir).unwrap();
    fs::write(id_b.intent_path(&root), b"pre-existing-intent").unwrap();

    let err = sched.flush(&store);
    assert!(matches!(err, Err(ClearError::UnknownCommit(_))));
    // BOTH targets must be quarantined until recovery completes!
    assert!(matches!(store.export(&id_a), Err(ClearError::UnknownCommit(_))));
    assert!(matches!(store.export(&id_b), Err(ClearError::UnknownCommit(_))));
    // Unresolved ops must be retained (no silent drop).
    assert_eq!(sched.unresolved_ops().len(), 2);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn b07_flush_revalidates_base_state_and_preserves_queue_on_stale() {
    let (store, root) = temp_store("b07");
    let mut sched = CoalescingScheduler::new(CoalesceConfig::with_params(1024 * 1024, 100));
    let id = CanonicalId::new(Kind::Mcp, b"race").unwrap();
    store.append(&id, b"v1", 0, "op-1", "admin").unwrap();

    // Enqueue async op based on generation 1
    sched
        .submit_async(&store, &id, b"v2-async", 1, "op-2", "admin")
        .unwrap();
    // Simulate out-of-band committed update advancing generation to 2
    store.append(&id, b"v2-sync", 1, "op-sync", "admin").unwrap();

    // Flush must detect base state mismatch and refuse WITHOUT dropping queue
    assert_eq!(sched.flush(&store), Err(ClearError::Stale));
    assert_eq!(sched.pending_count(), 1);
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn b01_b06_product_uds_time_flush_and_multiclient_coalescing() {
    let dir = std::env::temp_dir().join(format!("clear-rev6-uds-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let store_path = dir.join("store");
    let admin_cred = dir.join("admin.cred");
    let wrap_hex = dir.join("wrap.hex");
    let rec_hex = dir.join("rec.hex");
    let rec_pkg = dir.join("rec.pkg");
    fs::write(&admin_cred, b"adm-pw\n").unwrap();
    fs::write(&wrap_hex, "33".repeat(32) + "\n").unwrap();
    fs::write(&rec_hex, "44".repeat(32) + "\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_clear");
    let st = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "init", "--admin-uid", "admin",
            "--credential-file", admin_cred.to_str().unwrap(),
            "--wrap-secret-file", wrap_hex.to_str().unwrap(),
            "--recovery-secret-file", rec_hex.to_str().unwrap(),
            "--recovery-package-out", rec_pkg.to_str().unwrap(),
            "--confirm-recovery-saved",
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let mut server = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "serve",
            "--wrap-secret-file", wrap_hex.to_str().unwrap(),
            "--coalesce-bytes", "1048576",
            "--coalesce-delay-ms", "100",
        ])
        .spawn()
        .unwrap();
    let sock = ipc::ipc_socket_path(&store_path);
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sock.exists());

    // B06: Send ONE async append and do NOT send any further requests.
    // Background timer thread MUST flush it after ~100 ms.
    let body = b"timer-flushed-payload";
    let req = IpcRequest {
        method: "append_async".into(),
        auth_uid: "admin".into(),
        auth_kind: "admin".into(),
        credential: "adm-pw".into(),
        kind: Some("mcp".into()),
        name: Some("timer-log".into()),
        expected_generation: Some(0),
        operation_id: Some("op-timer-1".into()),
        uid: None,
        new_credential: None,
        body_len: body.len(),
    };
    let (resp, _) = ipc::ipc_call(&store_path, &req, Some(body)).unwrap();
    assert!(resp.ok);
    assert_eq!(resp.result.unwrap()["durable"], serde_json::json!(false));

    // Wait for background timer flush (no new requests sent)
    std::thread::sleep(Duration::from_millis(250));

    // Verify via export that it is persisted and byte-exact
    let exp_req = IpcRequest {
        method: "export".into(),
        auth_uid: "admin".into(),
        auth_kind: "admin".into(),
        credential: "adm-pw".into(),
        kind: Some("mcp".into()),
        name: Some("timer-log".into()),
        expected_generation: None,
        operation_id: None,
        uid: None,
        new_credential: None,
        body_len: 0,
    };
    let (exp_resp, exp_body) = ipc::ipc_call(&store_path, &exp_req, None).unwrap();
    assert!(exp_resp.ok);
    assert_eq!(exp_body.unwrap(), body);

    // Multi-client concurrent async appends across 4 destinations
    let mut handles = Vec::new();
    for c in 0..4usize {
        let sp = store_path.clone();
        handles.push(std::thread::spawn(move || {
            let name = format!("mc-{}", c);
            for i in 0..10u64 {
                let payload = format!("c{}-i{}|", c, i).into_bytes();
                let r = IpcRequest {
                    method: "append_async".into(),
                    auth_uid: "admin".into(),
                    auth_kind: "admin".into(),
                    credential: "adm-pw".into(),
                    kind: Some("mcp".into()),
                    name: Some(name.clone()),
                    expected_generation: Some(i),
                    operation_id: Some(format!("mc-{}-{}", c, i)),
                    uid: None,
                    new_credential: None,
                    body_len: payload.len(),
                };
                let (res, _) = ipc::ipc_call(&sp, &r, Some(&payload)).unwrap();
                assert!(res.ok, "client {} op {} failed: {:?}", c, i, res);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Explicit flush
    let flush_req = IpcRequest {
        method: "flush".into(),
        auth_uid: "admin".into(),
        auth_kind: "admin".into(),
        credential: "adm-pw".into(),
        kind: None,
        name: None,
        expected_generation: None,
        operation_id: None,
        uid: None,
        new_credential: None,
        body_len: 0,
    };
    let (fresp, _) = ipc::ipc_call(&store_path, &flush_req, None).unwrap();
    assert!(fresp.ok);

    // Verify all 4 destinations have exact original bytes
    for c in 0..4usize {
        let expected: Vec<u8> = (0..10)
            .flat_map(|i| format!("c{}-i{}|", c, i).into_bytes())
            .collect();
        let er = IpcRequest {
            method: "export".into(),
            auth_uid: "admin".into(),
            auth_kind: "admin".into(),
            credential: "adm-pw".into(),
            kind: Some("mcp".into()),
            name: Some(format!("mc-{}", c)),
            expected_generation: None,
            operation_id: None,
            uid: None,
            new_credential: None,
            body_len: 0,
        };
        let (r, b) = ipc::ipc_call(&store_path, &er, None).unwrap();
        assert!(r.ok);
        assert_eq!(b.unwrap(), expected);
    }

    let _ = server.kill();
    let _ = server.wait();
    let _ = fs::remove_dir_all(dir);
}
