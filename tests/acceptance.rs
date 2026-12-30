use cosm_clear::ipc::{self, IpcRequest, MAX_CONCURRENT_CONNECTIONS, MAX_HEADER_BYTES};
use cosm_clear::*;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), n));
    let _ = fs::remove_dir_all(&p);
    p
}

#[test]
fn arbitrary_binary_all_bytes_roundtrip() {
    let root = temp_dir("clear-bin");
    let store = ClearStore::init(&root, "admin", b"pw", &[0x22u8; 32]).unwrap();
    let id = CanonicalId::new(Kind::Mcp, b"binlog").unwrap();
    let mut payload: Vec<u8> = (0u8..=255).collect();
    payload.extend_from_slice(&[0u8; 4096]);
    payload.extend_from_slice(&[0xffu8; 4096]);
    store.append(&id, &payload, 0, "op-1", "admin").unwrap();
    assert_eq!(store.export(&id).unwrap(), payload);
    store.append(&id, b"\x00\x01\x02", 1, "op-2", "admin").unwrap();
    payload.extend_from_slice(b"\x00\x01\x02");
    assert_eq!(store.export(&id).unwrap(), payload);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn standard_zstd_bidirectional_interop() {
    if Command::new("zstd").arg("--version").output().is_err() {
        eprintln!("zstd CLI not installed; skipping interop test");
        return;
    }
    let root = temp_dir("clear-zstd");
    fs::create_dir_all(&root).unwrap();
    let sample = b"COSM-CLEAR bidirectional standard Zstd interoperability payload! ".repeat(200);

    // 1. ruzstd compress -> standard zstd -d decompress
    let env = encrypt_envelope(&[0x33u8; 32], &[0x44u8; 16], 1, Purpose::Log, b"t", &sample, true).unwrap();
    let (zstd_frame, info) = decrypt_envelope(&[0x33u8; 32], &env, Purpose::Log).unwrap();
    let mut child = Command::new("zstd")
        .arg("-d")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(&zstd_frame).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "zstd -d failed");
    assert_eq!(out.stdout, sample);
    assert_eq!(info.expanded_len, sample.len() as u64);

    // 2. standard zstd compress -> cosm_clear::decompress
    let mut comp = Command::new("zstd")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    comp.stdin.as_mut().unwrap().write_all(&sample).unwrap();
    let comp_out = comp.wait_with_output().unwrap();
    assert!(comp_out.status.success(), "zstd compress failed");
    let decoded = decompress(&comp_out.stdout, sample.len() as u64).unwrap();
    assert_eq!(decoded, sample);

    // 3. Trailing garbage rejected (single-frame rule)
    let mut trailing = comp_out.stdout.clone();
    trailing.push(0x00);
    assert!(decompress(&trailing, sample.len() as u64).is_err());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn namespace_independence_and_aba_rejection() {
    let root = temp_dir("clear-ns");
    let store = ClearStore::init(&root, "admin", b"pw", &[0x55u8; 32]).unwrap();
    let mcp = CanonicalId::new(Kind::Mcp, b"same-name").unwrap();
    let proc_id = CanonicalId::new(Kind::Process, b"same-name").unwrap();

    store.append(&mcp, b"mcp-data", 0, "op-1", "admin").unwrap();
    store.append(&proc_id, b"proc-data", 0, "op-1", "admin").unwrap();
    assert_eq!(store.export(&mcp).unwrap(), b"mcp-data");
    assert_eq!(store.export(&proc_id).unwrap(), b"proc-data");

    // A04: exact initial append retry returns ALREADY_COMMITTED before STALE
    assert_eq!(
        store.append(&mcp, b"mcp-data", 0, "op-1", "admin"),
        Err(ClearError::AlreadyCommitted)
    );
    assert_eq!(
        store.append(&mcp, b"x", 1, "op-2", "admin").unwrap().confirmed_generation,
        2
    );
    // Repeat op-2 with matching expected_generation=1 -> ALREADY_COMMITTED
    assert_eq!(
        store.append(&mcp, b"x", 1, "op-2", "admin"),
        Err(ClearError::AlreadyCommitted)
    );
    // A->B->A: old generation 1 with different op_id -> STALE
    assert_eq!(
        store.append(&mcp, b"y", 1, "op-3", "admin"),
        Err(ClearError::Stale)
    );
    // Older receipt no longer retained -> UNKNOWN
    assert_eq!(store.receipt(&mcp, "op-1"), Err(ClearError::Unknown));
    assert_eq!(store.receipt(&mcp, "op-2").unwrap().confirmed_generation, 2);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn init_staging_and_recover_contract() {
    let root = temp_dir("clear-initrec");
    let wrap1 = [0xaa; 32];
    let wrap2 = [0xbb; 32];
    let rec_secret = [0xcc; 32];

    // 1. Unconfirmed init keeps store unpublished
    let err = ClearStore::init_with_secrets(&root, "admin", b"admin-pw", &wrap1, &rec_secret, false);
    assert!(err.is_err());
    assert!(!root.exists());

    // 2. Confirmed init on fresh path
    let root2 = temp_dir("clear-initrec-ok");
    let (store, pkg_bytes) =
        ClearStore::init_with_secrets(&root2, "admin", b"admin-pw", &wrap1, &rec_secret, true)
            .unwrap();
    let id = CanonicalId::new(Kind::Mcp, b"log1").unwrap();
    store.append(&id, b"keep-me", 0, "op-1", "admin").unwrap();
    drop(store);

    // 3. Re-init on existing store must fail
    assert!(ClearStore::init_with_secrets(&root2, "admin", b"admin-pw", &wrap1, &rec_secret, true).is_err());

    // 4. Wrong admin credential must fail recover
    assert_eq!(
        ClearStore::recover_master_wrap(&root2, &rec_secret, &pkg_bytes, "admin", b"wrong", &wrap2),
        Err(ClearError::AuthFailed)
    );

    // 5. Valid recover re-wraps master.wrap without touching data
    let inst = ClearStore::recover_master_wrap(
        &root2,
        &rec_secret,
        &pkg_bytes,
        "admin",
        b"admin-pw",
        &wrap2,
    )
    .unwrap();
    assert_eq!(inst.len(), 16);

    // Old wrap secret no longer opens; new wrap secret opens with data intact
    assert!(ClearStore::open(&root2, &wrap1).is_err());
    let reopened = ClearStore::open(&root2, &wrap2).unwrap();
    assert_eq!(reopened.export(&id).unwrap(), b"keep-me");

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(root2);
}

#[cfg(unix)]
#[test]
fn unix_ipc_and_cli_e2e_auth_and_limits() {
    let dir = temp_dir("clear-e2e");
    fs::create_dir_all(&dir).unwrap();
    let store_path = dir.join("store");
    let admin_cred_file = dir.join("admin.cred");
    let svc_cred_file = dir.join("svc.cred");
    let wrap_file = dir.join("wrap.hex");
    let rec_file = dir.join("rec.hex");
    let pkg_file = dir.join("recovery.pkg");
    let input_file = dir.join("in.bin");

    fs::write(&admin_cred_file, b"admin-secret-123\n").unwrap();
    fs::write(&svc_cred_file, b"svc-secret-456\n").unwrap();
    fs::write(&wrap_file, hex_encode(&[0x77u8; 32])).unwrap();
    fs::write(&rec_file, hex_encode(&[0x88u8; 32])).unwrap();
    fs::write(&input_file, b"payload-via-ipc").unwrap();

    let bin = env!("CARGO_BIN_EXE_clear");

    // init via CLI (no env vars)
    let init_out = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "init",
            "--admin-uid", "admin1",
            "--credential-file", admin_cred_file.to_str().unwrap(),
            "--wrap-secret-file", wrap_file.to_str().unwrap(),
            "--recovery-secret-file", rec_file.to_str().unwrap(),
            "--recovery-package-out", pkg_file.to_str().unwrap(),
            "--confirm-recovery-saved",
        ])
        .output()
        .unwrap();
    assert!(init_out.status.success(), "init failed: {:?}", String::from_utf8_lossy(&init_out.stderr));

    // Start daemon (serve) with ONLY wrap-secret-file
    let mut server = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "serve",
            "--wrap-secret-file", wrap_file.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();

    let sock = ipc::ipc_socket_path(&store_path);
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(sock.exists(), "IPC socket not created");

    // Second server on same store must fail with BUSY (flock)
    let dup = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "serve",
            "--wrap-secret-file", wrap_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(dup.status.code(), Some(10));

    // Admin adds service credential via IPC (NO recovery secret needed!)
    let add_svc = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "services", "add",
            "--auth-uid", "admin1",
            "--auth-kind", "admin",
            "--credential-file", admin_cred_file.to_str().unwrap(),
            "--uid", "svc1",
            "--new-credential-file", svc_cred_file.to_str().unwrap(),
            "--expected-generation", "1",
            "--operation-id", "op-add-svc",
        ])
        .output()
        .unwrap();
    assert!(add_svc.status.success(), "services add failed: {:?}", String::from_utf8_lossy(&add_svc.stderr));

    // Service appends via CLI -> IPC (simulated external caller keeps original until durable)
    let app = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "append",
            "--auth-uid", "svc1",
            "--auth-kind", "service",
            "--credential-file", svc_cred_file.to_str().unwrap(),
            "--kind", "mcp",
            "--name", "relay-sim",
            "--input", input_file.to_str().unwrap(),
            "--expected-generation", "0",
            "--operation-id", "op-app-1",
        ])
        .output()
        .unwrap();
    assert!(app.status.success(), "append failed: {:?}", String::from_utf8_lossy(&app.stderr));
    let receipt: Receipt = serde_json::from_slice(&app.stdout).unwrap();
    assert!(receipt.durable);
    assert_eq!(receipt.confirmed_generation, 1);
    assert_eq!(receipt.added_bytes, Some(15));

    // Service CANNOT export (authorization separation)
    let svc_exp = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "export",
            "--auth-uid", "svc1",
            "--auth-kind", "service",
            "--credential-file", svc_cred_file.to_str().unwrap(),
            "--kind", "mcp",
            "--name", "relay-sim",
        ])
        .output()
        .unwrap();
    assert_eq!(svc_exp.status.code(), Some(3));

    // Admin CAN export and gets exact original bytes
    let adm_exp = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "export",
            "--auth-uid", "admin1",
            "--auth-kind", "admin",
            "--credential-file", admin_cred_file.to_str().unwrap(),
            "--kind", "mcp",
            "--name", "relay-sim",
        ])
        .output()
        .unwrap();
    assert!(adm_exp.status.success());
    assert_eq!(adm_exp.stdout, b"payload-via-ipc");

    // Pre-auth oversized header rejected immediately without allocating body
    {
        use std::os::unix::net::UnixStream;
        let mut s = UnixStream::connect(&sock).unwrap();
        let bad_len = (MAX_HEADER_BYTES as u32) + 1;
        s.write_all(&bad_len.to_be_bytes()).unwrap();
        let resp_bytes = ipc::read_frame_with_deadline(&mut s, 4096, Duration::from_secs(2)).unwrap();
        let resp: ipc::IpcResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert!(!resp.ok);
    }

    // Revoke service, then verify immediate denial
    let rev = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "services", "revoke",
            "--auth-uid", "admin1",
            "--auth-kind", "admin",
            "--credential-file", admin_cred_file.to_str().unwrap(),
            "--uid", "svc1",
            "--expected-generation", "2",
            "--operation-id", "op-rev-svc",
        ])
        .output()
        .unwrap();
    assert!(rev.status.success());

    let denied = Command::new(bin)
        .args([
            "--store", store_path.to_str().unwrap(),
            "status",
            "--auth-uid", "svc1",
            "--auth-kind", "service",
            "--credential-file", svc_cred_file.to_str().unwrap(),
            "--kind", "mcp",
            "--name", "relay-sim",
        ])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(3));

    // Verify MAX_CONCURRENT_CONNECTIONS constant matches Rev.3 proposal
    assert_eq!(MAX_CONCURRENT_CONNECTIONS, 8);

    // Direct IPC request with wrong credential rejected without leaking existence
    let bad_req = IpcRequest {
        method: "status".into(),
        auth_uid: "nonexistent".into(),
        auth_kind: "admin".into(),
        credential: "bad".into(),
        kind: Some("mcp".into()),
        name: Some("relay-sim".into()),
        expected_generation: None,
        operation_id: None,
        uid: None,
        new_credential: None,
        body_len: 0,
    };
    let (bad_resp, _) = ipc::ipc_call(&store_path, &bad_req, None).unwrap();
    assert_eq!(bad_resp.code, Some(3));

    let _ = server.kill();
    let _ = server.wait();
    let _ = fs::remove_dir_all(dir);
}
