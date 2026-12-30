use cosm_clear::nonce_alloc::{nonce96_to_u128, MAX_NONCE_96BIT, NONCE_RESERVE_CHUNK};
use cosm_clear::*;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("clear-rev7-{}-{}-{}", tag, std::process::id(), n));
    let _ = fs::remove_dir_all(&root);
    root
}

#[cfg(target_os = "linux")]
#[test]
fn cmg_memfd_secret_dump_resistant_is_active_and_redacted() {
    let root = temp_dir("cmg");
    let store = ClearStore::init(&root, "admin", b"pw", &[0x71u8; 32]).unwrap();
    let summary = store.key_protection_summary();
    eprintln!("CMG_STATUS: {}", summary);
    assert!(summary.contains("classification=DumpResistant"));
    assert!(summary.contains("memfd_secret=true"));
    assert!(store.is_dump_resistant_active());

    // Scoped access returns derived output without exposing raw key in Debug
    let ok = store
        .with_key_scope(|k| k.len() == 32 && k.iter().any(|&b| b != 0))
        .unwrap();
    assert!(ok);
    let _ = fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn nonce_skips_unused_reservations_on_restart_and_crosses_chunk_boundary() {
    let root = temp_dir("nonce-restart");
    let wrap = [0x72u8; 32];
    {
        let store = ClearStore::init(&root, "admin", b"pw", &wrap).unwrap();
        let n0 = nonce96_to_u128(&store.next_nonce().unwrap());
        let n1 = nonce96_to_u128(&store.next_nonce().unwrap());
        assert_eq!(n0, 0);
        assert_eq!(n1, 1);
        let (next, reserved_end, _epoch) = store.nonce_snapshot();
        assert_eq!(next, 2);
        assert_eq!(reserved_end, NONCE_RESERVE_CHUNK);
    }

    // Reopen: unused values [2..65536) MUST be skipped and NEVER reused.
    {
        let reopened = ClearStore::open(&root, &wrap).unwrap();
        let (next, reserved_end, _) = reopened.nonce_snapshot();
        assert_eq!(next, NONCE_RESERVE_CHUNK);
        assert_eq!(reserved_end, NONCE_RESERVE_CHUNK);

        let n_after = nonce96_to_u128(&reopened.next_nonce().unwrap());
        assert_eq!(n_after, NONCE_RESERVE_CHUNK);
        assert_eq!(reopened.nonce_snapshot().1, NONCE_RESERVE_CHUNK * 2);

        // Cross chunk boundary explicitly
        reopened
            .set_nonce_reserved_for_test(NONCE_RESERVE_CHUNK * 3 - 1)
            .unwrap();
        let before = nonce96_to_u128(&reopened.next_nonce().unwrap());
        let after = nonce96_to_u128(&reopened.next_nonce().unwrap());
        assert!(after > before);
        assert_eq!(before, NONCE_RESERVE_CHUNK * 3 - 1);
        assert_eq!(after, NONCE_RESERVE_CHUNK * 3);
    }

    let _ = fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn nonce_exhaustion_fails_closed() {
    let root = temp_dir("nonce-exhaust");
    let store = ClearStore::init(&root, "admin", b"pw", &[0x73u8; 32]).unwrap();
    store.set_nonce_reserved_for_test(MAX_NONCE_96BIT).unwrap();
    assert_eq!(store.next_nonce(), Err(ClearError::NonceExhausted));
    let _ = fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn nonce_state_corruption_fails_closed_on_open() {
    let root = temp_dir("nonce-corrupt");
    let wrap = [0x74u8; 32];
    {
        let store = ClearStore::init(&root, "admin", b"pw", &wrap).unwrap();
        let _ = store.next_nonce().unwrap();
    }
    let state_path = nonce_alloc::NonceAllocator::state_path(&root);
    let mut bytes = fs::read(&state_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&state_path, &bytes).unwrap();

    assert!(ClearStore::open(&root, &wrap).is_err());
    let _ = fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn concurrent_multi_destination_nonces_have_zero_duplicates() {
    let root = temp_dir("nonce-conc");
    let store = Arc::new(ClearStore::init(&root, "admin", b"pw", &[0x75u8; 32]).unwrap());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let st = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            let mut local = Vec::with_capacity(100);
            for _ in 0..100 {
                local.push(st.next_nonce().unwrap());
            }
            local
        }));
    }
    let mut seen = HashSet::new();
    for h in handles {
        for n in h.join().unwrap() {
            assert!(seen.insert(n), "duplicate nonce detected!");
        }
    }
    assert_eq!(seen.len(), 800);
    let _ = fs::remove_dir_all(root);
}
