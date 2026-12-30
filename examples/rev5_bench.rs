use cosm_clear::coalesce::{CoalesceConfig, CoalescingScheduler};
use cosm_clear::*;
use std::fs;
use std::time::Instant;

fn read_proc_io() -> (u64, u64) {
    let mut wchar = 0u64;
    let mut wb = 0u64;
    if let Ok(s) = fs::read_to_string("/proc/self/io") {
        for line in s.lines() {
            if let Some(v) = line.strip_prefix("wchar:") {
                wchar = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("write_bytes:") {
                wb = v.trim().parse().unwrap_or(0);
            }
        }
    }
    (wchar, wb)
}

fn read_sdd_written_bytes() -> u64 {
    fs::read_to_string("/sys/block/sdd/stat")
        .ok()
        .and_then(|s| s.split_whitespace().nth(6)?.parse::<u64>().ok())
        .map(|sectors| sectors * 512)
        .unwrap_or(0)
}

fn read_mem_kb() -> (u64, u64) {
    let mut rss = 0u64;
    let mut hwm = 0u64;
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(v) = line.strip_prefix("VmRSS:") {
                rss = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("VmHWM:") {
                hwm = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
            }
        }
    }
    (rss, hwm)
}

fn pct(vals: &mut [f64], p: f64) -> f64 {
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((vals.len() as f64) * p).floor() as usize;
    vals[idx.min(vals.len().saturating_sub(1))]
}

fn make_payload(size: usize, compressible: bool) -> Vec<u8> {
    if compressible {
        b"COSM-CLEAR-REV5-"
            .iter()
            .copied()
            .cycle()
            .take(size)
            .collect()
    } else {
        // Deterministic pseudo-random incompressible bytes (xorshift64)
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        (0..size)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xff) as u8
            })
            .collect()
    }
}

fn run_sync_baseline(base: &std::path::Path, size: usize, dests: usize, ops: usize, comp: bool) {
    let root = base.join(format!("sync-{}-{}-{}", size, dests, comp as u8));
    let _ = fs::remove_dir_all(&root);
    let store = ClearStore::init(&root, "admin", b"pw", &[0x11u8; 32]).unwrap();
    let payload = make_payload(size, comp);
    let ids: Vec<_> = (0..dests)
        .map(|i| CanonicalId::new(Kind::Mcp, format!("d-{}", i).as_bytes()).unwrap())
        .collect();
    let mut gens = vec![0u64; dests];
    let mut lats = Vec::with_capacity(ops);

    let (w0, wb0) = read_proc_io();
    let blk0 = read_sdd_written_bytes();
    let t0 = Instant::now();
    for i in 0..ops {
        let idx = i % dests;
        let ts = Instant::now();
        store
            .append(&ids[idx], &payload, gens[idx], &format!("op-{}", i), "admin")
            .unwrap();
        lats.push(ts.elapsed().as_secs_f64() * 1000.0);
        gens[idx] += 1;
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let (w1, wb1) = read_proc_io();
    let blk1 = read_sdd_written_bytes();
    let (rss, hwm) = read_mem_kb();
    // Sync append performs ~8 sync calls per op (rec, state, dir, log, state, dir, intent, dir)
    let est_syncs = ops * 8;
    println!(
        "SYNC size={}B dests={} comp={} ops={} rate={:.1}/s logical={}B os_wchar={}B os_wb={}B blk_wb={}B syncs~={} p50={:.2}ms p95={:.2}ms p99={:.2}ms RSS={}kB HWM={}kB",
        size, dests, comp, ops, (ops as f64) / elapsed, size * ops, w1 - w0, wb1 - wb0, blk1.saturating_sub(blk0), est_syncs,
        pct(&mut lats, 0.5), pct(&mut lats, 0.95), pct(&mut lats, 0.99), rss, hwm
    );
    let _ = fs::remove_dir_all(&root);
}

fn run_coalesced(
    base: &std::path::Path,
    size: usize,
    dests: usize,
    ops: usize,
    comp: bool,
    buf_bytes: usize,
    delay_ms: u64,
) {
    let root = base.join(format!("coal-{}-{}-{}-{}", size, dests, comp as u8, buf_bytes));
    let _ = fs::remove_dir_all(&root);
    let store = ClearStore::init(&root, "admin", b"pw", &[0x22u8; 32]).unwrap();
    let payload = make_payload(size, comp);
    let ids: Vec<_> = (0..dests)
        .map(|i| CanonicalId::new(Kind::Mcp, format!("d-{}", i).as_bytes()).unwrap())
        .collect();
    let mut gens = vec![0u64; dests];
    let mut sched = CoalescingScheduler::new(CoalesceConfig::with_params(buf_bytes, delay_ms));
    let mut lats = Vec::with_capacity(ops);

    let (w0, wb0) = read_proc_io();
    let blk0 = read_sdd_written_bytes();
    let t0 = Instant::now();
    for i in 0..ops {
        let idx = i % dests;
        let t = sched
            .submit_async(&store, &ids[idx], &payload, gens[idx], &format!("op-{}", i), "admin")
            .unwrap();
        assert!(!t.durable);
        gens[idx] += 1;
        if sched.should_flush() {
            for (_, d) in sched.flush(&store).unwrap() {
                lats.push(d.as_secs_f64() * 1000.0);
            }
        }
    }
    for (_, d) in sched.flush(&store).unwrap() {
        lats.push(d.as_secs_f64() * 1000.0);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let (w1, wb1) = read_proc_io();
    let blk1 = read_sdd_written_bytes();
    let (rss, hwm) = read_mem_kb();

    // Verify byte parity on destination 0
    let expected_d0: Vec<u8> = (0..gens[0]).flat_map(|_| payload.iter().copied()).collect();
    assert_eq!(store.export(&ids[0]).unwrap(), expected_d0);

    println!(
        "COAL size={}B dests={} comp={} buf={}B delay={}ms ops={} rate={:.1}/s logical={}B sealed={}B os_wchar={}B os_wb={}B blk_wb={}B batches={} syncs={} max_ret={}B p50={:.2}ms p95={:.2}ms p99={:.2}ms RSS={}kB HWM={}kB",
        size, dests, comp, buf_bytes, delay_ms, ops, (ops as f64) / elapsed,
        sched.stats.logical_bytes, sched.stats.sealed_bytes,
        w1 - w0, wb1 - wb0, blk1.saturating_sub(blk0),
        sched.stats.batches, sched.stats.sync_calls, sched.stats.max_retained_bytes,
        pct(&mut lats, 0.5), pct(&mut lats, 0.95), pct(&mut lats, 0.99), rss, hwm
    );
    let _ = fs::remove_dir_all(&root);
}

fn main() {
    let base = std::path::PathBuf::from("/mnt/thpdoc/Develop/COSM-CLEAR/target/rev5-bench");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // Rev.4 sync baseline (small counts to avoid excessive SSD wear)
    for size in [128, 1280, 4096] {
        run_sync_baseline(&base, size, 1, 50, true);
    }
    run_sync_baseline(&base, 1280, 16, 64, true);
    run_sync_baseline(&base, 1280, 16, 64, false);

    // Rev.5 coalesced across destinations (1/4/16/64) and buffer sizes (256KiB/1MiB/4MiB)
    for dests in [1, 4, 16, 64] {
        run_coalesced(&base, 128, dests, 256, true, 256 * 1024, 100);
    }
    for size in [128, 1280, 4096] {
        run_coalesced(&base, size, 16, 256, true, 256 * 1024, 100);
        run_coalesced(&base, size, 16, 256, false, 256 * 1024, 100);
    }
    for buf in [256 * 1024, 1024 * 1024, 4 * 1024 * 1024] {
        run_coalesced(&base, 4096, 16, 256, false, buf, 100);
    }

    let _ = fs::remove_dir_all(&base);
}
