//! COSM-CLEAR IPC framing, server, and client (Rev.3 §2, §6, §8).
//!
//! Frame format (candidate contract pending formal P0 freeze):
//!   [u32 BE length][payload bytes]
//!
//! Sequence:
//!   1. Client sends header frame (JSON, max 4 KiB).
//!   2. Server validates length, acquires single execution slot, authenticates
//!      current credential against control/users.AES, and checks authorization.
//!   3. For `append` with body_len > 0, server sends {"ok":true,"ready":true}
//!      before reading the raw body frame (max 64 MiB). No body bytes are
//!      received or allocated prior to authentication.
//!   4. Server executes operation, sends JSON response frame, and for `export`
//!      follows with a raw body frame.

use crate::*;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

/// Rev.3 §6 proposed IPC resource limits (candidate defaults).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 8;
pub const MAX_HEADER_BYTES: usize = 4 * 1024;
pub const MAX_WAITING_HEADER_BYTES: usize = 32 * 1024;
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
pub const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub const BODY_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
pub const EXPORT_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub const EXPORT_TOTAL_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcRequest {
    pub method: String,
    pub auth_uid: String,
    pub auth_kind: String, // "admin" or "service"
    pub credential: String,
    #[serde(default)]
    pub kind: Option<String>, // "mcp" or "process"
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub expected_generation: Option<u64>,
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub uid: Option<String>,
    #[serde(default)]
    pub new_credential: Option<String>,
    #[serde(default)]
    pub body_len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
}

impl IpcResponse {
    pub fn ok_empty() -> Self {
        Self {
            ok: true,
            ready: None,
            result: None,
            body_len: None,
            error: None,
            code: None,
        }
    }

    pub fn ok_ready() -> Self {
        Self {
            ok: true,
            ready: Some(true),
            result: None,
            body_len: None,
            error: None,
            code: None,
        }
    }

    pub fn ok_result(val: serde_json::Value) -> Self {
        Self {
            ok: true,
            ready: None,
            result: Some(val),
            body_len: None,
            error: None,
            code: None,
        }
    }

    pub fn ok_body(len: usize) -> Self {
        Self {
            ok: true,
            ready: None,
            result: None,
            body_len: Some(len),
            error: None,
            code: None,
        }
    }

    pub fn err(e: ClearError) -> Self {
        Self {
            ok: false,
            ready: None,
            result: None,
            body_len: None,
            error: Some(format!("{:?}", e)),
            code: Some(e.exit_code()),
        }
    }

    pub fn err_msg(msg: &str, code: i32) -> Self {
        Self {
            ok: false,
            ready: None,
            result: None,
            body_len: None,
            error: Some(msg.to_string()),
            code: Some(code),
        }
    }
}

pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> Result<(), ClearError> {
    let len = u32::try_from(payload.len()).map_err(|_| ClearError::Capacity)?;
    w.write_all(&len.to_be_bytes())
        .map_err(|e| ClearError::Io(e.to_string()))?;
    if !payload.is_empty() {
        w.write_all(payload)
            .map_err(|e| ClearError::Io(e.to_string()))?;
    }
    w.flush().map_err(|e| ClearError::Io(e.to_string()))?;
    Ok(())
}

pub fn read_frame_len<R: Read>(r: &mut R, max_len: usize) -> Result<usize, ClearError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .map_err(|e| ClearError::Io(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(ClearError::Capacity);
    }
    Ok(len)
}

pub fn read_frame_with_deadline<R: Read>(
    r: &mut R,
    max_len: usize,
    total_timeout: Duration,
) -> Result<Vec<u8>, ClearError> {
    let start = Instant::now();
    let len = read_frame_len(r, max_len)?;
    let mut buf = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        if start.elapsed() > total_timeout {
            zeroize_bytes(&mut buf);
            return Err(ClearError::Io("timeout".into()));
        }
        let n = r
            .read(&mut buf[off..])
            .map_err(|e| ClearError::Io(e.to_string()))?;
        if n == 0 {
            zeroize_bytes(&mut buf);
            return Err(ClearError::Io("unexpected eof".into()));
        }
        off += n;
    }
    Ok(buf)
}

pub fn write_response<W: Write>(w: &mut W, resp: &IpcResponse) -> Result<(), ClearError> {
    let bytes = serde_json::to_vec(resp).map_err(|_| ClearError::Io("serialize".into()))?;
    write_frame(w, &bytes)
}

pub fn ipc_socket_path(store_root: &Path) -> std::path::PathBuf {
    store_root.join("ipc.sock")
}

#[cfg(windows)]
pub fn windows_pipe_name(store_root: &Path) -> String {
    let hash = hex_encode(&sha256(store_root.to_string_lossy().as_bytes()));
    format!(r"\\.\pipe\cosm-clear-{}", &hash[..16])
}

/// Server-side connection handler shared across Unix UDS and Windows Named Pipe.
struct ServerState {
    store: ClearStore,
    exec_lock: Mutex<()>,
    scheduler: Mutex<crate::coalesce::CoalescingScheduler>,
    active_conns: AtomicUsize,
    waiting_header_bytes: AtomicUsize,
    _store_lock: StoreLock,
}

fn flush_scheduler(state: &Arc<ServerState>) -> Result<Vec<(Receipt, Duration)>, ClearError> {
    let mut sched = state
        .scheduler
        .lock()
        .map_err(|_| ClearError::Busy)?;
    if sched.pending_count() == 0 {
        return Ok(Vec::new());
    }
    sched.flush(&state.store)
}

fn handle_connection<S: Read + Write>(
    state: &Arc<ServerState>,
    stream: &mut S,
    set_read_timeout: impl Fn(&mut S, Option<Duration>),
    set_write_timeout: impl Fn(&mut S, Option<Duration>),
) {
    // Enforce auth header timeout
    set_read_timeout(stream, Some(AUTH_TIMEOUT));
    set_write_timeout(stream, Some(AUTH_TIMEOUT));

    // Read only length first; reject oversized header BEFORE allocating
    let header_len = match read_frame_len(stream, MAX_HEADER_BYTES) {
        Ok(n) => n,
        Err(ClearError::Capacity) => {
            let _ = write_response(stream, &IpcResponse::err_msg("header too large", 2));
            return;
        }
        Err(_) => return,
    };

    // Enforce global waiting header budget
    let prev = state
        .waiting_header_bytes
        .fetch_add(header_len, Ordering::SeqCst);
    if prev.saturating_add(header_len) > MAX_WAITING_HEADER_BYTES {
        state
            .waiting_header_bytes
            .fetch_sub(header_len, Ordering::SeqCst);
        let _ = write_response(stream, &IpcResponse::err(ClearError::Busy));
        return;
    }

    let mut header_buf = vec![0u8; header_len];
    let read_res = stream.read_exact(&mut header_buf);
    if read_res.is_err() {
        zeroize_bytes(&mut header_buf);
        state
            .waiting_header_bytes
            .fetch_sub(header_len, Ordering::SeqCst);
        return;
    }

    let req: IpcRequest = match std::str::from_utf8(&header_buf)
        .map_err(|_| ClearError::InvalidArgument("utf8".into()))
        .and_then(|s| {
            reject_duplicate_json_keys(s)?;
            serde_json::from_str(s).map_err(|_| ClearError::InvalidArgument("json".into()))
        }) {
        Ok(r) => r,
        Err(e) => {
            zeroize_bytes(&mut header_buf);
            state
                .waiting_header_bytes
                .fetch_sub(header_len, Ordering::SeqCst);
            let _ = write_response(stream, &IpcResponse::err(e));
            return;
        }
    };
    zeroize_bytes(&mut header_buf);

    // Acquire single execution slot BEFORE authenticating (Rev.3 §2)
    let _guard = match state.exec_lock.lock() {
        Ok(g) => g,
        Err(_) => {
            state
                .waiting_header_bytes
                .fetch_sub(header_len, Ordering::SeqCst);
            let _ = write_response(stream, &IpcResponse::err(ClearError::Busy));
            return;
        }
    };
    state
        .waiting_header_bytes
        .fetch_sub(header_len, Ordering::SeqCst);

    // Authenticate against CURRENT control/users.AES right before execution
    let role = match state.store.authenticate_any(
        &req.auth_uid,
        &req.auth_kind,
        req.credential.as_bytes(),
    ) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_response(stream, &IpcResponse::err(e));
            return;
        }
    };
    let is_admin = role == "admin";

    match req.method.as_str() {
        "append" => {
            // B07: Flush pending coalesced ops first to preserve strict CAS & ordering.
            if let Err(e) = flush_scheduler(state) {
                let _ = write_response(stream, &IpcResponse::err(e));
                return;
            }
            // Both admin and service may append
            if req.body_len > MAX_APPEND {
                let _ = write_response(stream, &IpcResponse::err(ClearError::Capacity));
                return;
            }
            let (Some(kind_s), Some(name_s), Some(expected), Some(op_id)) = (
                req.kind.as_deref(),
                req.name.as_deref(),
                req.expected_generation,
                req.operation_id.as_deref(),
            ) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing append args".into())),
                );
                return;
            };
            let id = match Kind::parse(kind_s).and_then(|k| CanonicalId::new(k, name_s.as_bytes()))
            {
                Ok(i) => i,
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                    return;
                }
            };

            // Grant permission to send body ONLY after auth & header validation
            if write_response(stream, &IpcResponse::ok_ready()).is_err() {
                return;
            }
            set_read_timeout(stream, Some(BODY_IDLE_TIMEOUT));
            let mut body = if req.body_len == 0 {
                Vec::new()
            } else {
                match read_frame_with_deadline(stream, req.body_len, BODY_TOTAL_TIMEOUT) {
                    Ok(b) if b.len() == req.body_len => b,
                    _ => {
                        let _ = write_response(
                            stream,
                            &IpcResponse::err(ClearError::Io("body read failed".into())),
                        );
                        return;
                    }
                }
            };

            let res = state
                .store
                .append(&id, &body, expected, op_id, &req.auth_uid);
            zeroize_bytes(&mut body);
            match res {
                Ok(receipt) => {
                    let _ = write_response(
                        stream,
                        &IpcResponse::ok_result(serde_json::to_value(receipt).unwrap()),
                    );
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "append_async" => {
            // B01: Coalesced async admission over product IPC (returns non-durable PendingTicket).
            if req.body_len > MAX_APPEND {
                let _ = write_response(stream, &IpcResponse::err(ClearError::Capacity));
                return;
            }
            let (Some(kind_s), Some(name_s), Some(expected), Some(op_id)) = (
                req.kind.as_deref(),
                req.name.as_deref(),
                req.expected_generation,
                req.operation_id.as_deref(),
            ) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing append_async args".into())),
                );
                return;
            };
            let id = match Kind::parse(kind_s).and_then(|k| CanonicalId::new(k, name_s.as_bytes()))
            {
                Ok(i) => i,
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                    return;
                }
            };
            if write_response(stream, &IpcResponse::ok_ready()).is_err() {
                return;
            }
            set_read_timeout(stream, Some(BODY_IDLE_TIMEOUT));
            let mut body = if req.body_len == 0 {
                Vec::new()
            } else {
                match read_frame_with_deadline(stream, req.body_len, BODY_TOTAL_TIMEOUT) {
                    Ok(b) if b.len() == req.body_len => b,
                    _ => {
                        let _ = write_response(
                            stream,
                            &IpcResponse::err(ClearError::Io("body read failed".into())),
                        );
                        return;
                    }
                }
            };
            let res = {
                let mut sched = match state.scheduler.lock() {
                    Ok(s) => s,
                    Err(_) => {
                        zeroize_bytes(&mut body);
                        let _ = write_response(stream, &IpcResponse::err(ClearError::Busy));
                        return;
                    }
                };
                match sched.submit_async(&state.store, &id, &body, expected, op_id, &req.auth_uid) {
                    Ok(ticket) => Ok(ticket),
                    Err(ClearError::Capacity) if sched.pending_count() > 0 => {
                        // B05: Capacity flush before retrying admission.
                        if let Err(e) = sched.flush(&state.store) {
                            Err(e)
                        } else {
                            sched.stats.capacity_flushes += 1;
                            sched.submit_async(&state.store, &id, &body, expected, op_id, &req.auth_uid)
                        }
                    }
                    Err(e) => Err(e),
                }
            };
            zeroize_bytes(&mut body);
            match res {
                Ok(ticket) => {
                    let _ = write_response(
                        stream,
                        &IpcResponse::ok_result(serde_json::to_value(ticket).unwrap()),
                    );
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "flush" => {
            match flush_scheduler(state) {
                Ok(results) => {
                    let receipts: Vec<_> = results.into_iter().map(|(r, _)| r).collect();
                    let stats = state.scheduler.lock().ok().map(|s| s.stats.clone());
                    let val = serde_json::json!({
                        "flushed": receipts.len(),
                        "receipts": receipts,
                        "stats": stats,
                    });
                    let _ = write_response(stream, &IpcResponse::ok_result(val));
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "export" => {
            if let Err(e) = flush_scheduler(state) {
                let _ = write_response(stream, &IpcResponse::err(e));
                return;
            }
            if !is_admin {
                let _ = write_response(stream, &IpcResponse::err(ClearError::AuthFailed));
                return;
            }
            let (Some(kind_s), Some(name_s)) = (req.kind.as_deref(), req.name.as_deref()) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing export args".into())),
                );
                return;
            };
            let id = match Kind::parse(kind_s).and_then(|k| CanonicalId::new(k, name_s.as_bytes()))
            {
                Ok(i) => i,
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                    return;
                }
            };
            match state.store.verify_and_export_len(&id) {
                Ok((total_len, true)) => {
                    set_write_timeout(stream, Some(EXPORT_IDLE_TIMEOUT));
                    if let Ok(len_usize) = usize::try_from(total_len) {
                        if write_response(stream, &IpcResponse::ok_body(len_usize)).is_ok() {
                            if let Ok(frame_len) = u32::try_from(total_len) {
                                let _ = stream.write_all(&frame_len.to_be_bytes());
                                let _ = state.store.stream_export_v3_verified(&id, stream);
                                let _ = stream.flush();
                            }
                        }
                    } else {
                        let _ = write_response(stream, &IpcResponse::err(ClearError::Capacity));
                    }
                }
                Ok((_, false)) => match state.store.export(&id) {
                    Ok(mut data) => {
                        set_write_timeout(stream, Some(EXPORT_IDLE_TIMEOUT));
                        if write_response(stream, &IpcResponse::ok_body(data.len())).is_ok() {
                            let _ = write_frame(stream, &data);
                        }
                        zeroize_bytes(&mut data);
                    }
                    Err(e) => {
                        let _ = write_response(stream, &IpcResponse::err(e));
                    }
                },
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "refresh" | "zeroize" => {
            if !is_admin {
                let _ = write_response(stream, &IpcResponse::err(ClearError::AuthFailed));
                return;
            }
            if let Err(e) = flush_scheduler(state) {
                let _ = write_response(stream, &IpcResponse::err(e));
                return;
            }
            let (Some(kind_s), Some(name_s), Some(expected), Some(op_id)) = (
                req.kind.as_deref(),
                req.name.as_deref(),
                req.expected_generation,
                req.operation_id.as_deref(),
            ) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing refresh args".into())),
                );
                return;
            };
            let id = match Kind::parse(kind_s).and_then(|k| CanonicalId::new(k, name_s.as_bytes()))
            {
                Ok(i) => i,
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                    return;
                }
            };
            match state.store.refresh(&id, expected, op_id, &req.auth_uid) {
                Ok(r) => {
                    let _ = write_response(
                        stream,
                        &IpcResponse::ok_result(serde_json::to_value(r).unwrap()),
                    );
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "verify" => {
            if !is_admin {
                let _ = write_response(stream, &IpcResponse::err(ClearError::AuthFailed));
                return;
            }
            let (Some(kind_s), Some(name_s)) = (req.kind.as_deref(), req.name.as_deref()) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing verify args".into())),
                );
                return;
            };
            let id = match Kind::parse(kind_s).and_then(|k| CanonicalId::new(k, name_s.as_bytes()))
            {
                Ok(i) => i,
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                    return;
                }
            };
            match state.store.verify(&id) {
                Ok(()) => {
                    let _ = write_response(stream, &IpcResponse::ok_empty());
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "status" => {
            // Both admin and service may query status (no plaintext returned)
            let (Some(kind_s), Some(name_s)) = (req.kind.as_deref(), req.name.as_deref()) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing status args".into())),
                );
                return;
            };
            let id = match Kind::parse(kind_s).and_then(|k| CanonicalId::new(k, name_s.as_bytes()))
            {
                Ok(i) => i,
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                    return;
                }
            };
            match state.store.status(&id) {
                Ok(s) => {
                    let _ = write_response(
                        stream,
                        &IpcResponse::ok_result(serde_json::to_value(s).unwrap()),
                    );
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "receipt" => {
            // Admin may query any; service may only query its own operation result
            let (Some(kind_s), Some(name_s), Some(op_id)) = (
                req.kind.as_deref(),
                req.name.as_deref(),
                req.operation_id.as_deref(),
            ) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing receipt args".into())),
                );
                return;
            };
            let id = match Kind::parse(kind_s).and_then(|k| CanonicalId::new(k, name_s.as_bytes()))
            {
                Ok(i) => i,
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                    return;
                }
            };
            if !is_admin {
                match state.store.status(&id) {
                    Ok(st) if st.last_operation_id == op_id && st.last_subject != req.auth_uid => {
                        let _ = write_response(stream, &IpcResponse::err(ClearError::AuthFailed));
                        return;
                    }
                    Ok(st) if st.last_operation_id != op_id => {
                        let _ = write_response(stream, &IpcResponse::err(ClearError::Unknown));
                        return;
                    }
                    Err(e) => {
                        let _ = write_response(stream, &IpcResponse::err(e));
                        return;
                    }
                    _ => {}
                }
            }
            match state.store.receipt(&id, op_id) {
                Ok(r) => {
                    let _ = write_response(
                        stream,
                        &IpcResponse::ok_result(serde_json::to_value(r).unwrap()),
                    );
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "users_list" | "services_list" => {
            if !is_admin {
                let _ = write_response(stream, &IpcResponse::err(ClearError::AuthFailed));
                return;
            }
            let filter = if req.method == "users_list" {
                "admin"
            } else {
                "service"
            };
            match state.store.list_credentials(Some(filter)) {
                Ok((gen, ids)) => {
                    let val = serde_json::json!({"generation": gen, "ids": ids});
                    let _ = write_response(stream, &IpcResponse::ok_result(val));
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "users_add" | "services_add" => {
            if !is_admin {
                let _ = write_response(stream, &IpcResponse::err(ClearError::AuthFailed));
                return;
            }
            let target_kind = if req.method == "users_add" {
                "admin"
            } else {
                "service"
            };
            let (Some(uid), Some(new_cred), Some(expected), Some(op_id)) = (
                req.uid.as_deref(),
                req.new_credential.as_deref(),
                req.expected_generation,
                req.operation_id.as_deref(),
            ) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing add args".into())),
                );
                return;
            };
            match state.store.add_credential(
                uid,
                target_kind,
                new_cred.as_bytes(),
                expected,
                op_id,
                &req.auth_uid,
            ) {
                Ok(u) => {
                    let val = serde_json::json!({"generation": u.generation});
                    let _ = write_response(stream, &IpcResponse::ok_result(val));
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "users_update" | "services_update" => {
            if !is_admin {
                let _ = write_response(stream, &IpcResponse::err(ClearError::AuthFailed));
                return;
            }
            let target_kind = if req.method == "users_update" {
                "admin"
            } else {
                "service"
            };
            let (Some(uid), Some(new_cred), Some(expected), Some(op_id)) = (
                req.uid.as_deref(),
                req.new_credential.as_deref(),
                req.expected_generation,
                req.operation_id.as_deref(),
            ) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing update args".into())),
                );
                return;
            };
            match state.store.update_credential(
                uid,
                target_kind,
                new_cred.as_bytes(),
                expected,
                op_id,
                &req.auth_uid,
            ) {
                Ok(u) => {
                    let val = serde_json::json!({"generation": u.generation});
                    let _ = write_response(stream, &IpcResponse::ok_result(val));
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        "users_remove" | "services_revoke" => {
            if !is_admin {
                let _ = write_response(stream, &IpcResponse::err(ClearError::AuthFailed));
                return;
            }
            // B07: Flush pending operations before revoking credentials.
            if let Err(e) = flush_scheduler(state) {
                let _ = write_response(stream, &IpcResponse::err(e));
                return;
            }
            let target_kind = if req.method == "users_remove" {
                "admin"
            } else {
                "service"
            };
            let (Some(uid), Some(expected), Some(op_id)) = (
                req.uid.as_deref(),
                req.expected_generation,
                req.operation_id.as_deref(),
            ) else {
                let _ = write_response(
                    stream,
                    &IpcResponse::err(ClearError::InvalidArgument("missing remove args".into())),
                );
                return;
            };
            match state.store.remove_credential(
                uid,
                target_kind,
                expected,
                op_id,
                &req.auth_uid,
            ) {
                Ok(u) => {
                    let val = serde_json::json!({"generation": u.generation});
                    let _ = write_response(stream, &IpcResponse::ok_result(val));
                }
                Err(e) => {
                    let _ = write_response(stream, &IpcResponse::err(e));
                }
            }
        }
        _ => {
            let _ = write_response(
                stream,
                &IpcResponse::err(ClearError::InvalidArgument("unknown method".into())),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Unix Domain Socket server & client
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub fn serve_unix(store_root: &Path, wrap_secret: &[u8; 32]) -> Result<(), ClearError> {
    serve_unix_with_config(
        store_root,
        wrap_secret,
        crate::coalesce::CoalesceConfig::default(),
    )
}

#[cfg(unix)]
pub fn serve_unix_with_config(
    store_root: &Path,
    wrap_secret: &[u8; 32],
    coalesce_config: crate::coalesce::CoalesceConfig,
) -> Result<(), ClearError> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    let store_lock = StoreLock::acquire(store_root)?;
    let store = ClearStore::open(store_root, wrap_secret)?;
    // Run Rev.3/Rev.4 recovery on startup before serving any requests.
    let _report = store.recover_intents()?;

    let socket = ipc_socket_path(store_root);
    if socket.exists() {
        fs::remove_file(&socket).map_err(|e| ClearError::Io(e.to_string()))?;
    }
    let listener = UnixListener::bind(&socket).map_err(|e| ClearError::Io(e.to_string()))?;
    // Restrict socket file permissions to owner (OS ACL auxiliary boundary)
    let _ = fs::set_permissions(&socket, fs::Permissions::from_mode(0o600));

    let state = Arc::new(ServerState {
        store,
        exec_lock: Mutex::new(()),
        scheduler: Mutex::new(crate::coalesce::CoalescingScheduler::new(coalesce_config)),
        active_conns: AtomicUsize::new(0),
        waiting_header_bytes: AtomicUsize::new(0),
        _store_lock: store_lock,
    });

    // B06: Background timer thread triggers time-based flush even with zero new requests.
    {
        let st = Arc::clone(&state);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(10));
            if let Ok(_guard) = st.exec_lock.try_lock() {
                if let Ok(mut sched) = st.scheduler.lock() {
                    if sched.should_flush_time() {
                        if sched.flush(&st.store).is_ok() {
                            sched.stats.time_flushes += 1;
                        }
                    }
                }
            }
        });
    }

    for incoming in listener.incoming() {
        let mut stream: UnixStream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        let cur = state.active_conns.fetch_add(1, Ordering::SeqCst);
        if cur >= MAX_CONCURRENT_CONNECTIONS {
            state.active_conns.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(AUTH_TIMEOUT));
            let _ = write_response(&mut stream, &IpcResponse::err(ClearError::Busy));
            continue;
        }
        let st = Arc::clone(&state);
        std::thread::spawn(move || {
            handle_connection(
                &st,
                &mut stream,
                |s, d| {
                    let _ = s.set_read_timeout(d);
                },
                |s, d| {
                    let _ = s.set_write_timeout(d);
                },
            );
            st.active_conns.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[cfg(unix)]
pub fn ipc_call(
    store_root: &Path,
    req: &IpcRequest,
    body: Option<&[u8]>,
) -> Result<(IpcResponse, Option<Vec<u8>>), ClearError> {
    use std::os::unix::net::UnixStream;
    let socket = ipc_socket_path(store_root);
    let mut stream = UnixStream::connect(&socket).map_err(|e| ClearError::Io(e.to_string()))?;
    let _ = stream.set_read_timeout(Some(EXPORT_TOTAL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BODY_TOTAL_TIMEOUT));
    ipc_exchange(&mut stream, req, body)
}

pub fn ipc_exchange<S: Read + Write>(
    stream: &mut S,
    req: &IpcRequest,
    body: Option<&[u8]>,
) -> Result<(IpcResponse, Option<Vec<u8>>), ClearError> {
    let header_bytes =
        serde_json::to_vec(req).map_err(|_| ClearError::InvalidArgument("serialize".into()))?;
    if header_bytes.len() > MAX_HEADER_BYTES {
        return Err(ClearError::Capacity);
    }
    write_frame(stream, &header_bytes)?;

    let resp_bytes = read_frame_with_deadline(stream, 1024 * 1024, EXPORT_TOTAL_TIMEOUT)?;
    let resp: IpcResponse =
        serde_json::from_slice(&resp_bytes).map_err(|_| ClearError::Io("bad response".into()))?;
    if !resp.ok {
        return Ok((resp, None));
    }

    if resp.ready == Some(true) {
        let payload = body.unwrap_or(&[]);
        write_frame(stream, payload)?;
        let final_bytes = read_frame_with_deadline(stream, 1024 * 1024, EXPORT_TOTAL_TIMEOUT)?;
        let final_resp: IpcResponse = serde_json::from_slice(&final_bytes)
            .map_err(|_| ClearError::Io("bad final response".into()))?;
        return Ok((final_resp, None));
    }

    if let Some(body_len) = resp.body_len {
        let out = read_frame_with_deadline(stream, body_len, EXPORT_TOTAL_TIMEOUT)?;
        if out.len() != body_len {
            return Err(ClearError::Io("truncated export body".into()));
        }
        return Ok((resp, Some(out)));
    }

    Ok((resp, None))
}

// ---------------------------------------------------------------------------
// Windows Named Pipe server & client (Rev.3 §5: durable ACK remains disabled)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_pipe {
    use std::ffi::c_void;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;

    pub type Handle = *mut c_void;
    pub const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const ERROR_PIPE_CONNECTED: i32 = 535;

    extern "system" {
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *mut c_void,
        ) -> Handle;
        fn ConnectNamedPipe(h_named_pipe: Handle, lp_overlapped: *mut c_void) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: Handle) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    pub struct PipeStream {
        handle: Handle,
        is_server: bool,
    }

    unsafe impl Send for PipeStream {}

    impl PipeStream {
        pub fn create_server(name: &str) -> io::Result<Self> {
            let wide: Vec<u16> = std::ffi::OsStr::new(name)
                .encode_wide()
                .chain(Some(0))
                .collect();
            let h = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    5000,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                handle: h,
                is_server: true,
            })
        }

        pub fn accept(&self) -> io::Result<()> {
            let ok = unsafe { ConnectNamedPipe(self.handle, std::ptr::null_mut()) };
            if ok != 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_PIPE_CONNECTED) {
                return Ok(());
            }
            Err(err)
        }

        pub fn connect(name: &str) -> io::Result<Self> {
            let wide: Vec<u16> = std::ffi::OsStr::new(name)
                .encode_wide()
                .chain(Some(0))
                .collect();
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null_mut(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                handle: h,
                is_server: false,
            })
        }
    }

    impl Read for PipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut read: u32 = 0;
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(read as usize)
        }
    }

    impl Write for PipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut written: u32 = 0;
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    to_write,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for PipeStream {
        fn drop(&mut self) {
            unsafe {
                if self.is_server {
                    DisconnectNamedPipe(self.handle);
                }
                CloseHandle(self.handle);
            }
        }
    }

    pub fn serve_pipe(state: std::sync::Arc<super::ServerState>, pipe_name: &str) -> Result<(), super::ClearError> {
        loop {
            let mut pipe = PipeStream::create_server(pipe_name)
                .map_err(|e| super::ClearError::Io(e.to_string()))?;
            if pipe.accept().is_err() {
                continue;
            }
            let cur = state.active_conns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if cur >= super::MAX_CONCURRENT_CONNECTIONS {
                state.active_conns.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                let _ = super::write_response(&mut pipe, &super::IpcResponse::err(super::ClearError::Busy));
                continue;
            }
            let st = std::sync::Arc::clone(&state);
            std::thread::spawn(move || {
                super::handle_connection(&st, &mut pipe, |_, _| {}, |_, _| {});
                st.active_conns.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            });
        }
    }
}

#[cfg(windows)]
pub fn serve_windows(store_root: &Path, wrap_secret: &[u8; 32]) -> Result<(), ClearError> {
    let store_lock = StoreLock::acquire(store_root)?;
    let store = ClearStore::open(store_root, wrap_secret)?;
    let _report = store.recover_intents()?;
    let pipe_name = windows_pipe_name(store_root);
    let state = Arc::new(ServerState {
        store,
        exec_lock: Mutex::new(()),
        scheduler: Mutex::new(crate::coalesce::CoalescingScheduler::new(
            crate::coalesce::CoalesceConfig::default(),
        )),
        active_conns: AtomicUsize::new(0),
        waiting_header_bytes: AtomicUsize::new(0),
        _store_lock: store_lock,
    });
    win_pipe::serve_pipe(state, &pipe_name)
}

#[cfg(windows)]
pub fn ipc_call(
    store_root: &Path,
    req: &IpcRequest,
    body: Option<&[u8]>,
) -> Result<(IpcResponse, Option<Vec<u8>>), ClearError> {
    let pipe_name = windows_pipe_name(store_root);
    let mut stream =
        win_pipe::PipeStream::connect(&pipe_name).map_err(|e| ClearError::Io(e.to_string()))?;
    ipc_exchange(&mut stream, req, body)
}
