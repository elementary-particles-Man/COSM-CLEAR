use cosm_clear::ipc::{self, IpcRequest, IpcResponse};
use cosm_clear::*;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
}

fn arg_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

fn require_arg(args: &[String], key: &str) -> String {
    match arg_value(args, key) {
        Some(v) => v,
        None => exit_with(ClearError::InvalidArgument(format!("missing {}", key))),
    }
}

fn read_auth_credential(args: &[String]) -> Vec<u8> {
    if let Some(path) = arg_value(args, "--credential-file") {
        match read_credential_file(Path::new(&path)) {
            Ok(c) => c,
            Err(e) => exit_with(e),
        }
    } else if arg_flag(args, "--credential-stdin") {
        match read_credential_from_stdin() {
            Ok(c) => c,
            Err(e) => exit_with(e),
        }
    } else {
        exit_with(ClearError::InvalidArgument(
            "credential required via --credential-file or --credential-stdin (env/argv prohibited)".into(),
        ))
    }
}

fn read_new_credential(args: &[String]) -> Vec<u8> {
    if let Some(path) = arg_value(args, "--new-credential-file") {
        match read_credential_file(Path::new(&path)) {
            Ok(c) => c,
            Err(e) => exit_with(e),
        }
    } else {
        exit_with(ClearError::InvalidArgument(
            "new credential required via --new-credential-file".into(),
        ))
    }
}

fn read_secret_arg(args: &[String], key: &str) -> [u8; 32] {
    let path = require_arg(args, key);
    match read_secret_file_hex32(Path::new(&path)) {
        Ok(s) => s,
        Err(e) => exit_with(e),
    }
}

fn parse_auth(args: &[String], default_kind: &str) -> (String, String, String) {
    let uid = require_arg(args, "--auth-uid");
    let kind = arg_value(args, "--auth-kind").unwrap_or_else(|| default_kind.to_string());
    let mut cred = read_auth_credential(args);
    let cred_str = match String::from_utf8(cred.clone()) {
        Ok(s) => {
            zeroize_bytes(&mut cred);
            s
        }
        Err(_) => {
            zeroize_bytes(&mut cred);
            exit_with(ClearError::InvalidArgument("credential must be UTF-8".into()))
        }
    };
    (uid, kind, cred_str)
}

fn exit_with(e: ClearError) -> ! {
    eprintln!("error: {:?}", e);
    std::process::exit(e.exit_code());
}

fn exit_ipc_error(resp: &IpcResponse) -> ! {
    eprintln!(
        "error: {}",
        resp.error.as_deref().unwrap_or("ipc error")
    );
    std::process::exit(resp.code.unwrap_or(8));
}

fn run_ipc_and_print(store_path: &Path, req: &IpcRequest, body: Option<&[u8]>) -> (IpcResponse, Option<Vec<u8>>) {
    match ipc::ipc_call(store_path, req, body) {
        Ok((resp, out)) => {
            if !resp.ok {
                exit_ipc_error(&resp);
            }
            (resp, out)
        }
        Err(e) => exit_with(e),
    }
}

fn find_command(args: &[String]) -> (usize, String) {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--store" {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            return (i, a.clone());
        }
        i += 1;
    }
    (0, String::new())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty()
        || args[0] == "--help"
        || args[0] == "-h"
        || args[0] == "help"
        || args[0] == "version"
        || args[0] == "--version"
    {
        println!("clear 0.1.0");
        println!(
            "Usage: clear --store PATH <init|recover|serve|append|export|refresh|zeroize|verify|status|receipt|users|services> ..."
        );
        return;
    }

    let store_path = PathBuf::from(arg_value(&args, "--store").unwrap_or_else(|| ".clear".into()));
    let (cmd_idx, cmd) = find_command(&args);
    let sub_cmd = args.get(cmd_idx + 1).map(|s| s.as_str()).unwrap_or("");

    match cmd.as_str() {
        "init" => {
            let admin_uid = arg_value(&args, "--admin-uid").unwrap_or_else(|| "admin".into());
            let mut credential = if let Some(p) = arg_value(&args, "--credential-file") {
                match read_credential_file(Path::new(&p)) {
                    Ok(c) => c,
                    Err(e) => exit_with(e),
                }
            } else {
                match read_credential_from_stdin() {
                    Ok(c) => c,
                    Err(e) => exit_with(e),
                }
            };
            let mut wrap_secret = if let Some(p) = arg_value(&args, "--wrap-secret-file") {
                match read_secret_file_hex32(Path::new(&p)) {
                    Ok(s) => s,
                    Err(e) => exit_with(e),
                }
            } else {
                let mut buf = [0u8; 32];
                getrandom::fill(&mut buf).expect("getrandom");
                buf
            };
            let mut recovery_secret = if let Some(p) = arg_value(&args, "--recovery-secret-file") {
                match read_secret_file_hex32(Path::new(&p)) {
                    Ok(s) => s,
                    Err(e) => exit_with(e),
                }
            } else {
                let mut buf = [0u8; 32];
                getrandom::fill(&mut buf).expect("getrandom");
                buf
            };
            let confirm = arg_flag(&args, "--confirm-recovery-saved")
                || (arg_value(&args, "--recovery-package-out").is_some()
                    && !arg_flag(&args, "--no-confirm"));
            match ClearStore::init_with_secrets(
                &store_path,
                &admin_uid,
                &credential,
                &wrap_secret,
                &recovery_secret,
                confirm,
            ) {
                Ok((store, pkg_bytes)) => {
                    if let Some(pkg_out) = arg_value(&args, "--recovery-package-out") {
                        if let Err(e) = fs::write(&pkg_out, &pkg_bytes) {
                            exit_with(ClearError::Io(e.to_string()));
                        }
                    }
                    println!(
                        "{}",
                        serde_json::json!({
                            "initialized": true,
                            "instance": hex_encode(&store.instance),
                            "durable_ack_supported": DURABLE_ACK_SUPPORTED,
                        })
                    );
                }
                Err(e) => {
                    zeroize_bytes(&mut credential);
                    zeroize_bytes(&mut wrap_secret);
                    zeroize_bytes(&mut recovery_secret);
                    exit_with(e);
                }
            }
            zeroize_bytes(&mut credential);
            zeroize_bytes(&mut wrap_secret);
            zeroize_bytes(&mut recovery_secret);
        }
        "recover" => {
            let mut recovery_secret = read_secret_arg(&args, "--recovery-secret-file");
            let pkg_path = require_arg(&args, "--recovery-package");
            let pkg_bytes = match fs::read(&pkg_path) {
                Ok(b) => b,
                Err(e) => exit_with(ClearError::Io(e.to_string())),
            };
            let admin_uid = require_arg(&args, "--admin-uid");
            let mut admin_cred = read_auth_credential(&args);
            let mut new_wrap_secret = read_secret_arg(&args, "--new-wrap-secret-file");
            let res = ClearStore::recover_master_wrap(
                &store_path,
                &recovery_secret,
                &pkg_bytes,
                &admin_uid,
                &admin_cred,
                &new_wrap_secret,
            );
            zeroize_bytes(&mut recovery_secret);
            zeroize_bytes(&mut admin_cred);
            zeroize_bytes(&mut new_wrap_secret);
            match res {
                Ok(instance) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "recovered": true,
                            "instance": hex_encode(&instance),
                        })
                    );
                }
                Err(e) => exit_with(e),
            }
        }
        "serve" => {
            let mut wrap_secret = read_secret_arg(&args, "--wrap-secret-file");
            let coalesce_bytes = arg_value(&args, "--coalesce-bytes")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(coalesce::DEFAULT_COALESCE_BYTES);
            let coalesce_delay_ms = arg_value(&args, "--coalesce-delay-ms")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(coalesce::DEFAULT_COALESCE_DELAY_MS);
            let cfg = coalesce::CoalesceConfig::with_params(coalesce_bytes, coalesce_delay_ms);
            #[cfg(unix)]
            let res = ipc::serve_unix_with_config(&store_path, &wrap_secret, cfg);
            #[cfg(windows)]
            let res = ipc::serve_windows(&store_path, &wrap_secret);
            zeroize_bytes(&mut wrap_secret);
            if let Err(e) = res {
                exit_with(e);
            }
        }
        "append" => {
            let (auth_uid, auth_kind, credential) = parse_auth(&args, "service");
            let kind = require_arg(&args, "--kind");
            let name = require_arg(&args, "--name");
            let expected: u64 = require_arg(&args, "--expected-generation")
                .parse()
                .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("expected-generation".into())));
            let operation_id = require_arg(&args, "--operation-id");
            let input_path = arg_value(&args, "--input").unwrap_or_else(|| "-".into());
            let mut input = if input_path == "-" {
                let mut buf = Vec::new();
                if let Err(e) = std::io::stdin().lock().read_to_end(&mut buf) {
                    exit_with(ClearError::Io(e.to_string()));
                }
                buf
            } else {
                match fs::read(&input_path) {
                    Ok(b) => b,
                    Err(e) => exit_with(ClearError::Io(e.to_string())),
                }
            };
            let req = IpcRequest {
                method: "append".into(),
                auth_uid,
                auth_kind,
                credential,
                kind: Some(kind),
                name: Some(name),
                expected_generation: Some(expected),
                operation_id: Some(operation_id),
                uid: None,
                new_credential: None,
                body_len: input.len(),
            };
            let (resp, _) = run_ipc_and_print(&store_path, &req, Some(&input));
            zeroize_bytes(&mut input);
            if let Some(res) = resp.result {
                println!("{}", serde_json::to_string(&res).unwrap());
            }
        }
        "export" => {
            let (auth_uid, auth_kind, credential) = parse_auth(&args, "admin");
            let kind = require_arg(&args, "--kind");
            let name = require_arg(&args, "--name");
            let output_path = arg_value(&args, "--output");
            let overwrite = arg_flag(&args, "--overwrite");
            if let Some(ref p) = output_path {
                if p != "-" && Path::new(p).exists() && !overwrite {
                    exit_with(ClearError::InvalidArgument(
                        "output file exists (use --overwrite)".into(),
                    ));
                }
            }
            let req = IpcRequest {
                method: "export".into(),
                auth_uid,
                auth_kind,
                credential,
                kind: Some(kind),
                name: Some(name),
                expected_generation: None,
                operation_id: None,
                uid: None,
                new_credential: None,
                body_len: 0,
            };
            let (_, body_opt) = run_ipc_and_print(&store_path, &req, None);
            let mut data = body_opt.unwrap_or_default();
            if let Some(p) = output_path {
                if p == "-" {
                    if let Err(e) = std::io::stdout().lock().write_all(&data) {
                        zeroize_bytes(&mut data);
                        exit_with(ClearError::Io(e.to_string()));
                    }
                } else if let Err(e) = fs::write(&p, &data) {
                    zeroize_bytes(&mut data);
                    exit_with(ClearError::Io(e.to_string()));
                }
            } else if let Err(e) = std::io::stdout().lock().write_all(&data) {
                zeroize_bytes(&mut data);
                exit_with(ClearError::Io(e.to_string()));
            }
            zeroize_bytes(&mut data);
        }
        "refresh" | "zeroize" => {
            let (auth_uid, auth_kind, credential) = parse_auth(&args, "admin");
            let kind = require_arg(&args, "--kind");
            let name = require_arg(&args, "--name");
            let expected: u64 = require_arg(&args, "--expected-generation")
                .parse()
                .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("expected-generation".into())));
            let operation_id = require_arg(&args, "--operation-id");
            let req = IpcRequest {
                method: "refresh".into(),
                auth_uid,
                auth_kind,
                credential,
                kind: Some(kind),
                name: Some(name),
                expected_generation: Some(expected),
                operation_id: Some(operation_id),
                uid: None,
                new_credential: None,
                body_len: 0,
            };
            let (resp, _) = run_ipc_and_print(&store_path, &req, None);
            if let Some(res) = resp.result {
                println!("{}", serde_json::to_string(&res).unwrap());
            }
        }
        "verify" => {
            let (auth_uid, auth_kind, credential) = parse_auth(&args, "admin");
            let kind = require_arg(&args, "--kind");
            let name = require_arg(&args, "--name");
            let req = IpcRequest {
                method: "verify".into(),
                auth_uid,
                auth_kind,
                credential,
                kind: Some(kind),
                name: Some(name),
                expected_generation: None,
                operation_id: None,
                uid: None,
                new_credential: None,
                body_len: 0,
            };
            let _ = run_ipc_and_print(&store_path, &req, None);
            println!("verified");
        }
        "status" => {
            let (auth_uid, auth_kind, credential) = parse_auth(&args, "service");
            let kind = require_arg(&args, "--kind");
            let name = require_arg(&args, "--name");
            let req = IpcRequest {
                method: "status".into(),
                auth_uid,
                auth_kind,
                credential,
                kind: Some(kind),
                name: Some(name),
                expected_generation: None,
                operation_id: None,
                uid: None,
                new_credential: None,
                body_len: 0,
            };
            let (resp, _) = run_ipc_and_print(&store_path, &req, None);
            if let Some(res) = resp.result {
                println!("{}", serde_json::to_string(&res).unwrap());
            }
        }
        "receipt" => {
            let (auth_uid, auth_kind, credential) = parse_auth(&args, "service");
            let kind = require_arg(&args, "--kind");
            let name = require_arg(&args, "--name");
            let operation_id = require_arg(&args, "--operation-id");
            let req = IpcRequest {
                method: "receipt".into(),
                auth_uid,
                auth_kind,
                credential,
                kind: Some(kind),
                name: Some(name),
                expected_generation: None,
                operation_id: Some(operation_id),
                uid: None,
                new_credential: None,
                body_len: 0,
            };
            let (resp, _) = run_ipc_and_print(&store_path, &req, None);
            if let Some(res) = resp.result {
                println!("{}", serde_json::to_string(&res).unwrap());
            }
        }
        "users" => {
            let (auth_uid, auth_kind, credential) = parse_auth(&args, "admin");
            let req = match sub_cmd {
                "list" => IpcRequest {
                    method: "users_list".into(),
                    auth_uid,
                    auth_kind,
                    credential,
                    kind: None,
                    name: None,
                    expected_generation: None,
                    operation_id: None,
                    uid: None,
                    new_credential: None,
                    body_len: 0,
                },
                "add" => {
                    let uid = require_arg(&args, "--uid");
                    let expected: u64 = require_arg(&args, "--expected-generation")
                        .parse()
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("expected-generation".into())));
                    let op_id = require_arg(&args, "--operation-id");
                    let mut nc = read_new_credential(&args);
                    let nc_str = String::from_utf8(nc.clone())
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("utf8".into())));
                    zeroize_bytes(&mut nc);
                    IpcRequest {
                        method: "users_add".into(),
                        auth_uid,
                        auth_kind,
                        credential,
                        kind: None,
                        name: None,
                        expected_generation: Some(expected),
                        operation_id: Some(op_id),
                        uid: Some(uid),
                        new_credential: Some(nc_str),
                        body_len: 0,
                    }
                }
                "update" => {
                    let uid = require_arg(&args, "--uid");
                    let expected: u64 = require_arg(&args, "--expected-generation")
                        .parse()
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("expected-generation".into())));
                    let op_id = require_arg(&args, "--operation-id");
                    let mut nc = read_new_credential(&args);
                    let nc_str = String::from_utf8(nc.clone())
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("utf8".into())));
                    zeroize_bytes(&mut nc);
                    IpcRequest {
                        method: "users_update".into(),
                        auth_uid,
                        auth_kind,
                        credential,
                        kind: None,
                        name: None,
                        expected_generation: Some(expected),
                        operation_id: Some(op_id),
                        uid: Some(uid),
                        new_credential: Some(nc_str),
                        body_len: 0,
                    }
                }
                "remove" => {
                    let uid = require_arg(&args, "--uid");
                    let expected: u64 = require_arg(&args, "--expected-generation")
                        .parse()
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("expected-generation".into())));
                    let op_id = require_arg(&args, "--operation-id");
                    IpcRequest {
                        method: "users_remove".into(),
                        auth_uid,
                        auth_kind,
                        credential,
                        kind: None,
                        name: None,
                        expected_generation: Some(expected),
                        operation_id: Some(op_id),
                        uid: Some(uid),
                        new_credential: None,
                        body_len: 0,
                    }
                }
                _ => exit_with(ClearError::InvalidArgument("unknown users subcommand".into())),
            };
            let (resp, _) = run_ipc_and_print(&store_path, &req, None);
            if let Some(res) = resp.result {
                println!("{}", serde_json::to_string(&res).unwrap());
            }
        }
        "services" => {
            let (auth_uid, auth_kind, credential) = parse_auth(&args, "admin");
            let req = match sub_cmd {
                "list" => IpcRequest {
                    method: "services_list".into(),
                    auth_uid,
                    auth_kind,
                    credential,
                    kind: None,
                    name: None,
                    expected_generation: None,
                    operation_id: None,
                    uid: None,
                    new_credential: None,
                    body_len: 0,
                },
                "add" => {
                    let uid = require_arg(&args, "--uid");
                    let expected: u64 = require_arg(&args, "--expected-generation")
                        .parse()
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("expected-generation".into())));
                    let op_id = require_arg(&args, "--operation-id");
                    let mut nc = read_new_credential(&args);
                    let nc_str = String::from_utf8(nc.clone())
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("utf8".into())));
                    zeroize_bytes(&mut nc);
                    IpcRequest {
                        method: "services_add".into(),
                        auth_uid,
                        auth_kind,
                        credential,
                        kind: None,
                        name: None,
                        expected_generation: Some(expected),
                        operation_id: Some(op_id),
                        uid: Some(uid),
                        new_credential: Some(nc_str),
                        body_len: 0,
                    }
                }
                "update" => {
                    let uid = require_arg(&args, "--uid");
                    let expected: u64 = require_arg(&args, "--expected-generation")
                        .parse()
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("expected-generation".into())));
                    let op_id = require_arg(&args, "--operation-id");
                    let mut nc = read_new_credential(&args);
                    let nc_str = String::from_utf8(nc.clone())
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("utf8".into())));
                    zeroize_bytes(&mut nc);
                    IpcRequest {
                        method: "services_update".into(),
                        auth_uid,
                        auth_kind,
                        credential,
                        kind: None,
                        name: None,
                        expected_generation: Some(expected),
                        operation_id: Some(op_id),
                        uid: Some(uid),
                        new_credential: Some(nc_str),
                        body_len: 0,
                    }
                }
                "revoke" | "remove" => {
                    let uid = require_arg(&args, "--uid");
                    let expected: u64 = require_arg(&args, "--expected-generation")
                        .parse()
                        .unwrap_or_else(|_| exit_with(ClearError::InvalidArgument("expected-generation".into())));
                    let op_id = require_arg(&args, "--operation-id");
                    IpcRequest {
                        method: "services_revoke".into(),
                        auth_uid,
                        auth_kind,
                        credential,
                        kind: None,
                        name: None,
                        expected_generation: Some(expected),
                        operation_id: Some(op_id),
                        uid: Some(uid),
                        new_credential: None,
                        body_len: 0,
                    }
                }
                _ => exit_with(ClearError::InvalidArgument("unknown services subcommand".into())),
            };
            let (resp, _) = run_ipc_and_print(&store_path, &req, None);
            if let Some(res) = resp.result {
                println!("{}", serde_json::to_string(&res).unwrap());
            }
        }
        _ => {
            eprintln!("unknown command");
            std::process::exit(2);
        }
    }
}
