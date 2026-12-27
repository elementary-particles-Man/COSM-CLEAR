use cosm_clear::*;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter().position(|a| a == key).and_then(|i| args.get(i + 1).cloned())
}

fn arg_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "version" {
        println!("clear 0.1.0");
        println!("Usage: clear <init|append|export|refresh|verify|status|receipt|users-add|users-remove|serve> ...");
        return;
    }
    let store_path = PathBuf::from(arg_value(&args, "--store").unwrap_or_else(|| ".clear".into()));
    match args[0].as_str() {
        "init" => {
            let admin_uid = arg_value(&args, "--admin-uid").unwrap_or_else(|| "admin".into());
            let credential = read_credential_from_stdin().unwrap_or_default();
            let recovery = random_recovery_secret();
            match ClearStore::init(&store_path, &admin_uid, &credential, &recovery) {
                Ok(store) => {
                    println!("initialized instance {}", hex_encode(&store.instance));
                    println!("recovery_secret_hex={}", hex_encode(&recovery));
                }
                Err(e) => exit_with(e),
            }
        }
        "append" => {
            let kind = if arg_value(&args, "--kind").as_deref() == Some("process") {
                Kind::Process
            } else {
                Kind::Mcp
            };
            let name = arg_value(&args, "--name").unwrap_or_default();
            let expected = arg_value(&args, "--expected-generation")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let operation_id = arg_value(&args, "--operation-id").unwrap_or_else(|| "op".into());
            let input_path = arg_value(&args, "--input").unwrap_or_else(|| "-".into());
            let input = if input_path == "-" {
                let mut buf = Vec::new();
                std::io::stdin().lock().read_to_end(&mut buf).unwrap();
                buf
            } else {
                fs::read(&input_path).unwrap_or_default()
            };
            let recovery = recovery_secret_from_env_or_stdin();
            match ClearStore::open(&store_path, &recovery) {
                Ok(store) => {
                    let id = CanonicalId::new(kind, name.as_bytes()).unwrap();
                    match store.append(&id, &input, expected, &operation_id, "cli") {
                        Ok(receipt) => println!("{}", serde_json::to_string(&receipt).unwrap()),
                        Err(e) => exit_with(e),
                    }
                }
                Err(e) => exit_with(e),
            }
        }
        "export" => {
            let kind = if arg_value(&args, "--kind").as_deref() == Some("process") {
                Kind::Process
            } else {
                Kind::Mcp
            };
            let name = arg_value(&args, "--name").unwrap_or_default();
            let recovery = recovery_secret_from_env_or_stdin();
            match ClearStore::open(&store_path, &recovery) {
                Ok(store) => {
                    let id = CanonicalId::new(kind, name.as_bytes()).unwrap();
                    match store.export(&id) {
                        Ok(data) => {
                            if let Some(out) = arg_value(&args, "--output") {
                                let _ = fs::write(out, &data);
                            } else {
                                std::io::stdout().lock().write_all(&data).unwrap();
                            }
                        }
                        Err(e) => exit_with(e),
                    }
                }
                Err(e) => exit_with(e),
            }
        }
        "refresh" => {
            let kind = if arg_value(&args, "--kind").as_deref() == Some("process") {
                Kind::Process
            } else {
                Kind::Mcp
            };
            let name = arg_value(&args, "--name").unwrap_or_default();
            let expected = arg_value(&args, "--expected-generation")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let operation_id = arg_value(&args, "--operation-id").unwrap_or_else(|| "op".into());
            let recovery = recovery_secret_from_env_or_stdin();
            match ClearStore::open(&store_path, &recovery) {
                Ok(store) => {
                    let id = CanonicalId::new(kind, name.as_bytes()).unwrap();
                    match store.refresh(&id, expected, &operation_id, "cli") {
                        Ok(receipt) => println!("{}", serde_json::to_string(&receipt).unwrap()),
                        Err(e) => exit_with(e),
                    }
                }
                Err(e) => exit_with(e),
            }
        }
        "verify" => {
            let kind = if arg_value(&args, "--kind").as_deref() == Some("process") {
                Kind::Process
            } else {
                Kind::Mcp
            };
            let name = arg_value(&args, "--name").unwrap_or_default();
            let recovery = recovery_secret_from_env_or_stdin();
            match ClearStore::open(&store_path, &recovery) {
                Ok(store) => {
                    let id = CanonicalId::new(kind, name.as_bytes()).unwrap();
                    match store.verify(&id) {
                        Ok(()) => println!("verified"),
                        Err(e) => exit_with(e),
                    }
                }
                Err(e) => exit_with(e),
            }
        }
        "status" => {
            let kind = if arg_value(&args, "--kind").as_deref() == Some("process") {
                Kind::Process
            } else {
                Kind::Mcp
            };
            let name = arg_value(&args, "--name").unwrap_or_default();
            let recovery = recovery_secret_from_env_or_stdin();
            match ClearStore::open(&store_path, &recovery) {
                Ok(store) => {
                    let id = CanonicalId::new(kind, name.as_bytes()).unwrap();
                    match store.status(&id) {
                        Ok(s) => println!("{}", serde_json::to_string(&s).unwrap()),
                        Err(e) => exit_with(e),
                    }
                }
                Err(e) => exit_with(e),
            }
        }
        "receipt" => {
            let kind = if arg_value(&args, "--kind").as_deref() == Some("process") {
                Kind::Process
            } else {
                Kind::Mcp
            };
            let name = arg_value(&args, "--name").unwrap_or_default();
            let operation_id = arg_value(&args, "--operation-id").unwrap_or_default();
            let recovery = recovery_secret_from_env_or_stdin();
            match ClearStore::open(&store_path, &recovery) {
                Ok(store) => {
                    let id = CanonicalId::new(kind, name.as_bytes()).unwrap();
                    match store.receipt(&id, &operation_id) {
                        Ok(r) => println!("{}", serde_json::to_string(&r).unwrap()),
                        Err(e) => exit_with(e),
                    }
                }
                Err(e) => exit_with(e),
            }
        }
        "users-add" => {
            let uid = arg_value(&args, "--uid").unwrap_or_default();
            let kind = arg_value(&args, "--kind").unwrap_or_else(|| "service".into());
            let expected = arg_value(&args, "--expected-generation")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let credential = read_credential_from_stdin().unwrap_or_default();
            let recovery = recovery_secret_from_env_or_stdin();
            match ClearStore::open(&store_path, &recovery) {
                Ok(store) => match store.add_user(&uid, &kind, &credential, expected, "op") {
                    Ok(users) => println!("{}", serde_json::to_string(&users).unwrap()),
                    Err(e) => exit_with(e),
                },
                Err(e) => exit_with(e),
            }
        }
        "users-remove" => {
            let uid = arg_value(&args, "--uid").unwrap_or_default();
            let expected = arg_value(&args, "--expected-generation")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let recovery = recovery_secret_from_env_or_stdin();
            match ClearStore::open(&store_path, &recovery) {
                Ok(store) => match store.remove_user(&uid, expected, "op") {
                    Ok(users) => println!("{}", serde_json::to_string(&users).unwrap()),
                    Err(e) => exit_with(e),
                },
                Err(e) => exit_with(e),
            }
        }
        "serve" => {
            #[cfg(unix)]
            serve_unix(&store_path);
            #[cfg(not(unix))]
            {
                eprintln!("named-pipe IPC is not yet implemented on this platform");
                std::process::exit(11);
            }
        }
        _ => {
            eprintln!("unknown command");
            std::process::exit(2);
        }
    }
}

fn exit_with(e: ClearError) -> ! {
    eprintln!("error: {:?}", e);
    std::process::exit(e.exit_code());
}

fn random_recovery_secret() -> [u8; 32] {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn recovery_secret_from_env_or_stdin() -> [u8; 32] {
    if let Ok(hex) = env::var("CLEAR_RECOVERY_SECRET_HEX") {
        if let Ok(bytes) = hex_decode(&hex) {
            if bytes.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                return out;
            }
        }
    }
    // Fallback: read 32 bytes from stdin (not used in automated tests).
    let mut buf = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut buf);
    let mut out = [0u8; 32];
    out[..buf.len().min(32)].copy_from_slice(&buf[..buf.len().min(32)]);
    out
}

#[cfg(unix)]
fn serve_unix(store_path: &PathBuf) {
    use std::os::unix::net::UnixListener;
    let socket = store_path.join("ipc.sock");
    let listener = UnixListener::bind(&socket).expect("bind ipc");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            continue;
        }
        let response = handle_ipc(store_path, &line);
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.write_all(b"\n");
    }
}

#[cfg(unix)]
fn handle_ipc(store_path: &PathBuf, line: &str) -> String {
    let Ok(req): Result<serde_json::Value, _> = serde_json::from_str(line.trim()) else {
        return r#"{"ok":false,"error":"invalid json"}"#.to_string();
    };
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(serde_json::Value::Null);
    let kind = if params.get("kind").and_then(|v| v.as_str()) == Some("process") {
        Kind::Process
    } else {
        Kind::Mcp
    };
    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let recovery_hex = params.get("recovery_secret_hex").and_then(|v| v.as_str()).unwrap_or("");
    let Ok(recovery_bytes) = hex_decode(recovery_hex) else {
        return r#"{"ok":false,"error":"bad recovery secret"}"#.to_string();
    };
    if recovery_bytes.len() != 32 {
        return r#"{"ok":false,"error":"bad recovery secret length"}"#.to_string();
    }
    let mut recovery = [0u8; 32];
    recovery.copy_from_slice(&recovery_bytes);
    let Ok(store) = ClearStore::open(store_path, &recovery) else {
        return r#"{"ok":false,"error":"open failed"}"#.to_string();
    };
    let Ok(id) = CanonicalId::new(kind, name.as_bytes()) else {
        return r#"{"ok":false,"error":"invalid id"}"#.to_string();
    };
    match method {
        "append" => {
            let expected = params.get("expected_generation").and_then(|v| v.as_u64()).unwrap_or(0);
            let operation_id = params.get("operation_id").and_then(|v| v.as_str()).unwrap_or("");
            let input = params.get("input_base64").and_then(|v| v.as_str()).unwrap_or("");
            let Ok(input_bytes) = base64_decode(input) else {
                return r#"{"ok":false,"error":"bad base64"}"#.to_string();
            };
            match store.append(&id, &input_bytes, expected, operation_id, "ipc") {
                Ok(r) => format!("{{\"ok\":true,\"result\":{}}}", serde_json::to_string(&r).unwrap()),
                Err(e) => format!("{{\"ok\":false,\"error\":{:?},\"code\":{}}}", e, e.exit_code()),
            }
        }
        "verify" => match store.verify(&id) {
            Ok(()) => r#"{"ok":true}"#.to_string(),
            Err(e) => format!("{{\"ok\":false,\"error\":{:?},\"code\":{}}}", e, e.exit_code()),
        },
        "status" => match store.status(&id) {
            Ok(s) => format!("{{\"ok\":true,\"result\":{}}}", serde_json::to_string(&s).unwrap()),
            Err(e) => format!("{{\"ok\":false,\"error\":{:?},\"code\":{}}}", e, e.exit_code()),
        },
        _ => r#"{"ok":false,"error":"unknown method"}"#.to_string(),
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    let mut vals = Vec::new();
    for c in input.as_bytes() {
        let v = match c {
            b'A'..=b'Z' => *c - b'A',
            b'a'..=b'z' => *c - b'a' + 26,
            b'0'..=b'9' => *c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return Err(()),
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let n = chunk.len();
        let v0 = chunk[0];
        let v1 = *chunk.get(1).unwrap_or(&0);
        let v2 = *chunk.get(2).unwrap_or(&0);
        let v3 = *chunk.get(3).unwrap_or(&0);
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
        if n > 2 {
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
        }
        if n > 3 {
            out.push((((v2 & 0x03) << 6) | v3) as u8);
        }
    }
    Ok(out)
}
