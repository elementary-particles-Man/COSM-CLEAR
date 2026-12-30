# Rev.3 要求・実装・試験対応表（COSM-CLEAR-IMPLEMENT-002 更新）

| Rev.3 要求 | 実装 | 試験 | 状態 |
|---|---|---|---|
| CLEAR002 v2 封緘（magic/version/用途/instance/ID長/展開長/暗号文長/salt/nonce、BE、ヘッダAAD） | `src/lib.rs` `encrypt_envelope` / `parse_header` (`checked_add`・instance/ID長検証) | `tests/acceptance.rs` / `src/lib.rs` | PASS |
| HKDF-SHA256 用途・instance・正規ID区別 | `derive_key` | 往復・クロスログAAD転用拒否 | PASS |
| AES-256-GCM（96bit nonce, 128bit tag, ヘッダ AAD） | `Aes256Gcm` + `decrypt_envelope_checked` | 改変検出・クロスログ転用拒否 | PASS |
| 標準 Zstd 単一フレーム、辞書なし、余剰データ拒否、window上限検査 | `ruzstd 0.9.1` `CompressionLevel::Fastest` + `check_zstd_window_limit` | `standard_zstd_bidirectional_interop`（実 `zstd` CLI 双方向互換） | **PASS（ADMIN承認済み）** |
| JSON 重複キー拒否・未知フィールド拒否 | `reject_duplicate_json_keys` + `#[serde(deny_unknown_fields)]` | `duplicate_json_keys_rejected` | PASS |
| 正規ログID（kind u8, name_len u32 BE, UTF-8 name 1〜100） | `CanonicalId` | `InvalidId` / 名前空間独立性 | PASS |
| 領域構造 keys/master.wrap, keys/recovery.pkg, control/users.AES, logs/{mcp,process}/id-<hex>.{AES,state.AES,intent.AES} | `ClearStore::init_with_secrets`（ステージング + no-replace 公開） | `init_staging_and_recover_contract` | PASS |
| 世代 CAS・期待世代・operation_id・u64 溢れ防止 | `append` / `refresh` / `add_credential` / `update_credential` / `remove_credential` | `namespace_independence_and_aba_rejection` | PASS |
| 意図公開（排他一時作成・no-replace公開・親dir同期） | `publish_intent` / `atomic_publish_noreplace` | `tests/intent_recovery.rs` | PASS |
| 復旧状態機械（旧旧・新旧・新新・旧新・不一致・EMPTY→EMPTY・新規作成・一時ファイル欠落/破損・意図認証不良・孤立一時除去・users.AES単一ファイル） | `recover_intents` / `recover_single_log_intent` / `recover_users_intent` | `tests/intent_recovery.rs`（11試験） | PASS |
| 不整合領域の隔離と他ログ非波及 | `mark_quarantined` / `check_not_quarantined` | `recovery_old_new_quarantines_and_isolates` | PASS |
| 意図公開後の失敗を `UNKNOWN_COMMIT` として返却・削除失敗を無視しない | `remove_file_strict` + `ClearError::UnknownCommit` | 実装済み | PASS |
| durable receipt（`added_bytes` 保持、Windows durable ACK 無効化） | `Receipt` / `DURABLE_ACK_SUPPORTED = cfg!(unix)` | `append_verify_export_roundtrip` / E2E | PASS（Linux）／無効（Windows） |
| refresh 厳密 0 バイト化（Zstd 展開なし・旧ログ AEAD 認証あり） | `refresh` (`verify_log_state_internal(id, false)`) | `refresh_zeroizes_and_reappends` | PASS |
| CLI の IPC 統一・環境変数秘密入力廃止・復旧秘密分離 | `src/main.rs`（`CLEAR_RECOVERY_SECRET_HEX` 廃止） | `unix_ipc_and_cli_e2e_auth_and_limits` | PASS |
| 認証（HMAC-SHA256、kind別名前空間、定数時間比較、存在非漏洩、失効即反映） | `credential_verifier` / `verify_credential` / `authenticate_any` | `credential_verification_and_namespace_separation` / E2E | PASS |
| 最後の管理ユーザ削除拒否 | `remove_credential` | `credential_verification_and_namespace_separation` | PASS |
| `recover` オフライン専用排他（既存管理資格照合必須） | `ClearStore::recover_master_wrap` | `init_staging_and_recover_contract` | PASS |
| Linux UDS IPC（長さ付きフレーム、同時接続8、ヘッダ4KiB、待機32KiB、認証5s、認証前本文禁止、0600、flock排他） | `src/ipc.rs` `serve_unix` / `ipc_call` | `unix_ipc_and_cli_e2e_auth_and_limits` | PASS |
| Windows Named Pipe IPC | `src/ipc.rs` `serve_windows` / `win_pipe` | クロスビルドのみ（Windows実機未試験） | PARTIAL（実機未検証） |
| Windows durable ACK | `DURABLE_ACK_SUPPORTED = false` on Windows | — | 未成立（Rev.3 §5 準拠で提供不可） |
| 容量上限案（1GiB/ログ, 64MiB/追記, 2GiB/封緘, 16KiB/制御, 4MiB/資格, 4096資格, 4096ログ） | `src/lib.rs` 定数（`MAX_LOGS` 新規作成時チェック含む） | 64KiB〜64MiB 実測済み（`HWM=135,984 kB` @ 64MiB） | 未承認（決裁事項） |
| IPC バイナリフレーム詳細 | `[u32 BE len][payload]` + JSON ヘッダ | 実 UDS・12接続中4件 `BUSY`・過大ヘッダ拒否 PASS | 未承認（決裁事項） |
| 実機電源断試験 | 未実施（SIGKILL相当のクラッシュ再起動復旧のみ PASS） | `R3_E2E_SIM_CALLER_SIGKILL_RECOVERY` | NOT_RUN（実機電源断） |
