# Rev.3 要求・実装・試験対応表

| Rev.3 要求 | 実装 | 試験 | 状態 |
|---|---|---|---|
| CLEAR002 v2 封緘（magic/version/用途/ID長/展開長/暗号文長/salt/nonce） | `src/lib.rs` `encrypt_envelope` / `parse_header` | append/verify/export roundtrip | PASS |
| HKDF-SHA256 用途・正規ID区別 | `derive_key` | 往復・改変検出 | PASS |
| AES-256-GCM（96bit nonce, 128bit tag, ヘッダ AAD） | `Aes256Gcm` | 改変検出 | PASS |
| 標準 Zstd 単一フレーム、辞書なし | `ruzstd` `CompressionLevel::Fastest`（Default は ruzstd 0.9.1 で未実装のため） | 往復 | PASS（互換性は Fastest のみ） |
| 正規ログID（kind u8, name_len u32 BE, name 1〜100） | `CanonicalId` | InvalidId 拒否 | PASS |
| 領域構造 keys/master.wrap, control/users.AES, logs/{mcp,process}/id-<hex>.AES, .state.AES | `ClearStore::init` | init/append | PASS |
| 世代 CAS・期待世代・operation_id | `append` / `refresh` / `add_user` / `remove_user` | Stale / AlreadyCommitted | PASS |
| 意図公開・復旧（新新・新旧・旧旧・旧新） | `write_intent` / `recover_intents` | `tests/intent_recovery.rs` | PASS（一部組合せのみ） |
| durable receipt | `Receipt` | append 返却 | PASS |
| refresh 厳密 0 バイト化 | `refresh` | EMPTY 状態・export 空 | PASS |
| 認証（HMAC-SHA256 検証値、定数時間比較） | `credential_verifier` / `verify_credential` | 認証失敗拒否 | PASS |
| 管理ユーザ削除拒否 | `remove_user` | 実装済み（試験未追加） | 実装済み |
| Linux UDS IPC | `serve`（長さ付き JSON） | 未試験（手動確認のみ） | PARTIAL |
| Windows Named Pipe | 未実装（`serve` は Unsupported） | クロスビルドのみ | NOT_RUN |
| 容量上限（1GiB/ログ, 64MiB/追記） | `MAX_LOG` / `MAX_APPEND` | 未試験 | 実装済み |
| Windows durable ACK | 未成立（Rev.3 §5 注記通り） | — | NOT_RUN |
| IPC バイナリフレーム | 長さ付き JSON を採用（P0 未固定の候補） | — | 未承認 |
| 圧縮レベル | Fastest 採用（Default 未実装） | — | 未承認 |
