# COSM-CLEAR-IMPLEMENT-002 実装是正・独立製品検証報告書

- WORK_ID: `COSM-CLEAR-IMPLEMENT-002`
- BASE_COMMIT: `c7b5c4e53ac22e63472d37507bec9904a89f87b9`
- リポジトリ: `elementary-particles-Man/COSM-CLEAR`
- 設計正本: `docs/COSM-CLEAR_OS非依存版_設計書_Rev3(2).md`（設計変更なし）
- 依存: `aes-gcm 0.10`, `hkdf 0.12`, `sha2 0.10`, `hmac 0.12`, `ruzstd 0.9.1`, `serde`/`serde_json 1.0`, `getrandom 0.3`（C 実装・`zstd-sys`・外部システム依存ゼロ）

## 1. 是正内容（R1〜R4）

### R1: 認証・権限・操作経路
- 全通常操作（`append` / `export` / `refresh` / `zeroize` / `verify` / `status` / `receipt` / `users` / `services`）の CLI 経路を IPC に統一。
- 環境変数による秘密入力（旧 `CLEAR_RECOVERY_SECRET_HEX`）を完全廃止し、`--credential-file` / `--credential-stdin` / `--wrap-secret-file` / `--recovery-secret-file` の保護入力のみに限定。
- 通常操作での復旧秘密要求を廃止（常駐 `serve` が `wrap_secret` でアンラップした主鍵を保持）。
- 管理者（`admin`）と追記サービス（`service`）を別名前空間化し、HMAC-SHA256 検証値に kind バイトを含めて定数時間比較。
- `users list/add/update/remove`、`services list/add/update/revoke` を実装し、`control/users.AES` の意図付き原子的単一ファイル更新を適用。
- `init` をステージングディレクトリ作成＋復旧パッケージ発行＋保管確認＋no-replace 公開に是正。
- `recover`（オフライン専用排他・既存管理資格照合必須・`keys/master.wrap` 単独再ラップ）を実装。

### R2: Intent・確定・復旧
- `IntentRecord` に旧新世代・存在状態・SHA-256 を記録し、一時ファイル名に正規 ID を含めて同一ディレクトリ衝突を解消。
- `publish_intent` を排他作成＋`hard_link`/`unlink`（no-replace）＋親 dir 同期に是正。
- 意図公開後の置換・同期・削除失敗を無視せず `ClearError::UnknownCommit`（exit 8）として返却。
- `recover_intents` に Rev.3 §5 の全状態機械（旧旧・新旧・新新・旧新・不一致・`EMPTY -> EMPTY`・新規作成・一時ファイル欠落/破損・意図認証不良・孤立一時除去・`control/users.intent.AES`）を完全実装。
- 不整合領域を `.quarantined` マーカーで隔離し、他ログへの非波及を保証。
- `refresh` で旧ログの AEAD 認証を実行（Zstd 展開なし）。
- `receipt` で `append` の `added_bytes` を正確に保持。
- `ALREADY_COMMITTED` で `operation_id`・主体・種別・期待世代の一致を検証。

### R3: IPC
- 報告書と実装のフレーム形式不一致を解消し、`[u32 BE length][payload]` 長さ付きフレームに統一（候補契約・P0 未固定であることを明記）。
- 認証前の無制限 `read_line` を完全排除し、同時接続 `8`、認証前ヘッダ最大 `4 KiB`、待機ヘッダ総量 `32 KiB`、認証期限 `5 秒`、認証前本文受信・確保禁止を実装。
- `append` は単一実行枠取得→現在資格照合→`{"ok":true,"ready":true}` 許可応答の後にのみ本文（最大 `64 MiB`、無進捗 `5 秒`・総受信 `60 秒`）を受信。
- Linux UDS（mode `0600`、`flock` 排他）の実通信・二重起動・権限分離・失効即反映・過大ヘッダ拒否を試験済み。
- Windows Named Pipe サーバー／クライアント（`src/ipc.rs` `win_pipe`）を実装しクロスビルド済み。Windows の `durable ACK` は Rev.3 §5 に従い `DURABLE_ACK_SUPPORTED = false` とし提供しない。

### R4: 共通実装核・性能測定
- `parse_header` の `checked_add` オーバーフロー対策、`instance` および期待 `id` の厳密照合、JSON 重複キー拒否、`#[serde(deny_unknown_fields)]`、Zstd window 上限検査、バッファゼロ化を実装。
- 標準 `zstd` CLI との双方向互換および単一フレーム余剰データ拒否を検証。
- 容量上限案（1GiB/ログ, 64MiB/追記 等）は未承認候補値として明記。
- 実測（Linux Release、1,114,112 bytes 入力、IPC + fsync + dir sync 込み）:
  - 封緘後サイズ: `1,029` bytes、`refresh` 後: `0` bytes
  - `append`: `9.52 ms` / `verify`: `2.75 ms` / `export`: `2.89 ms` / `refresh`: `1.35 ms`
  - デーモンメモリ: `VmRSS: 4,456 kB` / `VmHWM: 7,100 kB`

## 2. 検証結果（R5）

- `cargo test --offline`: 全 **21 テスト PASS**（`lib` 5 + `intent_recovery` 11 + `acceptance` 5）
- Linux Release ビルド: PASS（警告ゼロ、`target/release/clear` 903 KB）
- Windows Release クロスビルド: PASS（`target/x86_64-pc-windows-gnu/release/clear.exe` 826 KB）、Wine `clear.exe version` exit 0
- `docs/REQUIREMENTS_TRACEABILITY.md`, `docs/EXTERNAL_CONTRACT.md`, `docs/OPERATION_MANUAL.md` 更新済み

## 3. 未実施・未確定項目

- Windows 実機 Named Pipe 通信試験: 未実施（クロスビルド＋Wine 起動確認のみ）
- Windows NTFS 電源断永続性検証（durable ACK）: 未成立のため無効
- Linux 実機電源断試験: 未実施
- `CompressionLevel::Default`（`ruzstd 0.9.1` 未実装のため `Fastest` を使用）: 未承認候補
- IPC バイナリフレーム詳細・容量上限値: P0 未固定の候補契約
