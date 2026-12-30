# COSM-CLEAR-IMPLEMENT-007 CMG 統合・96bit 単調カウンタ Nonce 確定報告書

- WORK_ID: `COSM-CLEAR-IMPLEMENT-007`
- リポジトリ: `elementary-particles-Man/COSM-CLEAR`
- BASE_COMMIT: `36388934e3805d1d95a81c0e9aeffc1ceff108fe`
- 参照正本: `COSM-CSE-Guard/crates/cse-secret-region`（`CmgSecretStore` / `CmgRotationWorker`）
- `COSM-Relay` 本体: 無改変
- 決裁反映:
  - SSD 内部ライトバッファ 50% 活用目標: **撤回**
  - Windows ネイティブ実装・検証: 今回の受入条件から **除外**（当面 WSL2 Linux 版想定）
  - `AES-256-GCM` および共通 CLEAR 鍵: **維持**

## 1. CMG 統合（`src/key_guard.rs`）

- `Cargo.toml` の Linux ターゲット依存に `cse-secret-region`（path 依存）および `zeroize = "1.8"` を追加。
- `ClearStore` から `master: [u8; 32]` を完全除去し、`key_guard: ClearKeyGuard`（`memfd_secret` + `SHAKE256`/`XOR` 100..=200ms A/B 非平文自動ローテーション）へ置換。
- `ClearStore::master_for_test()` を **完全撤去**。代わりに鍵バイト列を返さないスコープ実行 API `with_key_scope<R, F: FnOnce(&[u8; 32]) -> R>` のみ提供。
- `ClearKeyGuard` は `Clone`/`Serialize`/`Deserialize` 非実装、`Debug` 出力は `<REDACTED>`。
- CMG 利用不能時は通常 RAM フォールバックを行わず `ClearError::CmgUnavailable`（exit 5）で fail-closed。
- 実機検証済み保護状態:
  - `classification=DumpResistant`（ハードウェア強隔離ではない）
  - `memfd_secret=true`
  - `madv_dontdump=true`
  - `pr_set_dumpable_zero=true`
  - `mlock=false`（非特権 `RLIMIT_MEMLOCK` 環境下のため）
- **暗号ライブラリ内部寿命監査**: `aes-gcm 0.10` の `Aes256Gcm` 鍵スケジュールは `zeroize` feature 非有効時にスタック上へ一時コピーが残る可能性があるため、保護スコープ終了時に `key.zeroize()` を実施済み。ライブラリ内部の完全な鍵スケジュールゼロ化は後続監査項目として記録。

## 2. 96bit 単調カウンタ Nonce 確定（A08 完了、`src/nonce_alloc.rs`）

- `keys/nonce.state.AES` に `NonceStateFile { version: 1, instance, key_epoch, reserved_end }` を AEAD 封緘で永続化。
- **初期予約単位**: `NONCE_RESERVE_CHUNK = 65,536`。
- 暗号化開始前に新範囲の永続化（排他作成 → `fsync` → `fsync_dir` → `atomic_replace` → `fsync` → `fsync_dir`）を完了。
- **再起動・強制終了時**: `next` を常に永続済み `reserved_end` から開始し、前回起動の未使用予約値を **一切再利用しない**。
- **並行処理**: `Mutex<AllocState>` で直列化（複数宛先並行スレッドで重複ゼロ）。
- **破損・枯渇時**: `keys/nonce.state.AES` 破損・認証不良時は `ClearStore::open` で fail-closed。96bit 枯渇時は `ClearError::NonceExhausted`（exit 5）で暗号化前に拒否。
- **旧 `CLEAR003`（ランダム Nonce）互換**: 復号はヘッダ内 `nonce` を使用するため既存原本は無断変換せず読出し可能。
- **保証範囲**: 単一ファイル破損・旧世代への部分差替えは AEAD タグ・`instance` で検出。保存領域全体（ログと `nonce.state.AES`）の同時巻き戻しは外部情報なしでは検出不可（保証外）。

## 3. 試験・ビルド結果

- `cargo test --offline -- --nocapture`: **44 passed / 0 failed**
  - `lib`: 5 passed
  - `acceptance`: 5 passed
  - `intent_recovery`: 11 passed
  - `rev4_append_only`: 7 passed
  - `rev5_audit_and_coalesce`: 6 passed
  - `rev6_coalesce_ipc`: 5 passed
  - `rev7_cmg_and_nonce`: 5 passed
    - `cmg_memfd_secret_dump_resistant_is_active_and_redacted`
    - `nonce_skips_unused_reservations_on_restart_and_crosses_chunk_boundary`
    - `nonce_exhaustion_fails_closed`
    - `nonce_state_corruption_fails_closed_on_open`
    - `concurrent_multi_destination_nonces_have_zero_duplicates` (8 スレッド × 100 = 800 件重複ゼロ)
- Linux Release ビルド（`target/release/clear`, 1.1 MB）: **PASS**（`cosm-clear` 警告ゼロ；依存 `cse-secret-region` 側に既存 `dead_code` 警告 1 件あり）
- 既存 `COSM-Relay` UDS アダプタ互換試験（Relay 本体無改変）: **2 passed / 0 failed**（200 連続実 CLEAR UDS 永続追記 `84.37 ms`, 平均 `0.42 ms/op`）

## 4. 今回の受入条件と後続工程の分離

- **今回成立（PASS）**: Linux `memfd_secret` + CMG 統合（`DumpResistant`）、`master_for_test` 撤去、96bit 単調カウンタ Nonce 範囲予約・永続化・再起動スキップ・並行重複ゼロ・枯渇/破損 fail-closed、全 44 回帰試験、Linux Release ビルド。
- **後続工程（今回の受入条件外）**:
  - WSL2 実環境での `memfd_secret` / CMG 利用可否検査（本環境はネイティブ Debian Linux）。
  - `aes-gcm` 内部鍵スケジュールのゼロ化強化（`zeroize` feature 評価）。
  - 物理電源断試験。
  - MLA 登録・Verify（環境内接続不可のため ADMIN 側登録用に報告書パスと SHA-256 を添付）。
