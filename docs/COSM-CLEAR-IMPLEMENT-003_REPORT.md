# COSM-CLEAR-IMPLEMENT-003 最終監査・検証・決裁資料報告書

- WORK_ID: `COSM-CLEAR-IMPLEMENT-003`
- BASE_COMMIT: `c2c0e4ddb0b002e8f450cf0fc7b231a2df83de15`
- リポジトリ: `elementary-particles-Man/COSM-CLEAR`
- 設計正本: `docs/COSM-CLEAR_OS非依存版_設計書_Rev3(2).md`（SHA-256 `eb9d3c6527485da029003cfcdf2690d910314aeb525007d956375559b0efd638`、無改変保持）
- 前回報告書: `docs/COSM-CLEAR-IMPLEMENT-002_REPORT.md`（SHA-256 `d9a26c69eedd0b11da218a95b140b400ecc9ea654d87b5c58f3fb0c4df6e3d0e`、ADMIN 側で MLA 登録・Verify 済み・再登録不要）
- 承認済み圧縮仕様: **標準 Zstd / `ruzstd 0.9.1` / `CompressionLevel::Fastest`**（ADMIN 承認済み・全運用文書へ反映済み）

## 1. R1 設計準拠最終監査・最小是正

- `src/lib.rs` / `src/ipc.rs` / `src/main.rs` を Rev.3 設計正本および要求対応表と逐条照合。
- 適合済み実装は変更せず、以下 2 点の軽微な安全是正のみ実施:
  1. `recover_users_intent` の隔離マーカー作成を `mark_users_quarantined` へ共通化し、`fsync_file` + `fsync_dir` を確実に実行。
  2. 新規ログ作成時（`expected_generation == 0`）に `MAX_LOGS`（4096 候補）上限チェック `count_logs()` を追加（超過時は該当新規作成のみ `ClearError::Capacity` で拒否）。
- 依存関係: C 実装・`zstd-sys`・COSM-OS / TUFF-DB / CSE / Relay / MLA 実行時依存ゼロ。

## 2. R2 IPC 及び容量契約・実測結果

Linux Release バイナリ（`target/release/clear`）、実 UDS IPC + `fsync` + `dir fsync` 込みで容量段階ベンチマークを実施:

| 条件 | 原本 (bytes) | 封緘後 (bytes) | `append` | `verify` | `export` | `refresh` | 処理後 RSS | ピーク HWM |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `64KiB-comp` | 65,534 | 235 | 1.63 ms | 0.78 ms | 0.78 ms | 0.97 ms | 3,064 kB | 3,064 kB |
| `1MiB-comp` | 1,048,575 | 1,012 | 6.63 ms | 1.64 ms | 2.52 ms | 1.01 ms | 2,956 kB | 7,024 kB |
| `16MiB-comp` | 16,777,200 | 14,212 | 58.67 ms | 9.18 ms | 15.38 ms | 1.32 ms | 21,352 kB | 37,852 kB |
| `64MiB-comp` | 67,108,800 | 56,452 | 212.84 ms | 27.14 ms | 66.60 ms | 1.24 ms | 2,972 kB | 135,984 kB |
| `1MiB-rand` | 1,048,576 | 1,048,735 | 22.92 ms | 3.37 ms | 3.58 ms | 2.29 ms | 6,252 kB | 8,608 kB |

通常ロギング用途の所要資源目安:
- 基礎常駐 RSS: 約 3 MiB
- 64 MiB 単発追記ピーク HWM: 約 136 MiB（原本の約 2.1 倍、処理後は約 3 MiB へ解放）
- 1 GiB ログ上限時の理論全体再圧縮ピーク目安: 約 2.1〜2.5 GiB（Rev.3 §6.1 予算候補 6 GiB 内に収容可能）
- ランダムデータ封緘オーバーヘッド: +159 bytes（ヘッダ + ID + Zstd 最小フレーム + GCM タグ）

### ADMIN 決裁事項（一括提出）
1. **IPC フレーム詳細の正式固定**: `[u32 BE length][payload]` + JSON ヘッダ（最大 4 KiB）→ 認証・単一実行枠取得 → `{"ok":true,"ready":true}` 許可 → 生バイト列本文（最大 64 MiB）→ 応答ヘッダ（+ `export` 本文）。同時接続 8・待機ヘッダ 32 KiB・認証 5 秒・本文無進捗 5 秒/総受信 60 秒・出力無進捗 5 秒/総出力 120 秒。
2. **容量上限候補値の正式承認**: 原本 1 GiB/ログ、追記 64 MiB、封緘 2 GiB、個別制御 16 KiB、資格ファイル 4 MiB、資格総数 4096、ログ総数 4096、処理用総予算 6 GiB。

## 3. R3 Linux 最終検証

- `cargo test --offline`: **21 passed / 0 failed**（`lib` 5 + `intent_recovery` 11 + `acceptance` 5）
- Linux Release ビルド: **PASS**（警告ゼロ）
- 同時接続上限実通信試験: `opened=12 busy_rejected=4`（8 接続上限を超えた 4 件を `BUSY` code 10 で即拒否）
- 模擬外部呼出元（生 UDS フレーム）+ `SIGKILL` 再起動復旧試験: **PASS**（`services_add` → `append` `durable:true` → `receipt` 確認 → `STALE` 拒否 → 孤立 `.tmp-*` 配置後 `SIGKILL` → 再起動で孤立除去・原本完全一致）
- 実機電源断試験: **NOT_RUN**（プロセス `SIGKILL` 相当のみ実施、物理電源断は未実施）

## 4. R4 Windows 最終検証

- Windows Release クロスビルド（`target/x86_64-pc-windows-gnu/release/clear.exe`）: **PASS**（警告ゼロ）
- 実 Windows 環境での Named Pipe 双方向通信 / CLI / NTFS 永続性 / 互換検証: **NOT_RUN**（実行環境が Linux のみのため利用不可。Wine 起動確認は実機通信試験の代替としない）
- Windows の `durable ACK`: Rev.3 §5 に従い `DURABLE_ACK_SUPPORTED = false`（`durable: false`）を維持。

## 5. 残項目・引継ぎ

- **実環境不足**:
  - 実 Windows 環境での Named Pipe・NTFS 永続性・Linux 記録互換試験
  - Linux / Windows 実機電源断試験
- **ADMIN 決裁待ち**:
  - 上記 2 節の IPC フレーム詳細および容量上限候補値の正式承認
- **MLA 登録用原本情報**:
  - 本環境からは MLA 登録・Verify ツールが利用不可のため、ADMIN 側登録用に本報告書パスと SHA-256 を最終報告へ添付する。
- Relay 実接続工程は本検収完了まで未開始。
