# COSM-CLEAR 基本・詳細設計書 Rev.5（監査是正・書き込み集約契約）

文書ID：COSM-CLEAR-PORTABLE-BDD-001 / Rev.5 / 2026-12-31 JST

基準：Rev.4（`docs/COSM-CLEAR-Rev4.md`, SHA-256 `99e0d2374666de14bca207fcc38acfa6730461d454ade82180f4577e16b8385c`）、Rev.3（SHA-256 `eb9d3c6527485da029003cfcdf2690d910314aeb525007d956375559b0efd638`）、実装 commit `5c5085e5bebd376d5708d87b55db6f42553a8c5a`。
本書は差分規定であり、Rev.3・Rev.4 の原本は無改変で保全する。

## 1. 維持する契約

- 完全 Rust・決定論・OS 非依存核。独自 DB・独自 FS・外部常駐サービスを追加しない。
- 共通 CLEAR 鍵（256bit 領域主鍵）、`Zstd (ruzstd 0.9.1 Fastest)` → `AES-256-GCM` → Append-only（`CLEAR003`）。
- 認証・認可（`admin` / `service` 名前空間分離）、`refresh`（厳密 0 バイト化）、原本完全性。
- 6 GiB 処理用総予算候補は撤回済み。
- 旧 `CLEAR002` ログは読出し保全、新 `CLEAR003` との混在・無断移行禁止。

## 2. 監査是正仕様（A01〜A08）

| ID | 論点 | 是正仕様 |
|---|---|---|
| A01 | 未認証長による過大メモリ確保 | `read_record_at` で `file_len` 残量、`MAX_SINGLE_RECORD_V3`、`checked_add/sub`、`Vec::try_reserve_exact` を必須検査。 |
| A02 | 展開・暗号失敗時の秘密/平文ゼロ化 | `open_record_v3` で `decompress` の成否に関わらず `zeroize_bytes(&mut plain)` を必ず実行。 |
| A03 | `export` の累積 `Vec` 保持 | `ClearStore::export_to_writer` を新設し、IPC/CLI の `export` を 2 パス逐次出力へ接続。既存 `export()` API 互換は維持。 |
| A04 | 初回 `append` の `ALREADY_COMMITTED` と `STALE` 判定順序 | `expected_generation == 0` でも `log_exists && state_exists` の場合は先に制御を読んで `ALREADY_COMMITTED` を判定し、不一致なら `STALE`。 |
| A05 | 累積原本容量と暗号文容量の契約統一 | `LogState::cumulative_expanded_bytes` を保持し、`append` 時に `MAX_LOG` 超過を事前拒否。`append` 成功後に容量理由で `verify`/`export` 不能にしない。 |
| A06 | 同一長の確定済み本文改変の検出時点 | 通常 `append` は末尾オフセット・連結値のみ検査（O(1)、全体走査なし）。中間レコードの同一長改変は `verify` / `export` / 起動時検査で検出。 |
| A07 | `UNKNOWN_COMMIT` 後の更新禁止と隔離 | 意図公開後の失敗対象 ID を `dirty_unknown_commit` で記録し、`recover_intents` 完了まで同一対象の更新・読出を拒否。 |
| A08 | 共通鍵 Nonce 利用量評価 | 下記 §2.1 に評価と比較案を明文化。暗号方式の独断変更は禁止。 |

### 2.1 Nonce 方式評価と比較案（A08）

全宛先・全制御・全再起動・失敗・並行試行の総封緘回数を `N` とする。

| 方式 | 安全性・衝突評価 | 運用・障害特性 |
|---|---|---|
| **現行: 96bit CSPRNG 乱数** | Birthday bound `P(N) ≈ N^2 / 2^97`（`N=2^24` で `2^-49`、`N=2^32` で `2^-33`）。**無条件に安全ではない**。乱数源障害に脆弱。 | 永続カウンタ不要で実装単純。プロセス内直近衝突検知を補助適用可能。 |
| **比較案A: 永続単調カウンタ (96bit)** | 同一鍵下で厳密に衝突確率 0（`N < 2^64`）。 | 再起動・クラッシュ・rollback 時のカウンタ巻戻し防止（事前予約＋永続同期）が必要。Rev.3 で予約カウンタを廃止した経緯との整合再承認が必要。 |
| **比較案B: XChaCha20-Poly1305 (192bit 乱数)** | Birthday bound `N^2 / 2^193`（`N=2^64` でも `2^-65`）。 | 暗号プリミティブ変更（`AES-256-GCM` からの変更）であり、ADMIN 再承認が必要。 |

**結論**: 現行実装は暗号方式を独断変更せず、96bit CSPRNG 方式を維持したまま利用量上限評価と補助チェックを明示し、恒久方式の選定を ADMIN 決裁事項とする。

## 3. SSD 単位書き込み集約契約（Write Coalescing）

### 3.1 基本構造
1. 受信データは即座に `Zstd (Fastest)` 圧縮 → `AES-256-GCM` 共通鍵暗号化。**暗号化済みレコードのみ**を受信先別オンメモリバッファに蓄積し、平文を長期保持しない。
2. SSD 単位の単一 `CoalescingScheduler` が複数宛先の書き込みを統括し、既存確定レコードを一切書き換えない。
3. バッチ flush 時に、同一宛先の複数暗号化レコードを単一の `write_all` + `sync_all` で `old_offset` から追記し、制御ファイル置換・ディレクトリ同期（`fsync_dir`）を集約する。

### 3.2 初期実験パラメータ（製品固定値ではない）
- 全体バッファ上限: `256 KiB` / `1 MiB` / `4 MiB`
- 最大集約時間: `50` / `100` / `250` / `500 ms`
- flush トリガ: 容量到達、最大集約時間到達、明示 `flush()`、正常終了時、`refresh` / 認証失効前の整合処理。

### 3.3 確定応答契約
- **永続化前の `durable: true` 応答は厳禁**。
- 既存同期 `append` API の `durable receipt` 契約を破壊しない。
- 非同期受理（`submit_async`）は別 API とし、戻り値は永続化未確定の `PendingTicket`（`durable: false`）。
- バッチ内・バッチ間の世代 CAS、同一操作再送（`ALREADY_COMMITTED`）、対象・主体・操作 ID・世代・追加 byte 数の対応付けを維持。永久 receipt 台帳は追加しない。

### 3.4 障害復旧
- バッチ途中の停止・部分追記・状態更新前後・同期失敗・応答喪失でも確定済み prefix を変更しない。
- 未確定 suffix は認証済み `intent`（`append_v3`）に基づいて切り戻しまたは隔離する。
- 確定不明（`UNKNOWN_COMMIT`）を成功扱いしない。

## 4. SSD ライトバッファ契約

- SATA SSD には ATA IDENTIFY / SMART を使用し、NVMe CLI を要求しない。
- 実容量 `B` と制御手段が確認できた場合のみ `floor(B/2)` を目標とする。
- 取得不能・制御不能時は架空容量を設定せず未成立を明示報告する。内部キャッシュ強制変更・flush 無効化は禁止。
