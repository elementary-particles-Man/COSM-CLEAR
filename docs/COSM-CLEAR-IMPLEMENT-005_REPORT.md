# COSM-CLEAR-IMPLEMENT-005 Rev.5（監査是正・書き込み集約）完了報告書

- WORK_ID: `COSM-CLEAR-IMPLEMENT-005`
- リポジトリ: `elementary-particles-Man/COSM-CLEAR`
- BASE_COMMIT: `5c5085e5bebd376d5708d87b55db6f42553a8c5a`
- 設計正本・原本保全:
  - [`docs/COSM-CLEAR-Rev5.md`](COSM-CLEAR-Rev5.md)（新規作成）
  - [`docs/COSM-CLEAR-Rev4.md`](COSM-CLEAR-Rev4.md)（SHA-256 `99e0d2374666de14bca207fcc38acfa6730461d454ade82180f4577e16b8385c`、無改変保全）
  - [`docs/COSM-CLEAR_OS非依存版_設計書_Rev3(2).md`](COSM-CLEAR_OS非依存版_設計書_Rev3(2).md)（SHA-256 `eb9d3c6527485da029003cfcdf2690d910314aeb525007d956375559b0efd638`、無改変保全）
- `COSM-Relay` 本体: 無改変

## 1. 独立コード監査是正（A01〜A08）

| ID | 是正内容 | 実装箇所 | 再現試験 | 状態 |
|---|---|---|---|---|
| A01 | 未認証ヘッダ長による過大確保防止（残量・`MAX_SINGLE_RECORD_V3`・`checked_sub`・`Vec::try_reserve_exact`） | `src/record_v3.rs` `read_record_at` | `a01_rejects_oversized_unauthenticated_header_without_oom` | PASS |
| A02 | `decompress` 失敗時も復号済みバッファを確実にゼロ化 | `src/record_v3.rs` `open_record_v3` | コード確認＋既存回帰 | PASS |
| A03 | `export` の累積 `Vec` 保持を解消し、2パス逐次出力 `export_to_writer` を IPC `export` に接続（既存 `export()` 互換維持） | `src/lib.rs`, `src/ipc.rs` | `a03_streaming_export_to_writer_matches_original` | PASS |
| A04 | 初回 `append`（`expected_generation=0`）の同一操作再送で `ALREADY_COMMITTED` を `STALE` より先に判定 | `src/lib.rs` `append` | `a04_initial_append_retry_returns_already_committed_before_stale` | PASS |
| A05 | `LogState::cumulative_expanded_bytes` を導入し `append` 時に `MAX_LOG` を事前検査 | `src/lib.rs` `append` / `coalesce.rs` | `a05_cumulative_expanded_bytes_tracked_accurately` | PASS |
| A06 | 同一長の確定済み本文改変は O(1) 通常 `append` では未走査、`verify`/`export`/起動時検査で検出する旨を明示 | `src/record_v3.rs` / Rev.5 §2 | — | PASS |
| A07 | `UNKNOWN_COMMIT` 後の同一対象アクセスを `dirty_unknown_commit` で禁止し `recover_intents` 完了で解除 | `src/lib.rs` | `a07_unknown_commit_locks_target_until_recovery` | PASS |
| A08 | 共通鍵 96bit CSPRNG 乱数 Nonce の衝突確率評価と永続カウンタ / XChaCha20-Poly1305 比較案を明記（暗号方式の独断変更なし） | `docs/COSM-CLEAR-Rev5.md` §2.1 | — | 決裁待ち |

## 2. 書き込み集約スケジューラ実装

- 新設 [`src/coalesce.rs`](../src/coalesce.rs)（`CoalescingScheduler` / `CoalesceConfig` / `PendingTicket` / `CoalesceStats`）。
- 受信データを即座に `Zstd (Fastest)` 圧縮 → `AES-256-GCM` 共通鍵封緘し、**暗号化済みレコードのみ**を受信先別バッファへ蓄積（平文長期保持なし）。
- `submit_async` は非 durable の `PendingTicket` (`durable: false`) を返却。既存同期 `ClearStore::append` の durable receipt 契約は完全維持。
- バッチ `flush` で宛先別に連結 append + `sync_all`、親ディレクトリ `fsync_dir` をバッチ集約し、全同期完了後のみ durable `Receipt` を返却。

## 3. SSD ATA/SMART 非破壊調査結果

- 対象: `/dev/sdd1`（ext4, `Verbatim Vi550 S3` 1.9T SATA SSD, `queue/write_cache=write back`）
- `smartctl -i -A /dev/sdd`: `Permission denied`（非特権ユーザーからは ATA IDENTIFY / SMART 属性・内部書込量取得不可）
- `hdparm`: 未インストール（SATA SSD に NVMe CLI は不使用）
- `/sys/block/sdd/stat`（第7列 `sectors_written × 512`）: 読取可能 → **ブロックデバイス書込量**の実測に使用
- **結論**: 搭載ライトバッファ実容量 `B`・制御手段・SMART 内部書込量は取得不可のため、**50% 活用目標は未成立**（架空容量の設定・キャッシュ変更・flush 無効化は未実施）。

## 4. 実測比較（Rev.4 同期単件 vs Rev.5 集約スケジューラ、実 SSD `/dev/sdd1` ext4）

実行: `cargo run --release --offline --example rev5_bench`（[`examples/rev5_bench.rs`](../examples/rev5_bench.rs)）

| 方式 | サイズ | 宛先 | 圧縮 | `buf` | `ops` | 実到達 rate | 論理入力 | 封緘長 | `os_wchar` | `os_wb` | `blk_wb` | batches | syncs | `p50` | `p95` | `p99` | RSS | HWM |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SYNC | 128 B | 1 | true | — | 50 | 230.3/s | 6,400 B | — | 84,795 B | 827,392 B | 12,738,560 B | — | ~400 | 4.19 ms | 5.14 ms | 6.02 ms | 3,016 kB | 3,016 kB |
| SYNC | 1280 B | 16 | true | — | 64 | 238.9/s | 81,920 B | — | 108,580 B | 1,048,576 B | 16,576,512 B | — | ~512 | 4.12 ms | 4.47 ms | 5.64 ms | 3,016 kB | 3,016 kB |
| SYNC | 1280 B | 16 | false | — | 64 | 231.4/s | 81,920 B | — | 264,916 B | 1,114,112 B | 16,809,984 B | — | ~512 | 4.24 ms | 4.64 ms | 5.80 ms | 3,016 kB | 3,016 kB |
| COAL | 128 B | 1 | true | 256 KiB | 256 | **31,547.3/s** | 32,768 B | 46,336 B | 93,954 B | 106,496 B | **339,968 B** | 1 | **8** | 5.52 ms | 7.12 ms | 7.28 ms | 3,268 kB | 3,268 kB |
| COAL | 128 B | 4 | true | 256 KiB | 256 | 14,820.6/s | 32,768 B | 46,336 B | 97,784 B | 131,072 B | 901,120 B | 1 | 23 | 14.75 ms | 16.34 ms | 16.54 ms | 3,268 kB | 3,268 kB |
| COAL | 128 B | 16 | true | 256 KiB | 256 | 4,811.5/s | 32,768 B | 46,432 B | 113,298 B | 262,144 B | 3,088,384 B | 1 | 83 | 50.28 ms | 51.90 ms | 52.24 ms | 3,268 kB | 3,268 kB |
| COAL | 128 B | 64 | true | 256 KiB | 256 | 532.7/s | 32,768 B | 46,552 B | 174,546 B | 1,048,576 B | 148,152,320 B | 1 | 323 | 476.10 ms | 477.88 ms | 479.24 ms | 3,164 kB | 3,164 kB |
| COAL | 1280 B | 16 | true | 256 KiB | 256 | 4,619.4/s | 327,680 B | 50,528 B | 121,522 B | 262,144 B | 3,125,248 B | 1 | 83 | 51.86 ms | 53.84 ms | 54.18 ms | 3,368 kB | 3,368 kB |
| COAL | 1280 B | 16 | false | 256 KiB | 256 | 2,069.4/s | 327,680 B | 362,848 B | 767,732 B | 1,150,976 B | 6,995,968 B | 2 | 166 | 55.80 ms | 65.62 ms | 66.43 ms | 3,308 kB | 3,480 kB |
| COAL | 4096 B | 16 | true | 256 KiB | 256 | 4,194.1/s | 1,048,576 B | 52,064 B | 124,594 B | 262,144 B | 3,088,384 B | 1 | 83 | 55.74 ms | 59.21 ms | 59.84 ms | 3,248 kB | 3,480 kB |
| COAL | 4096 B | 16 | false | 256 KiB | 256 | 926.3/s | 1,048,576 B | 1,083,744 B | 2,263,218 B | 3,276,800 B | 16,797,696 B | 5 | 375 | 56.69 ms | 61.06 ms | 61.77 ms | 3,248 kB | 3,808 kB |
| COAL | 4096 B | 16 | false | **1 MiB** | 256 | **2,135.2/s** | 1,048,576 B | 1,083,744 B | 2,198,764 B | 2,490,368 B | **6,934,528 B** | 2 | **126** | 72.02 ms | 88.89 ms | 90.60 ms | 3,248 kB | **6,180 kB** |
| COAL | 4096 B | 16 | false | 4 MiB | 256 | 2,701.6/s | 1,048,576 B | 1,083,744 B | 2,187,986 B | 2,359,296 B | 5,300,224 B | 1 | 83 | 75.14 ms | 91.06 ms | 92.28 ms | 3,248 kB | 6,180 kB |

全条件で原本 byte parity 検証 PASS。**推奨初期パラメータ**: `max_buffer_bytes = 1 MiB` / `max_delay = 100 ms`（スループット・書込削減・メモリ `HWM 6.2 MB` の最適点）。

## 5. 受入試験・ビルド

- `cargo test --offline`: **34 passed / 0 failed**（`lib` 5 + `acceptance` 5 + `intent_recovery` 11 + `rev4_append_only` 7 + `rev5_audit_and_coalesce` 6）
- Linux Release ビルド（`target/release/clear`, 942 KB）: **PASS**（警告ゼロ）
- 既存 `COSM-Relay` UDS アダプタ互換試験（Relay 本体無改変）: **2 passed / 0 failed**（200 連続実 CLEAR UDS 永続追記 `69.26 ms`, 平均 **`0.35 ms/op`**）

## 6. 未成立・決裁・後続項目

- **SSD 搭載ライトバッファ 50% 目標・SMART 内部書込量**: 未成立（`smartctl /dev/sdd` が `Permission denied` のため取得不可）。
- **A08 共通鍵 Nonce 恒久方式**: 決裁待ち（96bit CSPRNG 維持 / 永続カウンタ / XChaCha20-Poly1305 の比較案を Rev.5 §2.1 に提示）。
- **Windows 実機検証・物理電源断試験**: 後続工程（未実施）。
- **MLA 登録・Verify**: 環境内接続不可のため ADMIN 側登録用に報告書パスと SHA-256 を添付する。
