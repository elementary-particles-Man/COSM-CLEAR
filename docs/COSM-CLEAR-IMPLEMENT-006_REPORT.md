# COSM-CLEAR-IMPLEMENT-006 監査是正（B01〜B08）・製品 UDS 集約接続報告書

- WORK_ID: `COSM-CLEAR-IMPLEMENT-006`
- リポジトリ: `elementary-particles-Man/COSM-CLEAR`
- BASE_COMMIT: `08da7f615af99af1e1b51a16c51757e6cc008ba5`
- 設計原本保全: Rev.3 / Rev.4 / Rev.5 無改変
- `COSM-Relay` 本体: 無改変
- 製品初期設定: `max_buffer_bytes = 1,048,576` (1 MiB) / `max_delay = 100 ms`（`--coalesce-bytes` / `--coalesce-delay-ms` で変更可能）

## 1. P0 監査是正（B01〜B08）

| ID | 是正内容 | 実装箇所 | 試験 | 状態 |
|---|---|---|---|---|
| B01 | `CoalescingScheduler` を製品 Linux UDS IPC へ接続（`append_async` / `flush` 追加） | `src/ipc.rs`, `src/main.rs` | `b01_b06_product_uds_time_flush_and_multiclient_coalescing` | PASS |
| B02 | 未確定重複要求（Pending）に `ClearError::Busy` を返却（`ALREADY_COMMITTED` は確定後のみ） | `src/coalesce.rs` `submit_async` | `b02_pending_duplicate_returns_busy_not_already_committed` | PASS |
| B03 | `flush()` 失敗時の保留操作管理是正（intent 公開前は `queues` 復元、公開後は `unresolved_ops` に記録） | `src/coalesce.rs` `flush` | `b03_b04_post_intent_failure_quarantines_all_batch_targets`, `b07_flush_revalidates_base_state_and_preserves_queue_on_stale` | PASS |
| B04 | Intent 公開開始後の失敗時に影響を受ける全バッチ対象を `mark_unknown_commit` で隔離 | `src/coalesce.rs` `quarantine_all` | `b03_b04_post_intent_failure_quarantines_all_batch_targets` | PASS |
| B05 | `max_buffer_bytes` を厳密に事前強制し、連結一時コピー最大量 `peak_concat_bytes` を計測 | `src/coalesce.rs` | `b05_strictly_enforces_max_buffer_bytes_and_tracks_peak_concat` | PASS |
| B06 | バックグラウンドタイマースレッド（10 ms 周期）により追加要求ゼロでも `max_delay` 到達で自動 flush | `src/ipc.rs` `serve_unix_with_config` | `b01_b06_product_uds_time_flush_and_multiclient_coalescing` | PASS |
| B07 | `flush()` 直前に全対象の基準状態・世代・オフセット・制御 SHA-256 を再検証。同期 `append` / `export` / `refresh` / 資格失効前に整合 `flush` | `src/coalesce.rs`, `src/ipc.rs` | `b07_flush_revalidates_base_state_and_preserves_queue_on_stale` | PASS |
| B08 | 複数宛先バッチに対する Intent 衝突隔離・基準状態競合・容量上限・時間 flush・複数クライアント同時投入試験を追加 | `tests/rev6_coalesce_ipc.rs` | 5 試験全 PASS | PASS |

## 2. 製品 Linux UDS 経路実測（複数クライアント同時投入、実 SSD `/dev/sdd1` ext4）

※`blk_wb` は `/sys/block/sdd/stat`（第7列 `sectors_written × 512`）によるブロックデバイス全体計測値、`os_wchar` / `os_wb` はデーモン `/proc/<pid>/io` による CLEAR 固有計測値。

| 宛先数 | ops | サイズ | `buf` | 到達 rate | 論理入力 | 封緘長 | `os_wchar` | `os_wb` | `blk_wb` (デバイス全体) | batches | syncs | `cap_flushes` | `peak_concat` | RSS | HWM |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 256 | 256 B | 1 MiB | **5,886.1/s** | 65,536 B | 47,104 B | 95,494 B | 106,496 B | 356,352 B | 1 | **9** | 0 | 47,104 B | 3,192 kB | 3,624 kB |
| 4 | 256 | 256 B | 1 MiB | **6,000.9/s** | 65,536 B | 47,104 B | 99,332 B | 131,072 B | 884,736 B | 1 | **24** | 0 | 11,776 B | 3,324 kB | 4,136 kB |
| 16 | 256 | 256 B | 1 MiB | **3,203.3/s** | 65,536 B | 47,200 B | 114,878 B | 262,144 B | 3,129,344 B | 1 | **84** | 0 | 2,960 B | 3,304 kB | 4,020 kB |
| 64 | 256 | 256 B | 1 MiB | **1,011.4/s** | 65,536 B | 47,320 B | 176,254 B | 1,048,576 B | 12,537,856 B | 1 | 324 | 0 | 740 B | 4,092 kB | 5,164 kB |
| 16 (容量flush) | 128 | 256 B | 4 KiB | 987.4/s | 32,768 B | 23,600 B | 91,632 B | 557,056 B | 6,832,128 B | 6 | 194 | **5** | 1,110 B | 3,296 kB | 4,164 kB |

全条件で `export` 原本 byte parity 100% PASS。同期単件ベースライン（約 `235/s`、`blk_wb` 約 `254 KB/op`）に対し、製品 UDS 集約経路で大幅なスループット向上と同期回数・ブロック書込削減を確認。

## 3. 回帰試験・ビルド・互換確認

- `cargo test --offline`: **39 passed / 0 failed**（`lib` 5 + `acceptance` 5 + `intent_recovery` 11 + `rev4_append_only` 7 + `rev5_audit_and_coalesce` 6 + `rev6_coalesce_ipc` 5）
- Linux Release ビルド（`target/release/clear`, 997 KB）: **PASS**（警告ゼロ）
- 既存 `COSM-Relay` UDS アダプタ互換試験（Relay 本体無改変）: **2 passed / 0 failed**（200 連続実 CLEAR UDS 永続追記 `70.45 ms`, 平均 `0.35 ms/op`）

## 4. 未成立・決裁・後続項目

- **SSD 内部ライトバッファ実容量・50% 活用目標・SMART 内部書込量**: 未成立（非特権 `smartctl /dev/sdd` が `Permission denied`、権限・設定の無断変更なし）。
- **A08 共通鍵 Nonce 恒久方式**: 決裁待ち（独断変更なし）。
- **Windows 実機検証・物理電源断試験**: 後続工程（未実施）。
- **MLA 登録・Verify**: 環境内接続不可のため ADMIN 側登録用に報告書パスと SHA-256 を添付する。
