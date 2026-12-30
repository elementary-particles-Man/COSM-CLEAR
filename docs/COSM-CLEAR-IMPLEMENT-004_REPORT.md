# COSM-CLEAR-IMPLEMENT-004 Rev.4（`CLEAR003` append-only）実装・検証報告書

- WORK_ID: `COSM-CLEAR-IMPLEMENT-004`
- リポジトリ: `elementary-particles-Man/COSM-CLEAR`
- BASE_COMMIT: `1735031e08f3251c9a185997ff4ffb70da3bbdb4`
- 設計書（移動・保全）:
  - `docs/COSM-CLEAR-Rev4.md`（SHA-256 `99e0d2374666de14bca207fcc38acfa6730461d454ade82180f4577e16b8385c`、`/mnt/thpdoc/Download/` から移動）
  - `docs/COSM-CLEAR_OS非依存版_設計書_Rev3(2).md`（SHA-256 `eb9d3c6527485da029003cfcdf2690d910314aeb525007d956375559b0efd638`、無改変保全）

## 1. Rev.4 差分実装（`CLEAR003`）

- 新設 [`src/record_v3.rs`](../src/record_v3.rs):
  - **全体再圧縮・再暗号化・全体置換を `append` 経路から廃止**。
  - 各追記は新規入力のみ `Zstd (ruzstd 0.9.1 Fastest)` → `AES-256-GCM`（共通 `master` 鍵・128bit タグ・ヘッダ全体 AAD）→ ファイル末尾へ `append`。
  - 既存確定 prefix を再読込・再圧縮・再暗号化・再書込しない。
  - ヘッダに `prev_chain`（前レコードの認証済み SHA-256 連結値）を含め、順序改変・欠落・別ログ転用を拒否。
  - `verify_chain_file` / `stream_export_chain_file` により **O(単一レコード) メモリ** で検証・2パス逐次出力。
- [`src/lib.rs`](../src/lib.rs):
  - `LogState` に `format_version`, `committed_offset`, `tail_chain`（`#[serde(default)]`）を追加。
  - `IntentRecord` に `old_offset`, `new_offset`, `old_tail_chain`, `new_tail_chain`, `new_record_sha256` を追加。
  - **6 GiB 処理用総予算候補（`DEFAULT_MEMORY_BUDGET`）を撤回**。
  - `append_v3` 途中追記復旧（`recover_append_v3_intent`）を実装:
    - 旧制御 + 旧末尾: 認証済みステージから追記・同期
    - 旧制御 + 途中末尾: 既存確定 prefix 保全、ステージと一致する suffix のみ切り戻して再追記（不一致は隔離）
    - 旧制御 + 完全新末尾: 検証後に新制御へ前進
    - 新制御 + 完全新末尾: 検証後に intent/ステージ除去
    - 新制御 + 欠落/破損末尾、prefix 切り詰め（`cur_len < old_offset`）: 隔離
    - intent なしの不明 suffix: 勝手に切り捨てず拒否
  - 旧 `CLEAR002` ログは読出し保全、新 `CLEAR003` との混在・無断移行を禁止。
  - 既存 UDS フレーム・認証・CAS・receipt・`refresh`（厳密 0 バイト化）を維持。

## 2. P0 Nonce 安全性評価・決裁事項

- `CLEAR003` は共通 `master` 256bit 鍵下で 96bit CSPRNG ランダム Nonce（`getrandom`）を使用。
- NIST SP 800-38D Birthday bound による衝突確率: `n^2 / 2^97`
  - `n = 2^24` 封緘時: 約 `2^-49`
  - `n = 2^32` 封緘時: 約 `2^-33`
- 恒久的な Nonce 一意性保証（例: 永続カウンタや XChaCha20-Poly1305 への変更要否）は P0 決裁事項として未確定のまま明記。

## 3. 実機 SSD ライトバッファ非破壊調査

- `/mnt/thpdoc` は `/dev/sdd1`（ext4、`Verbatim Vi550 S3` 1.9T SATA SSD、`queue/write_cache=write back`）。
- `/tmp` は `tmpfs`（64 GiB）のため、実 SSD 負荷試験は `/mnt/thpdoc/Develop/COSM-CLEAR/target/` 上で実施。
- 他搭載 SSD: `nvme0n1`（`CT1000P1SSD8`, `write back`）、`sdc`（`SPCC Solid State Disk`, `write back`）。
- `nvme` CLI は未インストール。Linux `/sys/block/*/queue/*` からは **SSD 搭載ライトバッファの実容量 B（DRAM/SLC 確定容量）および制御 API は取得不可**。
- したがって **「デバイス単位 50% 目標」は未成立**（取得不能・制御不能）。デバイス設定変更・flush 無効化は実施せず、既存 OS 経路（`fsync`/`sync_all`）を維持。

## 4. 検証結果

### 4.1 テスト・ビルド
- `cargo test --offline`: **28 passed / 0 failed**（`lib` 5 + `acceptance` 5 + `intent_recovery` 11 + `rev4_append_only` 7）
  - 既存確定 prefix の byte 完全不変: **PASS**
  - 不明 suffix 非切り捨て・途中改変・別ログ転用拒否: **PASS**
  - 旧 `CLEAR002` 保全・混在禁止: **PASS**
  - 途中追記復旧（一致 suffix 切り戻し / 不一致隔離 / prefix 切り詰め隔離）: **PASS**
  - `refresh` 厳密 0 バイト化と `CLEAR003` 再追記: **PASS**
- Linux Release ビルド（`target/release/clear`, 932 KB）: **PASS**（警告ゼロ）

### 4.2 既存 `COSM-Relay` UDS アダプタ互換試験（Relay 本体無改変）
- `cargo test --offline --features mla-tmpfs-core --test rev2_real_linux_e2e`: **2 passed / 0 failed**（`0.37s`）
- 200 連続実 CLEAR UDS 永続追記: `70.47 ms`（平均 `0.35 ms/op`、Rev.3 時 `0.39 ms/op` より高速化）

### 4.3 実 SSD（`/dev/sdd1`, ext4）KB 級負荷実測
- 環境: Debian Linux `7.3.4+deb13-amd64`、ext4、Release バイナリ、UDS IPC + `fsync` + `dir fsync` 込み。SSD 寿命保護のため各 100 回／複数ログ 4×50 回（計 500 回）に限定。
- `os_write_bytes` は `/proc/<pid>/io` の実ブロック書込増分（SMART/NVMe NAND writes は権限・`nvme` CLI 不在のため未取得）。

| 条件 | 論理追記量 | 暗号文ファイル長 | 制御長 | `os_wchar` | `os_write_bytes` | p50 | p95 | p99 | RSS | HWM |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `128B × 100` | 12,800 B | 18,400 B | 493 B | 168,941 B | 1,654,784 B | 4.42 ms | 5.80 ms | 6.91 ms | 2,940 kB | 3,500 kB |
| `1280B × 100` | 128,000 B | 20,100 B | 497 B | 172,959 B | 1,654,784 B | 4.37 ms | 4.74 ms | 6.09 ms | 2,944 kB | 3,800 kB |
| `4096B × 100` | 409,600 B | 20,700 B | 497 B | 174,162 B | 1,658,880 B | 4.43 ms | 5.08 ms | 5.96 ms | 2,944 kB | 4,488 kB |
| `multi 4×50 (256B)` | 51,200 B | — | — | 319,784 B | 3,293,184 B | 4.35 ms | 4.90 ms | 5.88 ms | 2,944 kB | 4,488 kB |

入力長を 128B → 4096B（32 倍）に増やしても、`os_write_bytes`（約 16 KB/op）および `p50`（約 4.4 ms）は一定（O(1)）であり、旧方式の全体再圧縮による書込増幅が解消された。常駐 RSS は約 2.9 MB、HWM は約 4.5 MB。

## 5. 未実施・未成立・ADMIN 確認事項

- **SSD 搭載ライトバッファ 50% 目標**: 未成立（実容量 B・制御手段とも取得不可）。
- **SSD SMART/NVMe NAND writes**: 未取得（`nvme` CLI 未導入）。
- **共通鍵 Nonce 方式の恒久仕様**: 96bit CSPRNG のままとするか永続カウンタ / XChaCha20-Poly1305 を採用するかは P0 決裁事項。
- **Windows 実機検証・物理電源断試験**: 後続工程（未実施）。
- **MLA 登録・Verify**: 環境内 MLA ツール接続不可のため、ADMIN 側登録用に本報告書パスと SHA-256 を最終報告へ添付する。
