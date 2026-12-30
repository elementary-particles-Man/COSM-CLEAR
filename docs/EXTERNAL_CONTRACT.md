# COSM-CLEAR 外部接続契約書（Rev.3 候補契約）

## 1. 概要

COSM-CLEAR は OS 非依存の決定論的記録機構である。呼出元は原本バイト列を指定し、
CLEAR は内容を解釈・加工・分類・検索・重複排除せず、Zstd 圧縮・AES-256-GCM
封緘して追記する。Relay / MLA / COSM-OS / TUFF-DB / CSE への実行時依存はない。

## 2. CLI（通常操作は IPC 統一・環境変数秘密入力なし）

オフライン専用排他操作:

```
clear --store PATH init --admin-uid UID --credential-file C \
  --wrap-secret-file W --recovery-secret-file R \
  --recovery-package-out P --confirm-recovery-saved
clear --store PATH recover --recovery-secret-file R --recovery-package P \
  --admin-uid UID --credential-file C --new-wrap-secret-file W
clear --store PATH serve --wrap-secret-file W
```

通常操作（すべて IPC 経由、復旧秘密不要、資格は `--credential-file` または `--credential-stdin` のみ）:

```
clear --store PATH append --auth-uid U --auth-kind admin|service --credential-file C \
  --kind mcp|process --name NAME --input FILE|- \
  --expected-generation N --operation-id ID
clear --store PATH export --auth-uid U --auth-kind admin --credential-file C \
  --kind mcp|process --name NAME [--output FILE|-] [--overwrite]
clear --store PATH refresh|zeroize --auth-uid U --auth-kind admin --credential-file C \
  --kind mcp|process --name NAME --expected-generation N --operation-id ID
clear --store PATH verify --auth-uid U --auth-kind admin --credential-file C \
  --kind mcp|process --name NAME
clear --store PATH status --auth-uid U --auth-kind admin|service --credential-file C \
  --kind mcp|process --name NAME
clear --store PATH receipt --auth-uid U --auth-kind admin|service --credential-file C \
  --kind mcp|process --name NAME --operation-id ID
clear --store PATH users list|add|update|remove ...
clear --store PATH services list|add|update|revoke ...
```

終了コード: 0 成功 / 2 引数 / 3 認証認可 / 4 対象なし / 5 鍵不良 /
6 完全性・隔離 / 7 I/O容量 / 8 UNKNOWN_COMMIT / 9 STALE / 10 BUSY /
11 UNKNOWN / 12 ALREADY_COMMITTED。

## 3. IPC フレーム形式（候補契約・P0 未固定）

トランスポート: Linux UDS（`<store>/ipc.sock`, mode `0600`）、Windows Named Pipe（`\\.\pipe\cosm-clear-<hash>`）。

全フレームは `u32 BE 長さ + payload bytes`:

1. 要求ヘッダフレーム（JSON、最大 `4 KiB`、認証期限 `5 秒`、同時接続上限 `8`、待機要求ヘッダ総量 `32 KiB`）。
2. 認証前本文の受信・確保は行わない。単一実行枠取得後に `control/users.AES` と資格照合。
3. `append` の `body_len > 0` 時のみ、`{"ok":true,"ready":true}` 応答後に本文フレーム（最大 `64 MiB`、無進捗 `5 秒`・総受信 `60 秒`）を受信。
4. 応答ヘッダフレーム（JSON）。`export` の場合は続いて生バイト列の本文フレーム（無進捗 `5 秒`・総出力 `120 秒`）を送信。

Windows Named Pipe はクロスビルド済み・実機未検証であり、Windows の `durable ACK` は Rev.3 §5 に従い無効（`durable: false`）。

## 4. 封緘形式

`CLEAR002` v2: magic(8) + version u16=2 + purpose u8 + reserved u8 +
instance(16) + generation u64 + id_len u32 + expanded_len u64 +
ciphertext_len u64 + salt(32) + nonce(12) + id + ciphertext + tag(16)。
全整数はビッグエンディアン、ヘッダ全体を AAD とする。

## 5. 呼出元契約

- `durable: true`: instance・対象ID・operation_id・確定世代の一致を確認して原本を解放可能。
- `ALREADY_COMMITTED`: 呼出元自身が同一保留操作と確認できた場合のみ解放可能。
- `UNKNOWN_COMMIT` / `STALE` / `UNKNOWN` / 通信断: 原本保持、自動再送禁止。

## 6. 承認済み事項・決裁事項

- **承認済み（APPROVED）**: 圧縮形式 = 標準 Zstd、`ruzstd 0.9.1`、`CompressionLevel::Fastest`（ADMIN 承認済み・設計正本無改変）。
- **決裁事項（未承認候補）**: IPC フレーム形式（`u32 BE length` + JSON ヘッダ + 許可後生バイト本文）、容量上限候補値（1GiB/ログ, 64MiB/追記, 2GiB/封緘, 16KiB/制御, 4MiB/資格, 4096資格, 4096ログ, 6GiB処理用総予算）。
