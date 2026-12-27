# COSM-CLEAR 外部接続契約書（候補）

## 1. 概要

COSM-CLEAR は OS 非依存の決定論的記録機構である。呼出元は原本バイト列を指定し、
CLEAR は内容を解釈・加工・分類・検索・重複排除せず、Zstd 圧縮・AES-256-GCM
封緘して追記する。Relay / MLA / COSM-OS / TUFF-DB / CSE への実行時依存はない。

## 2. CLI

```
clear --store PATH init --admin-uid UID
clear --store PATH append --kind mcp|process --name NAME --input FILE|- \
  --expected-generation N --operation-id ID
clear --store PATH export --kind mcp|process --name NAME [--output FILE|-]
clear --store PATH refresh --kind mcp|process --name NAME \
  --expected-generation N --operation-id ID
clear --store PATH verify --kind mcp|process --name NAME
clear --store PATH status --kind mcp|process --name NAME
clear --store PATH receipt --kind mcp|process --name NAME --operation-id ID
```

終了コード: 0 成功 / 2 引数 / 3 認証認可 / 4 対象なし / 5 鍵不良 /
6 完全性 / 7 I/O容量 / 8 UNKNOWN_COMMIT / 9 STALE / 10 BUSY /
11 UNKNOWN / 12 ALREADY_COMMITTED。

## 3. IPC（Linux）

Unix ドメインソケット `clear serve --store PATH`。1 行 JSON リクエスト:

```json
{"method":"append","params":{"kind":"mcp","name":"caller","expected_generation":0,
 "operation_id":"op-1","input_base64":"...","recovery_secret_hex":"..."}}
```

応答: `{"ok":true,"result":{...}}` または `{"ok":false,"error":...,"code":N}`。
Windows Named Pipe は未実装（P0-Windows 未成立）。

## 4. 封緘形式

`CLEAR002` v2: magic(8) + version u16=2 + purpose u8 + reserved u8 +
instance(16) + generation u64 + id_len u32 + expanded_len u64 +
ciphertext_len u64 + salt(32) + nonce(12) + id + ciphertext + tag(16)。
全整数はビッグエンディアン、ヘッダ全体を AAD とする。

## 5. 呼出元契約

- `durable`: instance・対象ID・operation_id・確定世代の一致を確認して原本を解放可能。
- `ALREADY_COMMITTED`: 呼出元自身が同一保留操作と確認できた場合のみ解放可能。
- `UNKNOWN_COMMIT` / `STALE` / `UNKNOWN`: 原本保持、自動再送禁止。
