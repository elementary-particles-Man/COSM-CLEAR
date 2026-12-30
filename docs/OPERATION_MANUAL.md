# COSM-CLEAR 操作手順書（Rev.3 準拠）

## 1. ビルド

```bash
cargo build --release --offline
cargo build --release --target x86_64-pc-windows-gnu --offline  # Windows 向け
```

## 2. 初期化（オフライン専用）

環境変数による秘密入力（旧 `CLEAR_RECOVERY_SECRET_HEX`）は廃止されました。
資格・ラッピング秘密・復旧秘密は保護ファイルまたは stdin から渡します。

```bash
clear --store /path/to/store init \
  --admin-uid admin \
  --credential-file /secure/admin.cred \
  --wrap-secret-file /secure/wrap.hex \
  --recovery-secret-file /secure/recovery.hex \
  --recovery-package-out /secure/recovery.pkg \
  --confirm-recovery-saved
```

## 3. デーモン起動

```bash
clear --store /path/to/store serve --wrap-secret-file /secure/wrap.hex
```

起動時に `flock` による排他取得と Rev.3 §5 の意図復旧が自動実行されます。

## 4. 通常運用（IPC 経由・復旧秘密不要）

```bash
clear --store /path/to/store services add \
  --auth-uid admin --auth-kind admin --credential-file /secure/admin.cred \
  --uid svc1 --new-credential-file /secure/svc1.cred \
  --expected-generation 1 --operation-id op-svc-1

clear --store /path/to/store append \
  --auth-uid svc1 --auth-kind service --credential-file /secure/svc1.cred \
  --kind mcp --name caller --input input.bin \
  --expected-generation 0 --operation-id op-1

clear --store /path/to/store status \
  --auth-uid svc1 --auth-kind service --credential-file /secure/svc1.cred \
  --kind mcp --name caller

clear --store /path/to/store export \
  --auth-uid admin --auth-kind admin --credential-file /secure/admin.cred \
  --kind mcp --name caller

clear --store /path/to/store refresh \
  --auth-uid admin --auth-kind admin --credential-file /secure/admin.cred \
  --kind mcp --name caller --expected-generation 1 --operation-id op-2
```

## 5. 復旧（オフライン専用）

```bash
clear --store /path/to/store recover \
  --recovery-secret-file /secure/recovery.hex \
  --recovery-package /secure/recovery.pkg \
  --admin-uid admin --credential-file /secure/admin.cred \
  --new-wrap-secret-file /secure/new-wrap.hex
```

## 6. 注意

- Windows の `durable ACK` は未成立のため `durable: false` を返します（Rev.3 §5）。
- 圧縮仕様は **標準 Zstd / `ruzstd 0.9.1` / `CompressionLevel::Fastest`**（ADMIN 承認済み）です。
- IPC バイナリフレーム詳細および容量上限値は決裁事項（未承認候補）です。
