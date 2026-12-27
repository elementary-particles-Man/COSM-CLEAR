# COSM-CLEAR 操作手順書

## 1. ビルド

```bash
cargo build --release
cargo build --release --target x86_64-pc-windows-gnu  # Windows 向け
```

## 2. 初期化

```bash
echo -n 'admin-credential' | clear --store /path/to/store init --admin-uid admin
```

初期化時に recovery secret（hex）が表示される。安全な場所に保管する。

## 3. 運用

```bash
export CLEAR_RECOVERY_SECRET_HEX=<recovery_secret_hex>
printf 'data' > input.bin
clear --store /path/to/store append --kind mcp --name caller --input input.bin \
  --expected-generation 0 --operation-id op-1
clear --store /path/to/store export --kind mcp --name caller
clear --store /path/to/store verify --kind mcp --name caller
clear --store /path/to/store status --kind mcp --name caller
clear --store /path/to/store refresh --kind mcp --name caller \
  --expected-generation 1 --operation-id op-2
```

## 4. Linux IPC サービス

```bash
clear --store /path/to/store serve
```

## 5. 注意

- Windows の durable ACK は未成立（Rev.3 §5）。
- `CompressionLevel::Default` は ruzstd 0.9.1 で未実装のため `Fastest` を使用。
- IPC バイナリフレームは候補であり、ADMIN 承認待ち。
