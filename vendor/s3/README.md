# Prebuilt S3 Wasm worker

`prebuilt/s3.wasm` is the minimal S3-compatible object storage worker implemented from
source in `crates/s3` (this repository, Apache-2.0). Its HTTP semantics follow S3
(SigV4 header auth, SigV4 and SigV2 query presigning, bucket/object CRUD, Range GET,
CopyObject, ListObjects V1/V2, multipart upload, batch delete) with S3 CORS support.

All object data and metadata are persisted through the WASI Preview1 filesystem
interface (`std::fs`), so no host-specific storage imports are required:

- Native Wasmtime: `/data` preopens `<project_root>/.wws/data/<storage.data_dir>` (default `s3`).
- Browser lab: `/data` is backed by OPFS via `wasi-p1.js` and `fs-worker.js`.

## Rebuild

Run from this repository checkout (requires Rust target `wasm32-wasip1`):

```bash
vendor/s3/scripts/build.sh
```

After rebuilding `vendor/s3/prebuilt/s3.wasm`, rebuild `wws` (`cargo build -p wasm-workers-server`)
because the server embeds the prebuilt artifact with `include_bytes!`, then publish via
`POST /_api/v1/s3/enable` or the panel S3 card.
