# Prebuilt S3 Wasm workers

Two prebuilt core Wasm modules are produced from `crates/s3` (Apache-2.0, S3 semantics modeled
after S3 / Swift `s3api` / RustFS):

| Artifact | Purpose | Imports | Persistence |
|---|---|---|---|
| `prebuilt/s3.wasm` | Hosted worker run by `wws` (native business port or browser lab bridge) | `wasi_snapshot_preview1`, `wws_http` | `std::fs` (WASI FS): host preopen dir or browser OPFS |
| `prebuilt/s3-wasi.wasm` | Pure WASI Preview1 CLI module for standalone `wasmtime run` testing | **only** `wasi_snapshot_preview1` | `std::fs` (WASI FS): `--dir HOST::/data` preopen |

## Pure WASI CLI testing (no browser, no `wws` server)

Build artifacts and run the 17-case scenario suite via the official `wasmtime` CLI:

```bash
vendor/s3/scripts/build.sh
python3 vendor/s3/scripts/wasi-s3-cli.py --self-test
```

`wasi-s3-cli.py` uses a persistent `wasmtime` process with `--dir <host_dir>::/data` and sends
SigV4-signed binary request frames over stdin, checking responses and the actual files written
to the host directory.

### Frame protocol on stdin/stdout

Each request on stdin:

```text
[4 bytes LE meta_len][meta_len UTF-8 JSON][body_len raw bytes]
meta JSON: {"method": "PUT", "path": "/s3/bucket/key?list-type=2", "headers": [["k","v"]], "body_len": 123}
```

Each response on stdout:

```text
[4 bytes LE meta_len][meta_len UTF-8 JSON {status, headers, body_len}][body_len raw bytes]
```

Multiple frames can be sent sequentially in one Wasmtime process (state persists on `/data`),
or a single batch of frames can be piped in and piped out until EOF. If a handler rejects a
request before consuming its body, remaining body bytes are drained so framing stays aligned.

### Direct `wasmtime` invocation / ad-hoc requests

```bash
# Ad-hoc CLI request with SigV4 signing
python3 vendor/s3/scripts/wasi-s3-cli.py --dir /tmp/s3data --method PUT --path /s3/my-bucket
python3 vendor/s3/scripts/wasi-s3-cli.py --dir /tmp/s3data --method GET --path /s3
python3 vendor/s3/scripts/wasi-s3-cli.py --dir /tmp/s3data --method PUT --path /s3/my-bucket
python3 vendor/s3/scripts/wasi-s3-cli.py --dir /tmp/s3data --method GET --path /s3/my-bucket/file.bin --body-file ./file.bin
python3 vendor/s3/scripts/wasi-s3-cli.py --dir /tmp/s3data --method GET --path /s3/my-bucket/file.bin --out ./out.bin

# Raw wasmtime CLI call (signed request frame prepared by your own script)
wasmtime run --env S3_PREFIX=/s3 --env S3_ROOT=/data \
  --env S3_ACCESS_KEY=wws-lab --env S3_SECRET_KEY=wws-lab-secret \
  --dir /tmp/s3data::/data vendor/s3/prebuilt/s3-wasi.wasm < frames.bin > out.bin
```

Useful env vars: `S3_PREFIX` (default `/s3`), `S3_ROOT` (default `/data`), `S3_ACCESS_KEY`,
`S3_SECRET_KEY`, `S3_REGION` (`us-east-1`), `S3_ALLOW_ANONYMOUS` (`1` to allow unsigned requests),
`S3_MIN_PART_SIZE_BYTES`, `S3_CORS_ORIGIN`.

### Rust integration tests

`cargo test -p wws-s3` includes `tests/wasi_std_cli.rs` covering both the Wasmtime library path
(pure WASI imports assertion + multi-frame stdio pipes) and spawning the real `wasmtime` CLI.

## Rebuild notes for hosted `s3.wasm`

The `wws` server embeds `vendor/s3/prebuilt/s3.wasm` with `include_bytes!`, so after rebuilding
run `cargo build -p wasm-workers-server` and publish via `POST /_api/v1/s3/enable` (or the panel
S3 card) to update the served Wasm artifact.
