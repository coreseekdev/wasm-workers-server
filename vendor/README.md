# Vendored Database Engines

This directory pins the third-party database engines used by the in-browser lab environment. Exact versions, fork URLs, commit SHAs, package `integrity` hashes, and binary SHA-256 hashes are recorded in `manifest.json`.

## Components

### `valkey-wasm/` (source vendored from fork, built locally)

- Upstream: `michaelkremenetsky/valkey-wasm` (Valkey C engine under `src/` plus WASI reactor bridge under `src/wasi/`)
- Fork: `https://github.com/coreseekdev/valkey-wasm`
- Pinned upstream commit: `60e471dae1e5a37c58bc7a38352c7045c2f1ff3b`
- License: BSD-3-Clause (`LICENSE` explicitly covers the `src/wasi/` integration layer, patches, scripts, and bridge; Valkey `src/COPYING` retained)

Local patches applied to the vendored tree:

1. `scripts/build.sh` defaults `WASI_SDK` to `/opt/wasi-sdk` instead of the upstream author's local macOS path.
2. SJLJ compilation flags add `-mllvm -wasm-use-legacy-eh=false`. With `wasi-sdk 35.0` (LLVM 23), `-mllvm -wasm-enable-sjlj` alone emits legacy `try` opcodes rejected by current browsers and Wasmtime; this flag switches SJLJ lowering to standardized Wasm EH (`try_table`).

Rebuild with wasi-sdk 35.0 installed at `/opt/wasi-sdk`:

```bash
cd vendor/valkey-wasm
WASI_SDK=/opt/wasi-sdk bash scripts/build.sh
mkdir -p prebuilt
cp build/valkey.wasm prebuilt/valkey.wasm
```

`build/obj/` and intermediate logs are ignored by Git; `prebuilt/valkey.wasm` is tracked in Git so Rust/frontend builds do not require a C cross-compiler. Its SHA-256 is recorded in `manifest.json`.

Verify a build against an in-memory virtual socket bridge (no real TCP ports required, covering RESP, `INCRBYFLOAT` long-double handling, Lua/SJLJ error unwinding, transactions, streams, and `BLPOP` timeout):

```bash
node vendor/valkey-wasm/scripts/smoke-virtual.mjs
```

### `pglite/` and `pglite-socket/` (npm release packages, prebuilt Wasm)

- Upstream source: `electric-sql/pglite` (Apache-2.0)
- Fork: `https://github.com/coreseekdev/pglite`
- Upstream git commit at vendor time: `4ec58971c51c33df9a379e6cbc9c090ae30e90e6`
- Vendored packages (unpacked verbatim from official npm registry tarballs, sha512 `dist.integrity` verified):
  - `@electric-sql/pglite@0.6.4` -> `vendor/pglite`
  - `@electric-sql/pglite-socket@0.3.5` -> `vendor/pglite-socket`

The git monorepo does not commit compiled Wasm binaries, so the pinned npm release tarballs are vendored to guarantee byte-identical prebuilt `dist/pglite.wasm`, `initdb.wasm`, and `pglite.data`. Both `.tgz` integrity hashes and unpacked Wasm SHA-256 hashes are recorded in `manifest.json`.

Integration notes for the browser panel bundler (Vite):

- PGlite resolves `pglite.wasm`, `initdb.wasm`, and `pglite.data` via `new URL(..., import.meta.url)`; follow PGlite's bundler guidance (`worker: { format: 'es' }`, avoid esbuild-only URL patterns).
- For OPFS persistence in a Web Worker, PGlite 0.6.x uses `opfs-ahp://<name>` (`@electric-sql/pglite/worker` is also vendored in `dist/worker`).
- `@electric-sql/pglite-socket/dist` statically imports `net` because `PGLiteSocketServer` wraps Node's `net.createServer`. Browser code using only `PGLiteSocketHandler` must either alias `net` to a minimal stub in the bundler or implement the thin byte-stream adapter directly over PGlite's protocol API.

## License compliance

Do not strip `LICENSE`, `src/COPYING`, or source copyright headers from these directories when packaging or redistributing the product.
