#!/usr/bin/env bash
# Rebuilds both prebuilt S3 Wasm artifacts:
# - s3.wasm      : host-bridge worker using `wws_http` streaming imports (native wws & browser lab)
# - s3-wasi.wasm : pure WASI Preview1 worker (stdin/stdout frames, zero custom imports, for `wasmtime run`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

if ! rustup target list --installed | grep -q '^wasm32-wasip1$'; then
  rustup target add wasm32-wasip1
fi

cargo build -p wws-s3 --target wasm32-wasip1 --release
mkdir -p vendor/s3/prebuilt
cp target/wasm32-wasip1/release/wws-s3.wasm vendor/s3/prebuilt/s3.wasm

cargo build -p wws-s3 --no-default-features --features pure-wasi --bin wws-s3-wasi --target wasm32-wasip1 --release
cp target/wasm32-wasip1/release/wws-s3-wasi.wasm vendor/s3/prebuilt/s3-wasi.wasm

python3 - <<'PY'
def import_modules(path):
    data = open(path, 'rb').read()
    pos = 8
    def uleb(p):
        r = 0
        s = 0
        while True:
            b = data[p]; p += 1
            r |= (b & 0x7f) << s
            if not (b & 0x80):
                return r, p
            s += 7
    def name(p):
        n, p = uleb(p)
        return data[p:p + n].decode(), p + n
    mods = set()
    while pos < len(data):
        sid = data[pos]; pos += 1
        sz, pos = uleb(pos)
        end = pos + sz
        if sid == 2:
            n, pos = uleb(pos)
            for _ in range(n):
                m, pos = name(pos)
                _, pos = name(pos)
                kind = data[pos]; pos += 1
                if kind == 0:
                    _, pos = uleb(pos)
                elif kind == 1:
                    pos += 1
                    fl, pos = uleb(pos)
                    _, pos = uleb(pos)
                    if fl:
                        pos += 1
                elif kind == 2:
                    fl, pos = uleb(pos)
                    _, pos = uleb(pos)
                    if fl:
                        pos += 1
                elif kind == 3:
                    pos += 2
                mods.add(m)
        pos = end
    return sorted(mods)

host_mods = import_modules('vendor/s3/prebuilt/s3.wasm')
pure_mods = import_modules('vendor/s3/prebuilt/s3-wasi.wasm')
assert host_mods == ['wasi_snapshot_preview1', 'wws_http'], f"unexpected s3.wasm imports: {host_mods}"
assert pure_mods == ['wasi_snapshot_preview1'], f"unexpected s3-wasi.wasm imports: {pure_mods}"
print(f"verified imports: s3.wasm={host_mods}, s3-wasi.wasm={pure_mods}")
PY

ls -lh vendor/s3/prebuilt/s3.wasm vendor/s3/prebuilt/s3-wasi.wasm
