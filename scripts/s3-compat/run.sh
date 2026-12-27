#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export TMPDIR="$ROOT/.s3-compat-run/tmp"
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"

if [ ! -f vendor/s3-tests/s3tests/functional/test_s3.py ]; then
  git submodule update --init vendor/s3-tests
fi

if [ ! -x .venv-s3-tests/bin/python ]; then
  python3 -m venv .venv-s3-tests
fi
.venv-s3-tests/bin/python -m pip install -q -r scripts/s3-compat/requirements.txt

cargo build -p wws-s3 --target wasm32-wasip1 --release
cp target/wasm32-wasip1/release/wws-s3.wasm vendor/s3/prebuilt/s3.wasm
cargo build -p wasm-workers-server

exec .venv-s3-tests/bin/python scripts/s3-compat/run.py "$@"
