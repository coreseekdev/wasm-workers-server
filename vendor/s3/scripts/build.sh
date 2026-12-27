#!/usr/bin/env bash
# Rebuilds the prebuilt S3 Wasm worker from crates/s3 into vendor/s3/prebuilt/s3.wasm.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

if ! rustup target list --installed | grep -q '^wasm32-wasip1$'; then
  rustup target add wasm32-wasip1
fi

cargo build -p wws-s3 --target wasm32-wasip1 --release
mkdir -p vendor/s3/prebuilt
cp target/wasm32-wasip1/release/wws-s3.wasm vendor/s3/prebuilt/s3.wasm
ls -lh vendor/s3/prebuilt/s3.wasm
