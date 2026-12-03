#!/bin/sh
# Builds the signer (signer/, ledger_core compiled to WebAssembly) into signer-pkg/, and copies
# its .wasm to public/signer/, where the signer worker fetches it. Needs Rust with the
# wasm32-unknown-unknown target for the repository's pinned toolchain, and wasm-pack.
set -eu
cd "$(dirname "$0")/.."
wasm-pack build signer --target web --release --out-dir ../signer-pkg --no-pack
mkdir -p public/signer
cp signer-pkg/demo_wallet_signer_bg.wasm public/signer/demo_wallet_signer_bg.wasm
