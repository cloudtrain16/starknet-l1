#!/bin/sh
# Vercel's build: its image has no Rust, so this installs the repository's pinned toolchain,
# the WebAssembly target and wasm-pack, then builds the signer and the app.
set -eu
if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
  . "$HOME/.cargo/env"
fi
cd "$(dirname "$0")/.."
# The toolchain the repository's rust-toolchain.toml pins, two directories up.
rustup toolchain install
rustup target add wasm32-unknown-unknown
# The version CI pins (.github/workflows/demo-wallet.yml).
if ! command -v wasm-pack >/dev/null 2>&1; then
  cargo install wasm-pack --version 0.15.0 --locked
fi
sh scripts/build-signer.sh
# Webpack, not Turbopack: Turbopack's production build copies the signer worker's TypeScript
# as a raw asset instead of bundling it.
pnpm exec next build --webpack
