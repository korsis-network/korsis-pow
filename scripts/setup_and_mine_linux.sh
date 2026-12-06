#!/usr/bin/env bash
set -euo pipefail

THREADS="${1:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"
PEER="${2:-}"
if ! [[ "$THREADS" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: THREADS must be a positive integer (got '$THREADS')." >&2
  exit 1
fi

if ! command -v rustc >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 60 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.100.1
  # shellcheck source=/dev/null
  [[ -f "$HOME/.cargo/env" ]] && source "$HOME/.cargo/env"
fi
if command -v rustup >/dev/null 2>&1; then
  rustup toolchain install 1.100.1 --profile minimal --component rustfmt clippy || true
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

cargo test --locked --workspace
cargo build --release --locked --workspace

DATA_DIR="${HOME}/.korsis-pow"
mkdir -p "$DATA_DIR"
KEYSTORE="$DATA_DIR/miner.keystore.json"
if [[ ! -f "$KEYSTORE" ]]; then
  ./target/release/korsis-wallet keygen --out "$KEYSTORE" --show-seed
fi
MINER_ADDR="$(./target/release/korsis-wallet address --keystore "$KEYSTORE" --verify --raw)"
if [[ -z "$MINER_ADDR" ]]; then
  echo "Error: failed to read miner address from $KEYSTORE" >&2
  exit 1
fi

echo "=== [LOCAL DEVNET] Mining KRSS to $MINER_ADDR ($THREADS threads) | RPC http://127.0.0.1:8545 ==="
EXTRA_ARGS=()
if [[ -n "$PEER" ]]; then
  EXTRA_ARGS+=(--peers "$PEER")
fi
exec ./target/release/korsis-node \
  --devnet \
  --data-dir "$DATA_DIR" \
  --rpc-addr 127.0.0.1:8545 \
  --p2p-addr 0.0.0.0:30333 \
  --mine \
  --miner-address "$MINER_ADDR" \
  --threads "$THREADS" \
  "${EXTRA_ARGS[@]}"
