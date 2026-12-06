#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

sudo apt-get update && sudo apt-get install -y build-essential ufw curl git
id -u korsis >/dev/null 2>&1 || sudo useradd --system --no-create-home --shell /usr/sbin/nologin korsis
sudo install -d -o korsis -g korsis -m 0750 /var/lib/korsis
sudo install -d -o root -g korsis -m 0750 /etc/korsis

if [[ -x "$ROOT_DIR/target/release/korsis-node" ]]; then
  sudo install -m 0755 "$ROOT_DIR/target/release/korsis-node" /usr/local/bin/korsis-node
else
  echo "Note: build release binaries first (cargo build --release --locked --workspace), then run:"
  echo "  sudo install -m 0755 target/release/korsis-node /usr/local/bin/korsis-node"
fi

sudo install -m 0644 "$ROOT_DIR/deploy/korsis-seed.service" /etc/systemd/system/korsis-seed.service
sudo systemctl daemon-reload

sudo ufw default deny incoming && sudo ufw default allow outgoing
sudo ufw allow 22/tcp && sudo ufw allow 30333/tcp && sudo ufw --force enable

echo "VPS seed node setup complete (ports 22 & 30333 open; RPC 8545 localhost-only)."
echo "MANDATORY before first-time mainnet initialization: place the authoritative launch config or genesis anchor in /etc/korsis/seed.env:"
echo "  echo 'KORSIS_EXTRA_ARGS=\"--launch-config /etc/korsis/mainnet-launch.toml\"' | sudo tee /etc/korsis/seed.env >/dev/null"
echo "  # (or: echo 'KORSIS_EXTRA_ARGS=\"--genesis-anchor <64-hex-btc-hash>\"' | sudo tee /etc/korsis/seed.env >/dev/null)"
echo "  sudo systemctl enable --now korsis-seed.service"
