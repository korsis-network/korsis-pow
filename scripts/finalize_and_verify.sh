#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if command -v sha256sum >/dev/null 2>&1; then
  SHA_CMD=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  SHA_CMD=(shasum -a 256)
else
  echo "Error: neither sha256sum nor shasum found." >&2
  exit 1
fi

echo "=== 1/5 Formatting Check ==="
cargo fmt --all -- --check

echo "=== 2/5 Clippy Strict Lint (--locked, -D warnings) ==="
cargo clippy --locked --workspace --all-targets -- -D warnings

echo "=== 3/5 Workspace Unit & Integration Tests (--locked) ==="
cargo test --locked --workspace

echo "=== 4/5 Release Build (--locked) ==="
cargo build --release --locked --workspace

echo "=== 5/5 Deterministic SHA256SUMS.txt Generation & Strict Verification ==="
TMP_SUMS="$(mktemp)"
trap 'rm -f "$TMP_SUMS"' EXIT

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git ls-files \
    | grep -v '^SHA256SUMS\.txt$' \
    | LC_ALL=C sort \
    | while IFS= read -r f; do
        [[ -f "$f" ]] && "${SHA_CMD[@]}" "$f"
      done > "$TMP_SUMS"
else
  find . \
    \( -path './.git' -o -path './.private-launch-kit' -o -path './target' -o -path './fuzz/target' -o -path './crates/wasm-wallet/target' -o -path './crates/wasm-wallet/pkg' \) -prune \
    -o -type f ! -name 'SHA256SUMS.txt' ! -name '.DS_Store' ! -name '*.zip' -print \
    | sed 's|^\./||' \
    | LC_ALL=C sort \
    | while IFS= read -r f; do
        "${SHA_CMD[@]}" "$f"
      done > "$TMP_SUMS"
fi

mv "$TMP_SUMS" SHA256SUMS.txt
trap - EXIT

"${SHA_CMD[@]}" -c SHA256SUMS.txt >/dev/null
echo "All $(wc -l < SHA256SUMS.txt | tr -d ' ') files verified OK"
