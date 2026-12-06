#!/usr/bin/env bash
set -euo pipefail

# Executable binary rehearsal using compiled korsis-wallet and korsis-node
# binaries plus scripts/btc_genesis_launch.sh. Runs offline in an isolated temp dir
# with synthetic keys, verifying exact CLI output and error messages (no '|| true').

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WALLET_BIN="${KORSIS_WALLET_BIN:-$ROOT_DIR/target/release/korsis-wallet}"
NODE_BIN="${KORSIS_NODE_BIN:-$ROOT_DIR/target/release/korsis-node}"
LAUNCH_SCRIPT="$ROOT_DIR/scripts/btc_genesis_launch.sh"

for bin in "$WALLET_BIN" "$NODE_BIN"; do
  if [[ ! -x "$bin" ]]; then
    echo "Error: executable not found at $bin (run cargo build --release --locked --workspace first)" >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/korsis-local-rehearsal.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

expect_fail_with() {
  local expected_substr="$1"
  shift
  local out_file="$TMP_DIR/err.out"
  if "$@" >"$out_file" 2>&1; then
    echo "FAIL: command unexpectedly succeeded: $*" >&2
    cat "$out_file" >&2
    exit 1
  fi
  if ! grep -Fq "$expected_substr" "$out_file"; then
    echo "FAIL: expected error containing '$expected_substr', got:" >&2
    cat "$out_file" >&2
    exit 1
  fi
}

echo "=== [1/7] CLI smoke checks (--help) ==="
"$NODE_BIN" --help | grep -Fq "korsis-node"
"$WALLET_BIN" --help | grep -Fq "korsis-wallet"

echo "=== [2/7] Wallet keygen, verified address, overwrite protection & pay-uri ==="
export KORSIS_WALLET_PASSWORD="synthetic-rehearsal-pass-01"
"$WALLET_BIN" keygen --out "$TMP_DIR/miner.json" --show-seed >/dev/null
"$WALLET_BIN" keygen --algorithm slh-dsa-128s --out "$TMP_DIR/cold.json" >/dev/null

expect_fail_with "already exists" "$WALLET_BIN" keygen --out "$TMP_DIR/miner.json"

MINER_ADDR="$("$WALLET_BIN" address --keystore "$TMP_DIR/miner.json" --verify --raw)"
COLD_ADDR="$("$WALLET_BIN" address --keystore "$TMP_DIR/cold.json" --verify --raw)"
[[ "$MINER_ADDR" =~ ^krss1_[0-9a-f]{64}$ ]]
[[ "$COLD_ADDR" =~ ^krss1_[0-9a-f]{64}$ ]]
"$WALLET_BIN" pay-uri --address "$MINER_ADDR" --amount-krss 2.5 | grep -Fq "krss:${MINER_ADDR}?amount=2.5"

echo "=== [3/7] Offline sign-transfer & atomic no-clobber / self-overwrite protection ==="
"$WALLET_BIN" --devnet sign-transfer \
  --keystore "$TMP_DIR/miner.json" \
  --to "$COLD_ADDR" \
  --amount-krss 1.25 \
  --nonce 0 \
  --out "$TMP_DIR/tx0.json" >/dev/null
[[ -s "$TMP_DIR/tx0.json" ]]

expect_fail_with "already exists" \
  "$WALLET_BIN" --devnet sign-transfer --keystore "$TMP_DIR/miner.json" --to "$COLD_ADDR" --amount-krss 1.25 --nonce 0 --out "$TMP_DIR/tx0.json"

expect_fail_with "refusing to overwrite" \
  "$WALLET_BIN" --devnet sign-transfer --keystore "$TMP_DIR/miner.json" --to "$COLD_ADDR" --amount-krss 1.25 --nonce 0 --out "$TMP_DIR/miner.json" --force

echo "=== [4/7] Mainnet config rejection: example template, candidate, & contradictory metadata ==="
expect_fail_with "refusing non-published launch config" \
  "$NODE_BIN" --network mainnet --data-dir "$TMP_DIR/db_ex" --launch-config "$ROOT_DIR/docs/mainnet-launch.example.toml" --verify-db

MOCK_BIN="$TMP_DIR/mock_bin"
mkdir -p "$MOCK_BIN"
SYNTH_ANCHOR="000000000000000000099999999999999999999999999999999999999999abcd"
cat > "$MOCK_BIN/curl" <<EOF
#!/usr/bin/env bash
url="\${@: -1}"
case "\$url" in
  */blocks/tip/height) printf '950000' ;;
  */block-height/*) printf '%s' '$SYNTH_ANCHOR' ;;
  *) exit 22 ;;
esac
EOF
chmod +x "$MOCK_BIN/curl"

PATH="$MOCK_BIN:$PATH" KORSIS_MEMPOOL_API="https://mock.mempool" KORSIS_BLOCKSTREAM_API="https://mock.blockstream" \
  KORSIS_POLL_SECS=0 KORSIS_MAX_POLLS=1 \
  bash "$LAUNCH_SCRIPT" --observe 950000 --out "$TMP_DIR/candidate.toml" >/dev/null

expect_fail_with "refusing non-published launch config" \
  "$NODE_BIN" --network mainnet --data-dir "$TMP_DIR/db_cand" --launch-config "$TMP_DIR/candidate.toml" --verify-db

echo "=== [5/7] Promote candidate to published & verify contradictory metadata rejection ==="
sed 's/status = "candidate-unpublished"/status = "published"/' "$TMP_DIR/candidate.toml" > "$TMP_DIR/published.toml"
sed 's/target_block_secs = 60/target_block_secs = 10/' "$TMP_DIR/published.toml" > "$TMP_DIR/bad_meta.toml"
expect_fail_with "target_block_secs mismatch" \
  "$NODE_BIN" --network mainnet --data-dir "$TMP_DIR/db_meta" --launch-config "$TMP_DIR/bad_meta.toml" --verify-db

echo "=== [6/7] Published config persists genesis anchor & rejects conflicting anchor ==="
# On an empty DB, --verify-db persists chain_id + genesis_anchor then exits with the exact
# expected error 'database has no persisted state header' (never swallowed with '|| true').
expect_fail_with "database has no persisted state header" \
  "$NODE_BIN" --network mainnet --data-dir "$TMP_DIR/db_pub" --launch-config "$TMP_DIR/published.toml" --verify-db

# Re-opening the same DB with a conflicting genesis anchor must fail with exact mismatch error.
expect_fail_with "genesis_anchor mismatch" \
  "$NODE_BIN" --network mainnet --data-dir "$TMP_DIR/db_pub" --genesis-anchor "0000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" --verify-db

echo "=== [7/7] Cross-network isolation (devnet rejects mainnet launch config) ==="
expect_fail_with "network mismatch" \
  "$NODE_BIN" --devnet --data-dir "$TMP_DIR/db_dev" --launch-config "$TMP_DIR/published.toml" --verify-db

echo "PASS: all 7/7 executable binary rehearsal stages passed."
