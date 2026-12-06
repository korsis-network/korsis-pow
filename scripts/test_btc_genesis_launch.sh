#!/usr/bin/env bash
set -euo pipefail

# Reproducible regression suite for scripts/btc_genesis_launch.sh
# Uses mocked curl and mocked korsis-node binaries in an isolated temporary directory.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAUNCH_SCRIPT="$ROOT_DIR/scripts/btc_genesis_launch.sh"
EXAMPLE_CONFIG="$ROOT_DIR/docs/mainnet-launch.example.toml"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/korsis-launch-test.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

MOCK_BIN="$TMP_DIR/bin"
mkdir -p "$MOCK_BIN"
NODE_INVOKED_LOG="$TMP_DIR/node_invoked.log"

cat > "$MOCK_BIN/korsis-node" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$KORSIS_TEST_NODE_LOG"
exit 0
EOF
chmod +x "$MOCK_BIN/korsis-node"

cat > "$MOCK_BIN/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
url="${@: -1}"
case "$url" in
  https://mock.mempool/blocks/tip/height)
    [[ "${MOCK_MEM_TIP_FAIL:-0}" == "1" ]] && exit 22
    printf '%s' "${MOCK_MEM_TIP:-}"
    ;;
  https://mock.blockstream/blocks/tip/height)
    [[ "${MOCK_BS_TIP_FAIL:-0}" == "1" ]] && exit 22
    printf '%s' "${MOCK_BS_TIP:-}"
    ;;
  https://mock.mempool/block-height/*)
    [[ "${MOCK_MEM_HASH_FAIL:-0}" == "1" ]] && exit 22
    printf '%s' "${MOCK_MEM_HASH:-}"
    ;;
  https://mock.blockstream/block-height/*)
    [[ "${MOCK_BS_HASH_FAIL:-0}" == "1" ]] && exit 22
    printf '%s' "${MOCK_BS_HASH:-}"
    ;;
  *)
    echo "Unexpected mock curl URL: $url" >&2
    exit 99
    ;;
esac
EOF
chmod +x "$MOCK_BIN/curl"

export PATH="$MOCK_BIN:$PATH"
export KORSIS_MEMPOOL_API="https://mock.mempool"
export KORSIS_BLOCKSTREAM_API="https://mock.blockstream"
export KORSIS_POLL_SECS=0
export KORSIS_MAX_POLLS=1
export KORSIS_NODE_BIN="$MOCK_BIN/korsis-node"
export KORSIS_TEST_NODE_LOG="$NODE_INVOKED_LOG"

VALID_MINER="krss1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
HASH_A="0000000000000000000123456789abcdef0123456789abcdef0123456789abcd"
HASH_B="0000000000000000000fedcba9876543210fedcba9876543210fedcba9876543"

pass_count=0
assert_node_not_invoked() {
  if [[ -f "$NODE_INVOKED_LOG" ]]; then
    echo "FAIL: mock korsis-node was unexpectedly invoked: $(cat "$NODE_INVOKED_LOG")" >&2
    exit 1
  fi
}

echo "[1/8] Legacy direct auto-launch invocation is rejected..."
if bash "$LAUNCH_SCRIPT" 950000 "$VALID_MINER" >/dev/null 2>&1; then
  echo "FAIL: legacy positional invocation should fail" >&2
  exit 1
fi
assert_node_not_invoked
pass_count=$((pass_count + 1))

echo "[2/8] --observe refuses to generate candidate before target height..."
OUT_WAIT="$TMP_DIR/wait.toml"
if MOCK_MEM_TIP=949999 MOCK_BS_TIP=950000 MOCK_MEM_HASH="$HASH_A" MOCK_BS_HASH="$HASH_A" \
   bash "$LAUNCH_SCRIPT" --observe 950000 --out "$OUT_WAIT" >/dev/null 2>&1; then
  echo "FAIL: --observe should not succeed before both explorers reach target height" >&2
  exit 1
fi
[[ ! -e "$OUT_WAIT" ]] || { echo "FAIL: wait candidate file should not exist" >&2; exit 1; }
assert_node_not_invoked
pass_count=$((pass_count + 1))

echo "[3/8] --observe refuses to generate candidate when explorers disagree (pre-publication BTC reorg)..."
OUT_DISAGREE="$TMP_DIR/disagree.toml"
if MOCK_MEM_TIP=950000 MOCK_BS_TIP=950000 MOCK_MEM_HASH="$HASH_A" MOCK_BS_HASH="$HASH_B" \
   bash "$LAUNCH_SCRIPT" --observe 950000 --out "$OUT_DISAGREE" >/dev/null 2>&1; then
  echo "FAIL: --observe should fail when explorers disagree" >&2
  exit 1
fi
[[ ! -e "$OUT_DISAGREE" ]] || { echo "FAIL: disagree candidate file should not exist" >&2; exit 1; }
assert_node_not_invoked
pass_count=$((pass_count + 1))

echo "[4/8] --observe refuses to generate candidate on explorer failure or invalid hash..."
OUT_ERR="$TMP_DIR/err.toml"
if MOCK_MEM_TIP=950000 MOCK_BS_TIP=950000 MOCK_MEM_HASH_FAIL=1 MOCK_BS_HASH="$HASH_A" \
   bash "$LAUNCH_SCRIPT" --observe 950000 --out "$OUT_ERR" >/dev/null 2>&1; then
  echo "FAIL: --observe should fail on explorer error" >&2
  exit 1
fi
if MOCK_MEM_TIP=950000 MOCK_BS_TIP=950000 MOCK_MEM_HASH="not-a-hash" MOCK_BS_HASH="not-a-hash" \
   bash "$LAUNCH_SCRIPT" --observe 950000 --out "$OUT_ERR" >/dev/null 2>&1; then
  echo "FAIL: --observe should fail on invalid hash" >&2
  exit 1
fi
[[ ! -e "$OUT_ERR" ]] || { echo "FAIL: error candidate file should not exist" >&2; exit 1; }
assert_node_not_invoked
pass_count=$((pass_count + 1))

echo "[5/8] --observe generates unpublished candidate upon dual-explorer agreement WITHOUT launching node..."
CANDIDATE="$TMP_DIR/candidate.toml"
MOCK_MEM_TIP=950000 MOCK_BS_TIP=950001 MOCK_MEM_HASH="$HASH_A" MOCK_BS_HASH="$HASH_A" \
  bash "$LAUNCH_SCRIPT" --observe 950000 --out "$CANDIDATE" >/dev/null
grep -Fq 'status = "candidate-unpublished"' "$CANDIDATE"
grep -Fq "btc_target_height = 950000" "$CANDIDATE"
grep -Fq "genesis_anchor = \"$HASH_A\"" "$CANDIDATE"
assert_node_not_invoked
pass_count=$((pass_count + 1))

echo "[6/8] --launch rejects unpublished candidate AND distributed nonproduction example..."
if bash "$LAUNCH_SCRIPT" --launch --config "$CANDIDATE" --miner-address "$VALID_MINER" >/dev/null 2>&1; then
  echo "FAIL: --launch must reject candidate-unpublished config" >&2
  exit 1
fi
if bash "$LAUNCH_SCRIPT" --launch --config "$EXAMPLE_CONFIG" --miner-address "$VALID_MINER" >/dev/null 2>&1; then
  echo "FAIL: --launch must reject docs/mainnet-launch.example.toml" >&2
  exit 1
fi
assert_node_not_invoked
pass_count=$((pass_count + 1))

echo "[7/8] --launch invokes korsis-node with --launch-config only after authoritative publication..."
PUBLISHED="$TMP_DIR/mainnet-launch.toml"
sed 's/status = "candidate-unpublished"/status = "published"/' "$CANDIDATE" > "$PUBLISHED"
bash "$LAUNCH_SCRIPT" --launch --config "$PUBLISHED" --miner-address "$VALID_MINER" --threads 2 >/dev/null
[[ -f "$NODE_INVOKED_LOG" ]] || { echo "FAIL: mock korsis-node was not invoked" >&2; exit 1; }
grep -Fq -- "--network mainnet --launch-config $PUBLISHED --mine --miner-address $VALID_MINER --threads 2" "$NODE_INVOKED_LOG"
pass_count=$((pass_count + 1))

echo "[8/8] Post-reorg agreement produces post-reorg candidate hash cleanly..."
rm -f "$NODE_INVOKED_LOG"
CANDIDATE_REORG="$TMP_DIR/candidate-reorg.toml"
MOCK_MEM_TIP=950001 MOCK_BS_TIP=950001 MOCK_MEM_HASH="$HASH_B" MOCK_BS_HASH="$HASH_B" \
  bash "$LAUNCH_SCRIPT" --observe 950000 --out "$CANDIDATE_REORG" >/dev/null
grep -Fq "genesis_anchor = \"$HASH_B\"" "$CANDIDATE_REORG"
assert_node_not_invoked
pass_count=$((pass_count + 1))

echo "PASS: all ${pass_count}/8 btc_genesis_launch.sh regression tests passed."
