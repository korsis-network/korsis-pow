#!/usr/bin/env bash
set -euo pipefail

# Korsis (KRSS) Two-Stage Bitcoin-Anchored Fair Launch Coordinator
#
# Stage 1 (--observe):
#   Polls mempool.space and blockstream.info until both report tip >= TARGET_BTC_HEIGHT
#   and agree on the identical 64-hex Bitcoin block hash, then writes an explicitly
#   UNPUBLISHED candidate TOML file (status = "candidate-unpublished").
#   --observe NEVER starts korsis-node or mining.
#
# Stage 2 (Authoritative Publication & Freeze — manual/release step):
#   Verify the candidate anchor, set status = "published", compute SHA-256, and
#   publish mainnet-launch.toml + checksum in the official release channel.
#
# Stage 3 (--launch):
#   Validates a published launch config (rejecting unpublished candidates and
#   nonproduction examples) and launches korsis-node with --launch-config.

MEMPOOL_API="${KORSIS_MEMPOOL_API:-https://mempool.space/api}"
BLOCKSTREAM_API="${KORSIS_BLOCKSTREAM_API:-https://blockstream.info/api}"
POLL_SECS="${KORSIS_POLL_SECS:-15}"
MAX_POLLS="${KORSIS_MAX_POLLS:-0}" # 0 = unlimited

CURL_OPTS=(-fsSL --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 10)
if [[ "${KORSIS_ALLOW_MOCK_HTTP:-0}" == "1" ]]; then
  CURL_OPTS=(-fsSL --connect-timeout 5 --max-time 10)
fi

usage() {
  cat <<EOF
Usage:
  $0 --suggest-7d
  $0 --observe <TARGET_BTC_HEIGHT> --out <CANDIDATE_TOML> [--force]
  $0 --launch --config <PUBLISHED_TOML> --miner-address <krss1_...> [-- extra korsis-node args...]

Workflow:
  1. Announce target height ~7 days (+1,008 BTC blocks) ahead (--suggest-7d).
  2. Observe dual-explorer agreement and write an unpublished candidate (--observe).
  3. Publish & freeze authoritative mainnet-launch.toml (status = "published") + SHA-256.
  4. Launch node/miner using the published config (--launch).
EOF
}

fetch_tip_from() {
  local raw
  raw="$(curl "${CURL_OPTS[@]}" "$1" 2>/dev/null | tr -d '[:space:]' || true)"
  if [[ "$raw" =~ ^[1-9][0-9]*$ ]]; then
    printf '%s' "$raw"
    return 0
  fi
  return 1
}

fetch_hash_from() {
  local raw
  raw="$(curl "${CURL_OPTS[@]}" "$1" 2>/dev/null | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' || true)"
  if [[ "$raw" =~ ^[0-9a-f]{64}$ ]]; then
    printf '%s' "$raw"
    return 0
  fi
  return 1
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

cmd_suggest_7d() {
  local tip target
  tip="$(fetch_tip_from "${MEMPOOL_API}/blocks/tip/height" || fetch_tip_from "${BLOCKSTREAM_API}/blocks/tip/height" || true)"
  if ! [[ "$tip" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: failed to fetch valid Bitcoin tip height from explorers." >&2
    exit 1
  fi
  target=$(( 10#$tip + 1008 ))
  echo "Current Bitcoin Tip Height : $tip"
  echo "Recommended 7-Day Target   : $target (+1,008 BTC blocks, ~7 days expected)"
  echo "Announce publicly: 'Korsis (KRSS) Mainnet Genesis Anchor = Bitcoin Block #$target'"
  echo "Next step at target height: $0 --observe $target --out candidate-mainnet-launch.toml"
}

cmd_observe() {
  local target_height=""
  local out_file=""
  local force=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --out)
        [[ $# -ge 2 ]] || { echo "Error: --out requires a file path." >&2; exit 1; }
        out_file="$2"
        shift 2
        ;;
      --force)
        force=1
        shift
        ;;
      -*)
        echo "Error: unknown option '$1' for --observe." >&2
        usage >&2
        exit 1
        ;;
      *)
        if [[ -z "$target_height" ]]; then
          target_height="$1"
          shift
        else
          echo "Error: unexpected positional argument '$1' for --observe." >&2
          usage >&2
          exit 1
        fi
        ;;
    esac
  done

  if ! [[ "$target_height" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: TARGET_BTC_HEIGHT must be a positive base-10 integer (got '${target_height:-<empty>}')." >&2
    exit 1
  fi
  if [[ -z "$out_file" ]]; then
    echo "Error: --out <CANDIDATE_TOML> is required for --observe." >&2
    exit 1
  fi
  if [[ -e "$out_file" && "$force" -ne 1 ]]; then
    echo "Error: output file '$out_file' already exists (pass --force to overwrite)." >&2
    exit 1
  fi

  local required_tip=$(( 10#$target_height ))
  local polls=0
  echo "=== Korsis (KRSS) Genesis Anchor Observer (Stage 1 — No Auto-Launch) ==="
  echo "Target Bitcoin Block : #$required_tip"
  echo "Candidate Output     : $out_file (status = \"candidate-unpublished\")"
  echo "Polling explorers every ${POLL_SECS}s..."

  while true; do
    polls=$(( polls + 1 ))
    local tip_mem tip_bs hash_mem hash_bs
    tip_mem="$(fetch_tip_from "${MEMPOOL_API}/blocks/tip/height" || true)"
    tip_bs="$(fetch_tip_from "${BLOCKSTREAM_API}/blocks/tip/height" || true)"

    if [[ -n "$tip_mem" && -n "$tip_bs" ]] \
       && (( 10#$tip_mem >= required_tip && 10#$tip_bs >= required_tip )); then
      hash_mem="$(fetch_hash_from "${MEMPOOL_API}/block-height/${required_tip}" || true)"
      hash_bs="$(fetch_hash_from "${BLOCKSTREAM_API}/block-height/${required_tip}" || true)"

      if [[ -n "$hash_mem" && "$hash_mem" == "$hash_bs" ]]; then
        local tmp_file
        tmp_file="${out_file}.tmp.$$"
        cat > "$tmp_file" <<EOF
# ==============================================================================
# KORSIS (KRSS) — UNPUBLISHED CANDIDATE MAINNET LAUNCH CONFIGURATION
# ==============================================================================
# WARNING: THIS FILE IS AN UNPUBLISHED CANDIDATE GENERATED BY --observe.
# korsis-node REFUSES TO START WITH status = "candidate-unpublished".
# To freeze and publish this configuration authoritatively:
#   1. Independently verify genesis_anchor against Bitcoin Block #${required_tip}.
#   2. Change status to "published" in the canonical mainnet-launch.toml.
#   3. Compute and publish its SHA-256 checksum in the official release channel.
# ==============================================================================

format_version = 1
status = "candidate-unpublished"
project = "Korsis (KRSS)"
network = "mainnet"
chain_id = 0x4B520000
software_version = "1.0.1"
p2p_protocol_version = 3
btc_target_height = ${required_tip}
genesis_anchor = "${hash_mem}"

pow_algorithm = "KorsisHash-v1 (Argon2id 16384 KiB, t=1, p=1 + SHA3-256)"
target_block_secs = 60
asert_halflife_secs = 14400
max_supply_quanta = 2100000000000000
EOF
        mv -f "$tmp_file" "$out_file"
        local digest
        digest="$(sha256_file "$out_file")"
        printf '\nDual-explorer agreement observed for Bitcoin Block #%d: %s\n' "$required_tip" "$hash_mem"
        echo "Wrote unpublished candidate config: $out_file"
        echo "Candidate SHA-256                 : $digest"
        echo "IMPORTANT: Mining has NOT started. Publish and freeze mainnet-launch.toml (status = \"published\") before running --launch."
        return 0
      fi
      printf '\rExplorer hash mismatch or transient error (mempool=%s blockstream=%s); retrying...   ' "${hash_mem:-err}" "${hash_bs:-err}"
    else
      printf '\rWaiting for BTC #%d (tip >= %d) | mempool=%s blockstream=%s   ' \
        "$required_tip" "$required_tip" "${tip_mem:-err}" "${tip_bs:-err}"
    fi

    if (( MAX_POLLS > 0 && polls >= MAX_POLLS )); then
      printf '\nError: reached KORSIS_MAX_POLLS=%d without dual-explorer agreement for Bitcoin Block #%d.\n' "$MAX_POLLS" "$required_tip" >&2
      return 1
    fi
    sleep "$POLL_SECS"
  done
}

cmd_launch() {
  local config_file=""
  local miner_addr=""
  local extra_args=()

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --config)
        [[ $# -ge 2 ]] || { echo "Error: --config requires a file path." >&2; exit 1; }
        config_file="$2"
        shift 2
        ;;
      --miner-address)
        [[ $# -ge 2 ]] || { echo "Error: --miner-address requires a krss1_... address." >&2; exit 1; }
        miner_addr="$2"
        shift 2
        ;;
      --)
        shift
        extra_args+=("$@")
        break
        ;;
      *)
        extra_args+=("$1")
        shift
        ;;
    esac
  done

  if [[ -z "$config_file" ]]; then
    echo "Error: --config <PUBLISHED_TOML> is required for --launch." >&2
    exit 1
  fi
  if [[ ! -r "$config_file" ]]; then
    echo "Error: launch config file not found or not readable: $config_file" >&2
    exit 1
  fi
  if ! [[ "$miner_addr" =~ ^krss1_[0-9a-f]{64}$ ]]; then
    echo "Error: --miner-address must be a 70-char lowercase krss1_... address." >&2
    exit 1
  fi

  # Pre-flight fail-closed check before invoking korsis-node (which also validates strictly).
  if ! grep -Eq '^[[:space:]]*status[[:space:]]*=[[:space:]]*"published"[[:space:]]*(#.*)?$' "$config_file"; then
    echo "Error: refusing to launch from '$config_file': status must be \"published\" (unpublished candidates and example templates are rejected)." >&2
    exit 1
  fi
  if grep -Eq '^[[:space:]]*btc_target_height[[:space:]]*=[[:space:]]*0[[:space:]]*(#.*)?$' "$config_file"; then
    echo "Error: refusing to launch from '$config_file': placeholder btc_target_height = 0 is not allowed on mainnet." >&2
    exit 1
  fi

  local root_dir node_bin
  root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  node_bin="${KORSIS_NODE_BIN:-$root_dir/target/release/korsis-node}"
  if [[ ! -x "$node_bin" ]]; then
    echo "Error: korsis-node binary not found or not executable at $node_bin." >&2
    echo "Build it first with: cargo build --release --locked --workspace" >&2
    exit 1
  fi

  echo "Launching Korsis (KRSS) Mainnet Node & Miner from published config: $config_file"
  if [[ ${#extra_args[@]} -gt 0 ]]; then
    exec "$node_bin" \
      --network mainnet \
      --launch-config "$config_file" \
      --mine \
      --miner-address "$miner_addr" \
      "${extra_args[@]}"
  else
    exec "$node_bin" \
      --network mainnet \
      --launch-config "$config_file" \
      --mine \
      --miner-address "$miner_addr"
  fi
}

case "${1:-}" in
  --suggest-7d)
    shift
    cmd_suggest_7d "$@"
    ;;
  --observe)
    shift
    cmd_observe "$@"
    ;;
  --launch)
    shift
    cmd_launch "$@"
    ;;
  -h|--help|"")
    usage
    exit 1
    ;;
  *)
    echo "Error: direct auto-launch is disabled. Use --observe to generate an unpublished candidate, publish & freeze mainnet-launch.toml, then run --launch." >&2
    usage >&2
    exit 1
    ;;
esac
