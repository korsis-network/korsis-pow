# Korsis (`KRSS`) — Authoritative Mainnet Launch Configuration & Fair-Launch Policy

This document defines the one-time mainnet launch configuration format, two-stage observation/publication workflow, anchor-freeze rules, Bitcoin reorganization policy, and operator verification procedure for **Korsis (`KRSS`) v1.0.1**.

## 1. Purpose & Trust Boundaries

Korsis enforces strict mainnet genesis identity at startup (`init_or_verify_genesis_anchor_strict`) and binds `(P2P_PROTOCOL_VERSION = 3, chain_id = 0x4B520000, genesis_anchor)` into every authenticated ML-KEM-768 + ML-DSA-65 P2P handshake. Because software shipped before the predetermined Bitcoin target block cannot know the future Bitcoin block hash in advance, the launch uses a **one-time canonical TOML launch configuration file** (`--launch-config <path>`):

- **No Permanent Administrator:** Korsis has **no** master consensus key, admin transaction, emergency minting authority, or post-genesis override. Once nodes initialize with the agreed launch configuration, network operation is governed solely by Proof-of-Work consensus and the 21,000,000 `KRSS` zero-premine monetary rules.
- **Scoped Launch Trust Assumption:** Publishing an authenticated launch announcement establishes a shared Schelling point for the one-time genesis anchor. Operators should still independently verify that `genesis_anchor` matches the predetermined Bitcoin block hash at `btc_target_height` via independent Bitcoin explorers or their own Bitcoin full node.

## 2. Canonical Launch Configuration Format (`format_version = 1`)

See [`docs/mainnet-launch.example.toml`](mainnet-launch.example.toml) for a clearly marked **nonproduction example** (`status = "nonproduction-example"`, `btc_target_height = 0`), which `korsis-node --launch-config` **rejects** for production mainnet.

Required fields validated fail-closed by `korsis-node --launch-config <path>` (unknown keys, duplicate keys, trailing non-comment content after quoted strings, non-`"published"` status values, placeholder `btc_target_height = 0` on mainnet, and mismatched `software_version` are all rejected):

| Field | Required Value / Constraint |
| :--- | :--- |
| `format_version` | `1` |
| `status` | `"published"` (rejects `"candidate-unpublished"`, `"nonproduction-example"`, etc.) |
| `project` | `"Korsis (KRSS)"` |
| `network` | `"mainnet"` (or `"devnet"` when running `--devnet`) |
| `chain_id` | `0x4B520000` (`1263665152`) for mainnet; `0x4B520001` for devnet |
| `software_version` | `"1.0.1"` is the original launch version. Node v1.0.2 also accepts its own package version. Keep the original published file unchanged. |
| `p2p_protocol_version` | `3` |
| `btc_target_height` | Predetermined Bitcoin block height (`>= 1` on mainnet) |
| `genesis_anchor` | 64-character lowercase hex Bitcoin block hash (non-zero on mainnet) |

Optional informational fields permitted by the strict key allowlist (each validated against compiled consensus constants when present):
- `pow_algorithm`: must match `"KorsisHash-v1 (Argon2id 16384 KiB, t=1, p=1 + SHA3-256)"` on mainnet (`256 KiB` on devnet)
- `target_block_secs`: must match `60` on mainnet (`10` on devnet)
- `asert_halflife_secs`: must match `14400` on mainnet (`600` on devnet)
- `max_supply_quanta`: must match `2100000000000000`
- `release_commit`: must be a 40-character lowercase hexadecimal Git commit SHA

If both `--launch-config` and `--genesis-anchor` are supplied, they must match exactly or `korsis-node` exits with an error. Passing a mainnet config to `--devnet` (or vice versa) is rejected.

## 3. Two-Stage Observation, Authoritative Freeze & Launch Procedure

`scripts/btc_genesis_launch.sh` enforces strict separation between observation and launch so that no operator can accidentally start mining before authoritative publication:

1. **Advance Announcement (~7 Days / +1,008 BTC Blocks):** Run `bash scripts/btc_genesis_launch.sh --suggest-7d` and publicly announce the predetermined `btc_target_height`, release commit SHA, and release archive `.sha256` checksums approximately 1,008 Bitcoin blocks (~7 days) ahead.
2. **Stage 1 — Dual-Explorer Observation (`--observe`, Never Launches):** Poll `mempool.space` and `blockstream.info` (or an independent Bitcoin Core node) until both report `tip >= btc_target_height` and agree on the identical 64-hex lowercase block hash:
   ```bash
   bash scripts/btc_genesis_launch.sh --observe <TARGET_BTC_HEIGHT> --out candidate-mainnet-launch.toml
   ```
   This writes an explicitly unpublished candidate (`status = "candidate-unpublished"`) and **never** starts `korsis-node` or mining.
3. **Stage 2 — Authoritative Publication & Freeze:** Independently verify `genesis_anchor` at `btc_target_height`, promote `status` to `"published"` in `mainnet-launch.toml`, compute its SHA-256 checksum (`sha256sum mainnet-launch.toml`), and publish `mainnet-launch.toml` plus its checksum in the official release channel. **The moment of publication freezes the authoritative Bitcoin genesis anchor permanently.**
4. **Stage 3 — Operator Initialization (`--launch`):** Seed nodes and miners verify the published checksum and start `korsis-node` using `mainnet-launch.toml` (directly via `--launch-config` or via `scripts/btc_genesis_launch.sh --launch`). Subsequent restarts preserve the persisted anchor automatically and reject any conflicting anchor.

## 4. Bitcoin Reorganization Policy (All Three Periods)

1. **Before Authoritative Anchor Publication:** If a Bitcoin reorganization occurs at `btc_target_height` *before* dual-explorer agreement and official publication of `mainnet-launch.toml`, the observer waits until both explorers agree on the post-reorg hash before generating a candidate and publishing.
2. **After Authoritative Publication, Before Korsis Block #1 Is Mined:** Once `mainnet-launch.toml` has been published and frozen, **the published `genesis_anchor` remains permanently authoritative even if Bitcoin subsequently reorganizes `btc_target_height` before Korsis Block #1 is mined.** Operators must **not** silently swap anchors; changing the anchor after publication would split early-initializing nodes and miners across incompatible P2P v3 networks.
3. **After Korsis Block #1 Has Been Mined:** The **selected Bitcoin genesis anchor** remains permanently frozen by the launch policy and is unaffected by any subsequent Bitcoin reorganization. Independently, the Korsis Proof-of-Work chain itself remains subject to normal heaviest-work PoW reorganizations within consensus rollback limits (`MAX_REORG_DEPTH = 1,000`).

## 5. Independent Operator & Seed-Node Verification

Korsis distributes three distinct checksum manifests—use the one matching your artifact:

- **Source Repository Manifest (`SHA256SUMS.txt`):** Verifies the checked-in source tree (`sha256sum -c SHA256SUMS.txt`; macOS: `shasum -a 256 -c SHA256SUMS.txt`).
- **External Release Archive Checksums (`<artifact>.tar.gz.sha256`):** Verifies each downloaded binary or WASM tarball before extraction (`sha256sum -c korsis-linux-x86_64.tar.gz.sha256`).
- **Internal Package Manifest (`PACKAGE_SHA256SUMS.txt`):** Contained inside each extracted native or WASM archive; verifies every file shipped in that specific package (`sha256sum -c PACKAGE_SHA256SUMS.txt`).

Operator setup commands:

- **Seed Node (Ubuntu / systemd):**
  ```bash
  bash deploy/setup_vps_seed.sh
  sudo install -m 0644 mainnet-launch.toml /etc/korsis/mainnet-launch.toml
  echo 'KORSIS_EXTRA_ARGS="--launch-config /etc/korsis/mainnet-launch.toml"' | sudo tee /etc/korsis/seed.env >/dev/null
  sudo systemctl enable --now korsis-seed.service
  ```
- **Miner Initialization (via published launch config):**
  ```bash
  MINER=$(./target/release/korsis-wallet address --keystore miner.keystore.json --verify --raw)
  bash scripts/btc_genesis_launch.sh --launch \
    --config mainnet-launch.toml \
    --miner-address "$MINER" -- --peers <SEED_IP:30333>
  ```
- **Operator Database Integrity Check (`--verify-db`):**
  ```bash
  ./target/release/korsis-node --network mainnet --data-dir /var/lib/korsis --verify-db
  ```

## 6. Mainnet Launch Checklist (Requires Explicit Founder Authorization)

- [ ] All CI gates pass on the exact release commit (`lint` including Bash/JS regression tests, `security-audit`, `test` on Linux/macOS/Windows, `check-wasm` + `wasm-pack`, `release.yml` pre-publish archive/manifest verification).
- [ ] Release tag `v1.0.1` published with verified platform archives, `.sha256` files, and internal `PACKAGE_SHA256SUMS.txt` manifests.
- [ ] Predetermined `btc_target_height` announced ~7 days (+1,008 BTC blocks) in advance.
- [ ] Dual-explorer agreement observed via `--observe`, verified, and `mainnet-launch.toml` (`status = "published"`) + SHA-256 published and frozen.
- [ ] Public seed nodes initialized with `mainnet-launch.toml` and verified via `/api/v1/genesis-proof`.
