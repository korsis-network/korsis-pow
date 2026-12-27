# Korsis (`KRSS`) — v1.0.2

Zero-premine, 21M-cap, post-quantum Layer-1 blockchain in Rust built on the NIST PQC suite:

- **NIST FIPS 203 (`ML-KEM-768`) + `AES-256-GCM`:** Ephemeral forward-secret encrypted P2P transport with domain-separated, length-prefixed ML-DSA-65 self-asserted peer identity authentication (`DOMAIN_CTX_P2P_SERVER` / `DOMAIN_CTX_P2P_CLIENT`), incremental framing, and per-IP DoS/eclipse caps.
- **NIST FIPS 204 (`ML-DSA-65`):** Primary lattice-based transaction signatures with deterministic 256-bit seed derivation (`keygen --show-seed` / `recover`) and on-chain `pubkey_registry` caching (`--omit-pubkey` cuts subsequent ML-DSA-65 tx size by ~37%).
- **NIST FIPS 205 (`SLH-DSA-SHA2-128s`):** Stateless hash-based fallback and zero-balance opt-in timelocked escrow clawback independent of lattice assumptions.
- **Native L1 Custody Primitives:** Consensus-enforced `SpendingCapability` fixed-epoch allowances (`grant-allowance` / `delegate-spend` / `revoke-allowance`) and opt-in timelocked escrows (`start-unvault` / `finalize-unvault` / `clawback-unvault`) with capped escrow/delegate fees and zero-tombstone revocation.
- **KorsisHash-v1 & ASERT-2D Fair Launch:** Zero-allocation per-thread memory-hardened PoW (`Argon2id` 16 MiB + `SHA3-256`), pure-integer **ASERT-2D** difficulty adjustment, strict `MTP_11 < timestamp <= now + 600s` bounds, domain-separated binary Merkle `tx_root` and `witness_root`, and `--genesis-anchor` for a verifiable ~7-day (+1,008 Bitcoin blocks, launched upon dual-explorer hash agreement).

## Upgrading a node from v1.0.1

Verify the archive and package checksums. Keep a copy of the prior binary. Stop the node cleanly, replace the binary, then restart with the same data directory, launch file and arguments. Keep the original published launch file unchanged. Check `korsis-node --version`, the local health endpoint and the journal for increasing work and responsive peers.

The first startup has no saved peers. Keep using `--peers <host:port>` for independently operated peers you know, repeating the flag per endpoint. A seed receiving blocks can still have zero outbound responses. The `responsive` count in a sync pass measures replies to peer-list requests. It does not measure hash rate or prove tip agreement.

The local file `sync-peers-v1.txt` in the data directory stores up to 16 endpoints, one per IP, after direct tip agreement or a committed reorganization. Entries expire after seven days. The node checks chain ID, protocol version, genesis anchor and address policy before reuse. The file contains peer addresses. Keep it private and omit it from support posts. To discard the hints, stop the node and move only this file aside.

For [issue #14](https://github.com/korsis-network/korsis-pow/issues/14), compare matched 24–48 hour periods before and after upgrading. Record the build, UTC time range, pool blocks found and how many became stale. Count unique stale blocks divided by all blocks the pool found using the same confirmation window. Separately report the deepest committed rollback, responsive peers and a block height and hash that another node can check. Redact peer addresses and credentials.

## Architecture & Verification
- **Storage & Reorgs (Schema v2):** Embedded copy-on-write B-tree persistence (`redb`) using individually keyed state tables (`state_meta`, `state_accounts`, `state_capabilities`, `state_pubkeys`, `state_unvaults`), persisted `genesis_anchor` (mandatory non-zero on mainnet init), compact `BlockUndo` reverse deltas (`MAX_REORG_DEPTH = 1,000`), bounded `load_block_range_bounded`, unlimited-height streaming IBD, and O(1)-RAM disk-backed fork staging with atomic `commit_staged_reorg`.
- **Database Integrity Verification (`--verify-db`):** Startup `verify_canonical_consistency` validates height-0 genesis invariants (or tip `state_root`, issuance schedule, supply conservation, tip timestamp, and exact retained undo cumulative-work transitions). Operator `--verify-db` additionally walks every canonical block from Block #1 to tip to verify hash linkage and exact recomputed cumulative PoW work (`block_work`). Neither check replays full historical Argon2id PoW hashes, PQ signatures, ASERT retargeting, or transactions (planned for a future full-replay mode).
- **Mainnet Launch Configuration:** Canonical TOML launch configuration (`--launch-config <path>`) with anchor-freeze and 3-period Bitcoin reorganization policy documented in [`docs/MAINNET_LAUNCH.md`](docs/MAINNET_LAUNCH.md) (nonproduction template: [`docs/mainnet-launch.example.toml`](docs/mainnet-launch.example.toml)).
- **Testing & Fuzzing:** Workspace unit and integration test suite (`cargo test --locked --workspace`) covering cryptography, protocol/vault invariants, ASERT-2D sawtooth/Poisson tests, storage, P2P, RPC, wallet, and node reorgs, plus standalone `cargo-fuzz` targets in `fuzz/` (`fuzz_p2p_frame`, `fuzz_tx_validation`, `fuzz_pow_daa`).
- **Browser Signing Core:** Standalone WebAssembly crate in `crates/wasm-wallet/` (`ML-DSA-65` + `SLH-DSA-128s`).
- **Specification:** See [`docs/WHITEPAPER.md`](docs/WHITEPAPER.md).

## Quickstart
- **Verify & Build Locally:** `bash scripts/finalize_and_verify.sh`
- **Local Devnet Mining (macOS):** `chmod +x scripts/setup_and_mine_mac.sh && ./scripts/setup_and_mine_mac.sh 8 [peer_ip:30333]`
- **Local Devnet Mining (Windows):** `Set-ExecutionPolicy -Scope Process Bypass; .\scripts\setup_and_mine_windows.ps1 -Threads 12`
- **Local Devnet Mining (Linux):** `chmod +x scripts/setup_and_mine_linux.sh && ./scripts/setup_and_mine_linux.sh $(nproc) [peer_ip:30333]`
- **Bitcoin-Anchored Fair Mainnet Launch (Zero BTC Required):**
  1. `bash scripts/btc_genesis_launch.sh --suggest-7d`
  2. `bash scripts/btc_genesis_launch.sh --observe <TARGET_BTC_HEIGHT> --out candidate-mainnet-launch.toml` *(writes unpublished candidate; never starts mining)*
  3. Verify anchor, publish & freeze `mainnet-launch.toml` (`status = "published"`) + SHA-256 (see [`docs/MAINNET_LAUNCH.md`](docs/MAINNET_LAUNCH.md)).
  4. `bash scripts/btc_genesis_launch.sh --launch --config mainnet-launch.toml --miner-address <YOUR_KRSS_ADDRESS> [-- --peers <SEED_IP:30333>]`
  *(Pass `--cors-origin <browser-origin>` if connecting a mainnet node to a remote browser explorer.)*
- **3-Node Local Docker Cluster:** `cd deploy && docker compose up --build`
- **Ubuntu Seed Node:** `bash deploy/setup_vps_seed.sh`
