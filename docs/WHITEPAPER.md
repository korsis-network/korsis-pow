# Korsis (`KRSS`): A Post-Quantum Proof-of-Work Sound Money & Programmable Vault Protocol

**Version:** `1.0.1` (Protocol v1)  
**Status:** Open-Source Protocol Specification (`v1.0.1`)  
**Monetary Policy:** Zero Premine • 21,000,000 `KRSS` Hard Cap • 8 Decimal Places (`1 KRSS = 100,000,000 quanta`)

---

## Abstract

Public-key cryptography securing modern TLS and legacy cryptocurrencies—specifically elliptic-curve digital signatures (`secp256k1` / ECDSA / Schnorr / Ed25519) and RSA—relies on the discrete logarithm problem and integer factorization. A cryptographically relevant quantum computer (CRQC) running Shor's algorithm breaks these assumptions in polynomial time, exposing any address with a revealed public key and enabling retroactive decryption of harvested network traffic ("harvest now, decrypt later").

**Korsis (`KRSS`)** is a sovereign, zero-premine, post-quantum Layer-1 blockchain engineered in Rust around the complete **NIST Post-Quantum Cryptography (PQC) Trifecta**:
1. **NIST FIPS 203 (`ML-KEM-768`)** + **AES-256-GCM** for mutually authenticated, forward-secret, post-quantum encrypted P2P networking.
2. **NIST FIPS 204 (`ML-DSA-65`)** for primary lattice-based transaction and node-identity signatures, with deterministic 256-bit seed derivation and on-chain public-key caching (~37% smaller subsequent transactions).
3. **NIST FIPS 205 (`SLH-DSA-SHA2-128s`)** as a live, stateless hash-based signature fallback and cold-vault clawback tier independent of lattice assumptions.

On top of this cryptographic foundation, Korsis introduces **KorsisHash-v1** (`Argon2id` + `SHA3-256`) memory-hardened Proof-of-Work (preventing direct SHA-256 ASIC repurposing), pure-integer **ASERT-2D** Difficulty Adjustment with strict Median-Time-Past (MTP) consensus rules, domain-separated binary Merkle `tx_root` and `witness_root` commitments, ACID transactional storage (`redb`) with LCA partial reorgs, a **~7-day Bitcoin block-hash genesis anchor** (`--genesis-anchor`, +1,008 BTC blocks expected, launched upon dual-explorer hash agreement), and **native Layer-1 custody primitives**—combining revocable `SpendingCapability` fixed-epoch allowances with opt-in timelocked `PendingUnvault` / `SLH-DSA-128s` clawbacks directly at Layer 1 without smart-contract attack surface.

---

## 1. Threat Model: Why Classical Elliptic-Curve Blockchains Are Vulnerable

### 1.1 Shor's Algorithm vs. Classical Public-Key Systems
Legacy blockchains depend on abelian hidden-subgroup problems:
- **ECDSA / Schnorr over `secp256k1` and `Ed25519`** (Bitcoin, Ethereum, Solana): broken by quantum discrete logarithm solvers. Any UTXO or account whose public key has appeared on-chain—or any transaction sitting in a mempool prior to confirmation—becomes vulnerable to private-key recovery and theft.

### 1.2 Grover's Algorithm vs. Symmetric Primitives & Hashing
Grover's search provides at most a quadratic speedup ($O(\sqrt{N})$) against unstructured search:
- **AES-256-GCM** retains $\ge 128$ bits of post-quantum confidentiality.
- **SHA3-256 (Keccak)** retains $\ge 128$ bits of post-quantum collision/preimage security.
- **Argon2id** combines memory-hardness with 256-bit output keys.

### 1.3 Cryptographic Agility Against Single-Family Failure
Relying solely on structured lattices (Module-LWE / Module-SIS) introduces single-family risk if an unforeseen mathematical breakthrough weakens lattice assumptions. Korsis addresses this at the protocol layer via algorithm-tagged `PublicKeyEnvelope` and `SignatureEnvelope` structures supporting both **ML-DSA-65** (lattice-based) and **SLH-DSA-SHA2-128s** (purely hash-based, relying only on SHA-2 security), backed by strict canonical length validation, domain-separated signing contexts, and cross-algorithm rejection tests.

---

## 2. Cryptographic Architecture (`korsis-cryptography`)

### 2.1 Algorithm Identifiers & Domain Separation
Every public key and signature carries an explicit 1-byte wire `AlgorithmId` (`#[repr(u8)]`):
- `0x01`: **ML-DSA-65** (NIST FIPS 204, `fips204` v0.5) — 1,952-byte public key, 3,309-byte signature, NIST Security Category 3.
- `0x02`: **SLH-DSA-SHA2-128s** (NIST FIPS 205, `fips205` v0.5) — 32-byte public key, 7,856-byte stateless hash-based signature, NIST Security Category 1 (chosen specifically as a purely hash-based assumption hedge against lattice breakthroughs while keeping cold-recovery signatures at ~7.8 KB rather than 16–30 KB at 192s/256s).

Signing domains are strictly separated via FIPS 204/205 context strings: `DOMAIN_CTX_TX = "KORSIS-POW-TX-V1"` for transactions, `DOMAIN_CTX_P2P_SERVER = "KORSIS-P2P-SRV-SIG-V1"` for P2P responder handshakes, and `DOMAIN_CTX_P2P_CLIENT = "KORSIS-P2P-CLI-SIG-V1"` for P2P initiator handshakes.

### 2.2 Quantum-Resistant Address Derivation
Addresses are 32-byte SHA3-256 commitments to both the algorithm tag and raw public key bytes:
$$\text{Address} = \text{SHA3-256}(\text{algorithm\_id} \parallel \text{pk\_bytes})$$
Encoded strictly in lowercase hex with the prefix `krss1_` (`krss1_<64 lowercase hex characters>`). Binding `algorithm_id` inside the address hash prevents cross-algorithm key substitution.

### 2.3 Deterministic Seed-Based Key Derivation & On-Chain Public-Key Caching
- **Deterministic Recovery:** `Keypair::derive_account_seed(master_seed, index)` derives child 32-byte seeds via domain-separated SHA3-256:
$$\text{seed}_i = \text{SHA3-256}(\text{"KORSIS-HD-MLDSA65-V1"} \parallel \text{master\_seed} \parallel \text{LE32}(i))$$
Each child seed feeds directly into FIPS 204 `ML-DSA-65::KG::keygen_from_seed`, enabling deterministic offline backup and multi-account recovery from a single 256-bit seed.
- **PQ Ledger Bloat Mitigation (`pubkey_registry`):** Because post-quantum public keys are large (1,952 bytes for ML-DSA-65), Korsis caches a signer's verified `PublicKeyEnvelope` in `LedgerState.pubkey_registry` on its first confirmed transaction. Subsequent transactions may set `Witness.public_key = None` (via `--omit-pubkey`), cutting serialized ML-DSA-65 standard transfer size by 1,952 bytes (~37%).

---

## 3. Consensus & Proof-of-Work (`korsis-pow`, `korsis-protocol`, `korsis-node`)

### 3.1 KorsisHash-v1 (Memory-Hardened PoW)
Every block header is hashed with **KorsisHash-v1** using reusable per-thread scratch memory (zero heap allocation per hash):
1. Serialize `BlockHeader` canonically (`height`, `prev_hash`, `tx_root`, `witness_root`, `state_root`, `timestamp`, `target`, `nonce`, `miner`).
2. Construct a 16-byte deterministic salt: $\text{salt} = \text{prev\_hash}[0..8] \parallel \text{LE64}(\text{height})$.
3. Compute 32-byte `Argon2id` (v0x13, parallelism $p=1$, iterations $t=1$, memory $m=16{,}384\text{ KiB}$ on mainnet / $256\text{ KiB}$ on devnet).
4. Finalize with $\text{pow\_hash} = \text{SHA3-256}(\text{kdf\_out} \parallel \text{LE64}(\text{nonce}))$.

A block is valid if and only if $\text{pow\_hash} \le \text{target}$ (unsigned 256-bit big-endian comparison).

### 3.2 Pure-Integer ASERT-2D Difficulty Adjustment (DAA)
To prevent sawtooth timestamp manipulation and Poisson truncation bias, Korsis uses pure-integer **ASERT-2D** (`retarget_asert`, matching the `aserti3-2d` cubic fixed-point approximation) anchored to Block #1:
- Target block time: $T_{\text{mainnet}} = 60\text{ s}$, $T_{\text{devnet}} = 10\text{ s}$.
- Halflife: $H_{\text{mainnet}} = 14{,}400\text{ s}$ (4 hours / 240 blocks), $H_{\text{devnet}} = 600\text{ s}$ (10 minutes / 60 blocks).
- Target formula: $\text{target}_{h+1} = \text{clamp}\left(\text{target}_A \cdot 2^{(\Delta t - T(\Delta h + 1)) / H},\; 1,\; \text{pow\_limit}\right)$, computed deterministically with 320-bit integer arithmetic and zero floating-point operations.

### 3.3 Heaviest-Chain Fork Choice, Strict MTP, Binary Merkle Roots & DoS Caps
- **Cumulative Work:** Each block contributes $\text{work}(\text{target}) = \max\left(1,\; \lfloor (2^{128} - 1) / \text{target}_{[0..16]} \rfloor\right)$ (saturating to $2^{128}-1$ if $\text{target}_{[0..16]} = 0$).
- **Strict Median-Time-Past (MTP):** Every block timestamp must satisfy $\text{MTP}_{11}(\text{recent blocks}) < \text{timestamp} \le \text{now\_unix} + 600\text{ s}$ (strict inequality unconditionally, blocking `timestamp == 0` chains and multi-hour future-drift stalls).
- **Binary Merkle Roots:** Both `compute_tx_root` (`0x00` leaves / `0x01` internal nodes) and `compute_witness_root` (committing optional public-key presence, 1-byte `AlgorithmId`, and length-prefixed public key & signature bytes) use domain-separated binary Merkle trees.
- **Protocol Bounds:** `MAX_TX_BYTES = 16 KiB`, `MAX_TXS_PER_BLOCK = 500`, `MAX_BLOCK_BYTES = 4 MiB`, `MAX_ALLOWED_RECIPIENTS = 64`, `MIN_TX_FEE_QUANTA = 1,000`, `MIN_FEE_PER_BYTE = 1`, `MAX_MEMPOOL_SIZE = 2,000` (with exact `u128` fee-per-byte sorting/eviction, up to 16 queued nonces per sender, and post-block `prune_invalid`).

### 3.4 Streaming State Root Commitment (`KORSIS-STATE-ROOT-V3`)
Every block header commits to the full deterministic ledger state by streaming sorted `BTreeMap` sections (`accounts`, `capabilities`, `pubkey_registry`, `pending_unvaults`, `total_minted`) directly into `SHA3-256` with pinned fixint little-endian `bincode` encoding and zero intermediate heap allocations.

### 3.5 Fair-Launch Bitcoin Genesis Anchor (`--launch-config` / `--genesis-anchor`)
To cryptographically prove zero premine and zero secret early mining before public launch—without requiring any participant to own BTC—Korsis anchors Block #1's `prev_hash` to a future Bitcoin block hash announced **~7 days (+1,008 Bitcoin blocks, expected)** in advance. `scripts/btc_genesis_launch.sh --observe` records an unpublished candidate once both `mempool.space` and `blockstream.info` independently report `tip >= TARGET_HEIGHT` and return the identical 64-hex hash; after authoritative publication and freeze of `mainnet-launch.toml` (`status = "published"`), operators initialize nodes with `--launch-config`.

---

## 4. Monetary Policy

| Parameter | Value |
| :--- | :--- |
| Ticker | `KRSS` |
| Premine / ICO / Dev Tax | **0 `KRSS` (100% fair-launch PoW)** |
| Smallest Unit | `1 quanta = 10^-8 KRSS` (`BASE_UNIT_QUANTA = 100,000,000`) |
| Initial Block Reward | `5.00000000 KRSS` (`500,000,000 quanta`) |
| Halving Interval | `2,100,000` blocks (~3.99 years at 60 s blocks) |
| Hard Supply Cap | `21,000,000 KRSS` (exact discrete integer halving sum: `20,999,999.72700000 KRSS`) |

`credit_coinbase` enforces `new_minted <= MAX_SUPPLY_QUANTA` as a hard consensus invariant, and `block_reward` guards `era >= 64 => 0` against shift wrap.

---

## 5. Native Programmable Vaults (`SpendingCapability` & Timelocked `PendingUnvault`)

Korsis embeds two deterministic, non-Turing-complete custody primitives natively at Layer 1:

### 5.1 Fixed-Epoch Spending Allowances (`SpendingCapability`)
- **`CreateCapability`**: A cold-storage master key delegates spending authority (up to 32 active capabilities per account) bounded by `0 < max_per_tx <= max_per_epoch` over fixed epoch buckets (`exec_height / epoch_blocks`, `epoch_blocks >= 1`), `expiry_height > exec_height`, and optional `allowed_recipients` (up to 64 addresses). Fixed epoch buckets allow spending up to `max_per_epoch` on each side of an epoch boundary.
- **`DelegateSpend`**: Atomically enforces `amount + fee` against `max_per_tx` and `max_per_epoch`, caps delegate fees at `MAX_DELEGATE_FEE_QUANTA` (`10 × MIN_TX_FEE_QUANTA`) to limit fee-routing leakage, and debits the master account.
- **`RevokeCapability`**: Single-transaction immediate revocation **deletes** the capability entry from state (zero tombstones).

### 5.2 Opt-In Timelocked Escrows & `SLH-DSA-128s` Emergency Clawback
- **`StartUnvault`**: Opt-in timelocked escrow moving at least `MIN_UNVAULT_AMOUNT` (`0.1 KRSS`, max 16 concurrent per account) into `PendingUnvault` with `destination`, `recovery_addr` (recommended: offline `SLH-DSA-SHA2-128s`), and `delay_blocks` (`1..=43,200`, ~30 days). This governs escrowed funds once created; un-escrowed liquid balances remain directly spendable by the account key.
- **`FinalizeUnvault`**: Releases escrowed funds to `destination` once `height >= unlock_height`. If `destination` has zero liquid balance, a capped fee (`<= MAX_ESCROW_FEE_QUANTA`) may be deducted from escrow; `owner` cannot deduct fees from escrow.
- **`ClawbackUnvault`**: During the delay window, `recovery_addr` can cancel an active escrow and sweep funds to safety—even at `0 KRSS` balance—with the escrow-deducted relay fee capped at `MAX_ESCROW_FEE_QUANTA`.

---

## 6. Post-Quantum Encrypted P2P Transport (`korsis-networking`)

Every peer-to-peer connection establishes an encrypted `PqP2pSession` (Protocol v3) using persistent `node_identity.key` ML-DSA-65 self-asserted identities (active MITM prevention requires pinning expected peer IDs out-of-band) and cryptographically binding every session to `(version=3, chain_id, genesis_anchor)`:
1. **ServerHello**: Responder generates ephemeral **ML-KEM-768** $(ek, dk)$ and signs a 4-byte length-prefixed transcript $\text{SHA3-256}(\text{"KORSIS-P2P-SERVER-AUTH-V3"} \parallel \text{ver} \parallel \text{chain\_id} \parallel \text{genesis\_anchor} \parallel \text{lp}(pk_S) \parallel \text{lp}(ek))$ under context `DOMAIN_CTX_P2P_SERVER`.
2. **ClientHello**: Initiator verifies `ver`, `chain_id`, `genesis_anchor`, and server signature, encapsulates $(ssk, ct) \leftarrow \text{Encaps}(ek)$, and signs $\text{SHA3-256}(\text{"KORSIS-P2P-CLIENT-AUTH-V3"} \parallel \text{ver} \parallel \text{chain\_id} \parallel \text{genesis\_anchor} \parallel \text{lp}(pk_S) \parallel \text{lp}(pk_C) \parallel \text{lp}(ek) \parallel \text{lp}(ct))$ under context `DOMAIN_CTX_P2P_CLIENT`.
3. **Directional AEAD**: Both sides derive directional 256-bit **AES-256-GCM** session keys (`Zeroizing<[u8; 32]>`) via length-prefixed SHA3-256 binding `chain_id`, `genesis_anchor`, `role_tag`, `ssk`, `server_pk_bytes`, `client_pk_bytes`, `ek`, and `ct`, encrypting frames with monotonic 64-bit sequence nonces.
4. **DoS & Eclipse Isolation**: Incremental `read_frame` (64 KiB initial buffer, zero pre-auth multi-MiB allocation), bounded `GetBlocks` (`load_block_range_bounded` in `spawn_blocking`), 64 global / 2 per-IP inbound connection caps, 2 per-IP peer-table cap, bounded shared-buffer outbound broadcasts, 30-min `AnnouncePort` TTL, DNS peer resolution with mainnet RFC1918/loopback/CGNAT/IPv4-mapped IPv6 filtering.

---

## 7. ACID Storage, Wallet Custody & Continuous Fuzzing (`korsis-storage`, `korsis-wallet`, `fuzz/`)

- **ACID Persistence (`redb` Schema v2):** Individually keyed state tables (`state_meta`, `state_accounts`, `state_capabilities`, `state_pubkeys`, `state_unvaults`), persisted `genesis_anchor` (mandatory non-zero on mainnet initialization), canonical blocks, compact reverse `BlockUndo` deltas (`MAX_REORG_DEPTH = 1,000`), and disk-backed fork staging (`FORK_STAGING_TABLE` / `FORK_UNDO_TABLE`) live in a single copy-on-write B-tree database (`chain.redb`), supporting unlimited-height streaming IBD, O(1)-RAM atomic disk-staged LCA reorgs (`commit_staged_reorg`), startup canonical consistency checks, and operator `--verify-db` full-chain audits.
- **Hardened Custody (`korsis-wallet`):** Zero-panic CLI defaulting to `--network mainnet`, atomic `create_new` keystore overwrite protection (`--force` required to overwrite), AES-256-GCM AAD (`korsis-ks|<ver>|<alg>|<addr>|<kdf>`), `fsync` + `0600` Unix permissions, `zeroize::Zeroizing` memory scrubbing, Unix & Windows hidden password prompts, exact 8-decimal Quanta parsing, `--omit-pubkey` guards, and RFC 3986 percent-encoded `krss:` payment URIs.
- **Continuous Fuzzing (`fuzz/`):** Standalone `cargo-fuzz` suite covering `fuzz_p2p_frame`, `fuzz_tx_validation`, and `fuzz_pow_daa`.

---

## 8. Roadmap

1. **Public Multi-Node Testnet:** Stress-test adversarial reorgs, peer churn, mempool eviction, and `SLH-DSA` clawbacks across geographically distributed nodes.
2. **Extended Fuzzing & Formal ACVP Vectors:** Run continuous nightly `cargo-fuzz` campaigns and integrate official NIST ACVP/KAT vector suites.
3. **Light-Client Merkle State Proofs & Hardware Wallets:** Upgrade `state_root` to an incremental Sparse Merkle Tree for compact mobile SPV proofs.
4. **~7-Day Bitcoin-Anchored Mainnet Genesis:** Lock the public future Bitcoin block target (+1,008 BTC blocks) via `--genesis-anchor` and launch open Proof-of-Work mining worldwide upon dual-explorer hash agreement.

---

## 9. Operational Specifications, Storage Compatibility & Scaling Roadmap

### 9.1 Authoritative Bitcoin Genesis Anchor Procedure & Reorganization Policy
- **Two-Stage Observation & Launch Configuration:** `scripts/btc_genesis_launch.sh --observe` polls both `mempool.space` and `blockstream.info` for `TARGET_HEIGHT` and writes an explicitly unpublished candidate (`status = "candidate-unpublished"`) without starting mining. Once verified, the canonical TOML launch configuration (`mainnet-launch.toml`, `status = "published"`, see [`docs/MAINNET_LAUNCH.md`](MAINNET_LAUNCH.md)) is published and permanently frozen, and operators launch via `scripts/btc_genesis_launch.sh --launch` or `korsis-node --launch-config`.
- **Bitcoin Reorganizations (All Three Periods):** (1) *Before publication:* wait for dual-explorer agreement on the post-reorg hash. (2) *After publication, before Korsis Block #1:* the frozen published `genesis_anchor` remains permanently authoritative so early nodes and miners do not split across incompatible P2P v3 networks. (3) *After Korsis Block #1:* the selected Bitcoin genesis anchor remains permanently frozen and unaffected by subsequent Bitcoin reorganizations, while the Korsis PoW chain itself remains subject to standard heaviest-work PoW reorganizations within consensus rollback limits (`MAX_REORG_DEPTH = 1,000`).

### 9.2 Storage Schema v2 Compatibility & Database Verification Scope
- `v1.0.1` uses Storage Schema v2 (individually keyed `redb` tables, compact `BlockUndo` reverse deltas bounded to `MAX_REORG_DEPTH = 1,000`, and disk-backed fork staging with atomic `commit_staged_reorg`). Opening a legacy v1 database or any non-empty store missing `schema_version` / `chain_id` / `genesis_anchor` metadata fails closed without modifying existing data.
- **Scope & Limitations of Verification:** Startup `verify_canonical_consistency` checks complete height-0 genesis invariants (or tip `state_root`, issuance schedule, supply conservation, tip timestamp, and exact retained undo cumulative-work transitions). Operator `--verify-db` additionally walks every canonical block from genesis to tip to verify hash linkage and exact recomputed cumulative PoW work (`block_work`). Neither check replays full historical Argon2id PoW hashes, PQ transaction signatures, ASERT difficulty retargeting, or historical transaction execution.

### 9.3 State-Root Scaling Roadmap (Protocol v2)
- Protocol v1 computes `KORSIS-STATE-ROOT-V3` by streaming all ordered `BTreeMap` state tables directly into `SHA3-256` with zero intermediate serialized buffers. While memory-safe, computation is linear `O(N)` in total ledger size.
- A future protocol-versioned upgrade (`KORSIS-STATE-ROOT-V4`) is planned to adopt an incremental authenticated Sparse Merkle Tree (or Verkle/Merkle-Patricia trie) so state-root updates scale as `O(k log N)` in the number of keys `k` touched per block while preserving v1 consensus determinism.
