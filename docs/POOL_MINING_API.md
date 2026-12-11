# Korsis (`KRSS`) — External Mining Pool RPC Specification

Korsis exposes a typed, minimal-attack-surface REST JSON mining interface on `korsis-rpc` (bound to `127.0.0.1:8545` by default).

## Security Design (Post-Quantum Alignment)
- **Typed REST JSON over JSON-RPC 2.0:** Eliminates JSON-RPC batching DoS vectors around memory-hard Argon2id (`KorsisHash-v1`) and NIST FIPS 204 ML-DSA-65 verification.
- **Strict Post-Quantum Miner Addresses:** `miner_addr` must be a valid lowercase 70-char `krss1_` address.
- **DoS-Hardened Validation Order:** `POST /api/v1/submit-block` validates block size (`<= MAX_BLOCK_BYTES`, `<= 500` txs), height, `prev_hash`, `tx_root`, `witness_root`, strict Median-Time-Past (`timestamp > MTP` and `<= now + MAX_FUTURE_DRIFT_SECS`), and exact ASERT-2D target *before* executing bounded Argon2id verification (`MAX_BLOCK_SUBMISSIONS_CONCURRENCY = 2`).
- **Transport Isolation:** Bind `korsis-rpc` to `127.0.0.1:8545` alongside your Stratum server (do not expose RPC directly to the public internet without mTLS / reverse-proxy auth).

---

## Endpoints

### 1. Polling for New Work (`GET /api/v1/mining-info` or `GET /api/v1/health`)
Both endpoints include `block_height` and `tip_hash` (64-char hex). Poll either endpoint every ~1–2s; whenever `tip_hash` changes (new block or reorg), fetch a fresh template.

### 2. Fetching a Block Template (`GET /api/v1/block-template/:miner_addr`)
Returns the next canonical ASERT-2D `BlockHeader` template paying coinbase + fees to `miner_addr`:

```json
{
  "header": {
    "height": 1,
    "prev_hash": [0, "... 32 bytes ..."],
    "tx_root": [0, "... 32 bytes ..."],
    "witness_root": [0, "... 32 bytes ..."],
    "state_root": [0, "... 32 bytes ..."],
    "timestamp": 1765419000,
    "target": [0, 15, 255, "... 32 bytes ..."],
    "nonce": 0,
    "miner": [0, "... 32 bytes ..."]
  },
  "header_bincode_hex": "<exact canonical bincode bytes of header>",
  "timestamp_offset": 136,
  "nonce_offset": 176,
  "transactions": [],
  "pow_params": {
    "algorithm": "KorsisHash-v1 (Argon2id + SHA3-256)",
    "argon2_variant": "Argon2id",
    "argon2_version": "0x13",
    "memory_kib": 16384,
    "iterations": 1,
    "parallelism": 1,
    "output_len": 32,
    "target_block_secs": 60,
    "asert_halflife_secs": 14400,
    "salt_hex": "<16-byte salt = prev_hash[0..8] || height_le_u64>",
    "target_hex": "<32-byte big-endian 256-bit target>"
  },
  "min_timestamp_exclusive": 0,
  "max_timestamp_inclusive": 1765419600,
  "reward_quanta": 500000000,
  "fees_quanta": 0
}
```

#### Hashing `KorsisHash-v1` (No Rust/Bincode Required)
Stratum servers in Go, Node, C++, or Python can hash directly from `header_bincode_hex` and `pow_params.salt_hex`:
1. Decode `buf = hex_decode(header_bincode_hex)` and `salt = hex_decode(pow_params.salt_hex)`.
2. *(Optional timestamp roll)* Write `timestamp` (u64 little-endian, strictly within `(min_timestamp_exclusive, max_timestamp_inclusive]`) at `buf[timestamp_offset .. timestamp_offset + 8]`.
3. For each candidate `nonce` (u64 little-endian):
   - Write `nonce_le = u64_to_le_bytes(nonce)` at `buf[nonce_offset .. nonce_offset + 8]`.
   - Compute `kdf = Argon2id(password=buf, salt=salt, m_cost=memory_kib, t_cost=iterations, parallelism=1, hash_len=32, version=0x13)`.
   - Compute `pow_hash = SHA3-256(kdf || nonce_le)`.
   - Valid share / block iff big-endian `pow_hash <= target` (256-bit unsigned integer comparison).
4. Changing `nonce` or `timestamp` (within bounds) does **not** alter `tx_root`, `witness_root`, or `state_root`.

### 3. Submitting a Solved Block (`POST /api/v1/submit-block`)
Update `header.nonce` (and `header.timestamp` if rolled) on the template's `header` object and POST:
```json
{
  "header": { "... updated BlockHeader ..." },
  "pow_hash": [0, 1, "... 32 unsigned byte ints (0..255) ..."],
  "transactions": [ "... unchanged transactions array from template ..." ]
}
```

**Responses:**
- `200 OK`: `{"accepted": true, "height": 1, "pow_hash": "<64-char hex>"}`
- `400 Bad Request`: `{"accepted": false, "code": "invalid_pow" | "invalid_target" | "invalid_timestamp" | "invalid_tx_root" | "invalid_witness_root" | "invalid_size" | "invalid_state", "error": "..."}`
- `409 Conflict`: `{"accepted": false, "code": "stale", "error": "stale block or height mismatch"}`
- `503 Service Unavailable`: `{"accepted": false, "code": "busy", "error": "..."}`

### 4. Block Confirmation & Payout Endpoints
- `GET /api/v1/block/:height` — check `pow_hash` to verify a mined block is still canonical (not orphaned).
- `GET /api/v1/balance/:addr` — check pool wallet balance and next `nonce`.
- `POST /api/v1/tx` — broadcast signed ML-DSA-65 payout transactions (or use `korsis-wallet send`).

---

## Recommended Confirmation Depths (60s Target Blocks)
- **Mining Pools (payout maturity):** 60–100 blocks (~1–1.7 hours)
- **Exchanges (deposits):** 120 blocks (~2 hours) during initial launch, relaxing to 60 blocks once network hashrate stabilizes
