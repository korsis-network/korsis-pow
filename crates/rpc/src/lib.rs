use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderName, HeaderValue, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use korsis_cryptography::Address;
use korsis_networking::{NodeIdentity, P2pMessage};
use korsis_pow::{
    block_work, hash_meets_target, initial_target, korsis_pow_hash, pow_limit, retarget_asert,
    AsertAnchor, PowConfig,
};
use korsis_protocol::{
    block_reward, compute_tx_root, compute_witness_root, expected_cumulative_minted,
    median_time_past, Block, BlockHeader, LedgerState, Mempool, SignedTransaction,
    BASE_UNIT_QUANTA, CHAIN_ID_DEVNET, MAX_BLOCK_BYTES, MAX_FUTURE_DRIFT_SECS, MAX_SUPPLY_QUANTA,
    MAX_TXS_PER_BLOCK, MTP_WINDOW,
};
use korsis_storage::{ChainStore, GenesisProofSnapshot, StorageError};
use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_RPC_BODY_BYTES: usize = 128 * 1024;
/// JSON encoding of byte arrays expands ~4x over bincode; cap submit-block body proportionally.
pub const MAX_BLOCK_RPC_BODY_BYTES: usize = MAX_BLOCK_BYTES * 5;
pub const MAX_TX_SUBMISSIONS_PER_SEC: u64 = 50;
pub const MAX_NODE_TX_VALIDATIONS: usize = 16;
pub const MAX_GENESIS_PROOF_CONCURRENCY: usize = 2;
pub const MAX_BLOCK_SUBMISSIONS_CONCURRENCY: usize = 2;
const TEMPLATE_DRIFT_SAFETY_MARGIN_SECS: u64 = 15;

pub type GenesisProofCache = Arc<Mutex<Option<([u8; 32], u64, GenesisProofSnapshot)>>>;

#[derive(Clone)]
pub struct NodeRpcState {
    pub ledger: Arc<RwLock<LedgerState>>,
    pub mempool: Arc<RwLock<Mempool>>,
    pub store: Arc<ChainStore>,
    pub peers: Arc<RwLock<BTreeSet<String>>>,
    pub node_identity: Arc<NodeIdentity>,
    pub miner_interrupt: Arc<AtomicBool>,
    pub chain_id: u64,
    pub devnet: bool,
    pub pow_cfg: PowConfig,
    pub total_hashes: Arc<AtomicU64>,
    pub start_unix: u64,
    pub tx_rate_limiter: Arc<Mutex<(u64, u64)>>,
    pub tx_validation_semaphore: Arc<tokio::sync::Semaphore>,
    pub genesis_proof_cache: GenesisProofCache,
    pub genesis_proof_sem: Arc<tokio::sync::Semaphore>,
    pub block_submit_sem: Arc<tokio::sync::Semaphore>,
    pub cors_allow_origin: Option<String>,
}

#[derive(Serialize)]
struct MiningInfo {
    network: &'static str,
    version: &'static str,
    pow_algorithm: &'static str,
    block_height: u64,
    tip_hash: String,
    cumulative_work: String,
    next_block_reward_krss: f64,
    total_mined_krss: f64,
    max_supply_krss: f64,
    avg_local_hashrate_hs: f64,
    connected_peers: usize,
}

#[derive(Serialize)]
struct PowParamsResponse {
    algorithm: &'static str,
    argon2_variant: &'static str,
    argon2_version: &'static str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_len: usize,
    target_block_secs: u64,
    asert_halflife_secs: i64,
    salt_hex: String,
    target_hex: String,
}

#[derive(Serialize)]
struct BlockTemplateResponse {
    header: BlockHeader,
    /// Exact canonical bincode-serialized `BlockHeader` bytes used as Argon2id input.
    /// Non-Rust Stratum servers can patch `timestamp` (u64 LE) at `timestamp_offset` and
    /// `nonce` (u64 LE) at `nonce_offset` directly in-place without implementing bincode.
    header_bincode_hex: String,
    timestamp_offset: usize,
    nonce_offset: usize,
    transactions: Vec<SignedTransaction>,
    pow_params: PowParamsResponse,
    min_timestamp_exclusive: u64,
    max_timestamp_inclusive: u64,
    reward_quanta: u64,
    fees_quanta: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Computes the exact byte offsets of `timestamp` and `nonce` in `header.canonical_bytes()`.
fn compute_header_field_offsets(header: &BlockHeader, base_bytes: &[u8]) -> (usize, usize) {
    let mut ts_mut = header.clone();
    ts_mut.timestamp = ts_mut.timestamp.wrapping_add(1);
    let ts_bytes = ts_mut.canonical_bytes();
    let timestamp_offset = base_bytes
        .iter()
        .zip(ts_bytes.iter())
        .position(|(a, b)| a != b)
        .unwrap_or(0);

    let mut nonce_mut = header.clone();
    nonce_mut.nonce = nonce_mut.nonce.wrapping_add(1);
    let nonce_bytes = nonce_mut.canonical_bytes();
    let nonce_offset = base_bytes
        .iter()
        .zip(nonce_bytes.iter())
        .position(|(a, b)| a != b)
        .unwrap_or(0);

    (timestamp_offset, nonce_offset)
}

fn compute_pow_salt(header: &BlockHeader) -> [u8; 16] {
    let mut salt = [0u8; 16];
    salt[..8].copy_from_slice(&header.prev_hash[..8]);
    salt[8..16].copy_from_slice(&header.height.to_le_bytes());
    salt
}

fn expected_target_from_store(
    store: &ChainStore,
    next_height: u64,
    devnet: bool,
    cfg: PowConfig,
) -> Result<[u8; 32], StorageError> {
    if next_height <= 1 {
        return Ok(initial_target(devnet));
    }
    let b1 = store
        .load_block(1)?
        .ok_or_else(|| StorageError::Db("missing block #1 for ASERT anchor".into()))?;
    let prev_h = next_height - 1;
    let prev_b = store
        .load_block(prev_h)?
        .ok_or_else(|| StorageError::Db(format!("missing parent block #{prev_h}")))?;
    let anchor =
        AsertAnchor::from_block_one(b1.header.timestamp, b1.header.target, cfg.target_block_secs);
    Ok(retarget_asert(
        &anchor,
        prev_h,
        prev_b.header.timestamp,
        cfg.target_block_secs,
        cfg.asert_halflife_secs,
        pow_limit(devnet),
    ))
}

fn recent_mtp_from_store(store: &ChainStore, tip_height: u64) -> Result<u64, StorageError> {
    if tip_height == 0 {
        return Ok(0);
    }
    let start = tip_height
        .saturating_sub((MTP_WINDOW as u64).saturating_sub(1))
        .max(1);
    let mut ts = Vec::with_capacity(MTP_WINDOW);
    for h in start..=tip_height {
        let b = store
            .load_block(h)?
            .ok_or_else(|| StorageError::Db(format!("missing block #{h} for MTP")))?;
        ts.push(b.header.timestamp);
    }
    Ok(median_time_past(&ts))
}

async fn add_cors_headers(
    State(s): State<NodeRpcState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let Some(origin_str) = s.cors_allow_origin.as_deref() else {
        return next.run(req).await;
    };
    let Ok(origin_header) = HeaderValue::from_str(origin_str) else {
        return next.run(req).await;
    };

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        let h = resp.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_header);
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type"),
        );
        h.insert(
            HeaderName::from_static("access-control-allow-private-network"),
            HeaderValue::from_static("true"),
        );
        if origin_str != "*" {
            h.insert(header::VARY, HeaderValue::from_static("Origin"));
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_header);
    h.insert(
        HeaderName::from_static("access-control-allow-private-network"),
        HeaderValue::from_static("true"),
    );
    if origin_str != "*" {
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    resp
}

pub fn build_router(state: NodeRpcState) -> Router {
    let standard_routes = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/supply", get(supply))
        .route("/api/v1/supply-sink", get(supply_sink))
        .route("/api/v1/genesis-proof", get(genesis_proof))
        .route("/api/v1/mining-info", get(mining_info))
        .route("/api/v1/peers", get(get_peers))
        .route("/api/v1/balance/:addr", get(balance))
        .route("/api/v1/capabilities/:addr", get(capabilities))
        .route("/api/v1/block/:height", get(get_block))
        .route("/api/v1/tx", post(submit_tx))
        .route(
            "/api/v1/block-template/:miner_addr",
            get(get_block_template),
        )
        .layer(DefaultBodyLimit::max(MAX_RPC_BODY_BYTES));

    let block_submit_route = Router::new()
        .route("/api/v1/submit-block", post(submit_block))
        .layer(DefaultBodyLimit::max(MAX_BLOCK_RPC_BODY_BYTES));

    standard_routes
        .merge(block_submit_route)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            add_cors_headers,
        ))
        .with_state(state)
}

async fn health(State(s): State<NodeRpcState>) -> Json<serde_json::Value> {
    let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
    let m = s.mempool.read().unwrap_or_else(|e| e.into_inner());
    let p = s.peers.read().unwrap_or_else(|e| e.into_inner()).len();
    Json(serde_json::json!({
        "network": "Korsis (KRSS) Zero-Premine PoW",
        "version": env!("CARGO_PKG_VERSION"),
        "status": "ok",
        "chain_id": s.chain_id,
        "peer_id": s.node_identity.peer_id().to_krss_string(),
        "block_height": l.height,
        "tip_hash": hex::encode(l.last_block_hash),
        "cumulative_work": l.cumulative_work.to_string(),
        "mempool_size": m.len(),
        "total_accounts": l.accounts.len(),
        "known_peers": p
    }))
}

async fn supply(State(s): State<NodeRpcState>) -> Json<serde_json::Value> {
    let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
    Json(serde_json::json!({
        "ticker": "KRSS",
        "premine_krss": 0,
        "decimals": 8,
        "circulating_supply_quanta": l.total_minted,
        "circulating_supply_krss": (l.total_minted as f64) / (BASE_UNIT_QUANTA as f64),
        "max_supply_krss": (MAX_SUPPLY_QUANTA as f64) / (BASE_UNIT_QUANTA as f64)
    }))
}

async fn supply_sink(State(s): State<NodeRpcState>) -> Json<serde_json::Value> {
    let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
    let vaulted_quanta: u64 = l
        .pending_unvaults
        .values()
        .fold(0u64, |acc, v| acc.saturating_add(v.amount));
    let active_caps = l
        .capabilities
        .values()
        .filter(|c| !c.revoked && l.height <= c.expiry_height)
        .count();
    let effective_circ_quanta = l.total_minted.saturating_sub(vaulted_quanta);
    let vaulted_pct = if l.total_minted > 0 {
        (vaulted_quanta as f64 / l.total_minted as f64) * 100.0
    } else {
        0.0
    };
    Json(serde_json::json!({
        "ticker": "KRSS",
        "block_height": l.height,
        "total_mined_quanta": l.total_minted,
        "total_mined_krss": (l.total_minted as f64) / (BASE_UNIT_QUANTA as f64),
        "max_supply_krss": (MAX_SUPPLY_QUANTA as f64) / (BASE_UNIT_QUANTA as f64),
        "vaulted_escrow_quanta": vaulted_quanta,
        "vaulted_escrow_krss": (vaulted_quanta as f64) / (BASE_UNIT_QUANTA as f64),
        "vaulted_pct": vaulted_pct,
        "effective_circulating_krss": (effective_circ_quanta as f64) / (BASE_UNIT_QUANTA as f64),
        "pending_unvault_count": l.pending_unvaults.len(),
        "active_capabilities_count": active_caps,
        "cached_pubkeys_count": l.pubkey_registry.len(),
        "total_accounts": l.accounts.len()
    }))
}

async fn genesis_proof(State(s): State<NodeRpcState>) -> (StatusCode, Json<serde_json::Value>) {
    let (tip_hash, tip_height) = {
        let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
        (l.last_block_hash, l.height)
    };
    let cached = {
        let guard = s
            .genesis_proof_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|(h, ht, snap)| {
            if *h == tip_hash && *ht == tip_height {
                Some(snap.clone())
            } else {
                None
            }
        })
    };
    let snap = if let Some(hit) = cached {
        hit
    } else {
        let Ok(permit) = s.genesis_proof_sem.clone().try_acquire_owned() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "genesis-proof scan busy; retry shortly" })),
            );
        };
        let st = s.store.clone();
        let loaded = match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            st.load_genesis_proof_snapshot()
        })
        .await
        {
            Ok(Ok(snap)) => snap,
            Ok(Err(e)) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(
                        serde_json::json!({ "error": format!("storage error loading genesis snapshot: {e}") }),
                    ),
                );
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": format!("blocking worker error: {e}") })),
                );
            }
        };
        let mut guard = s
            .genesis_proof_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some((loaded.last_block_hash, loaded.height, loaded.clone()));
        loaded
    };

    let expected_minted_cap = expected_cumulative_minted(snap.height);
    let zero_premine_verified = snap.total_minted == expected_minted_cap && snap.supply_conserved;

    match snap.block_1 {
        Some(b1) => {
            if snap.height == 0 {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "inconsistent store: height is 0 but block #1 is present",
                        "current_height": snap.height,
                        "block_1": null
                    })),
                );
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "chain_id": s.chain_id,
                    "genesis_state_accounts": 0,
                    "genesis_premine_quanta": 0,
                    "supply_conserved": snap.supply_conserved,
                    "zero_premine_verified": zero_premine_verified,
                    "current_height": snap.height,
                    "total_mined_krss": (snap.total_minted as f64) / (BASE_UNIT_QUANTA as f64),
                    "block_1": {
                        "prev_hash_anchor": hex::encode(b1.header.prev_hash),
                        "pow_hash": hex::encode(b1.pow_hash),
                        "tx_root": hex::encode(b1.header.tx_root),
                        "witness_root": hex::encode(b1.header.witness_root),
                        "state_root": hex::encode(b1.header.state_root),
                        "timestamp": b1.header.timestamp,
                        "miner": b1.header.miner.to_krss_string()
                    }
                })),
            )
        }
        None => {
            if snap.height > 0 {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": format!("inconsistent store: height is {} but block #1 is missing", snap.height),
                        "current_height": snap.height,
                        "block_1": null
                    })),
                );
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "chain_id": s.chain_id,
                    "genesis_state_accounts": 0,
                    "genesis_premine_quanta": 0,
                    "supply_conserved": snap.supply_conserved,
                    "zero_premine_verified": snap.total_minted == 0 && snap.supply_conserved,
                    "current_height": snap.height,
                    "genesis_anchor_configured": hex::encode(snap.last_block_hash),
                    "block_1": null
                })),
            )
        }
    }
}

async fn mining_info(State(s): State<NodeRpcState>) -> Json<MiningInfo> {
    let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
    let p = s.peers.read().unwrap_or_else(|e| e.into_inner()).len();
    let elapsed = now_unix().saturating_sub(s.start_unix).max(1) as f64;
    let hashes = s.total_hashes.load(Ordering::Relaxed) as f64;
    Json(MiningInfo {
        network: "Korsis (KRSS)",
        version: env!("CARGO_PKG_VERSION"),
        pow_algorithm: "KorsisHash-v1 (Argon2id + SHA3-256)",
        block_height: l.height,
        tip_hash: hex::encode(l.last_block_hash),
        cumulative_work: l.cumulative_work.to_string(),
        next_block_reward_krss: (block_reward(l.height.saturating_add(1)) as f64)
            / (BASE_UNIT_QUANTA as f64),
        total_mined_krss: (l.total_minted as f64) / (BASE_UNIT_QUANTA as f64),
        max_supply_krss: (MAX_SUPPLY_QUANTA as f64) / (BASE_UNIT_QUANTA as f64),
        avg_local_hashrate_hs: hashes / elapsed,
        connected_peers: p,
    })
}

async fn get_peers(State(s): State<NodeRpcState>) -> Json<serde_json::Value> {
    let list: Vec<String> = s
        .peers
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();
    Json(serde_json::json!({ "peers": list }))
}

async fn balance(
    State(s): State<NodeRpcState>,
    Path(addr): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(parsed) = Address::from_krss_string(&addr) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid krss1_ address" })),
        );
    };
    let canonical = parsed.to_krss_string();
    let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
    let acct = l.accounts.get(&parsed).cloned().unwrap_or_default();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "address": canonical,
            "balance_quanta": acct.balance,
            "balance_krss": (acct.balance as f64) / (BASE_UNIT_QUANTA as f64),
            "nonce": acct.nonce
        })),
    )
}

async fn capabilities(
    State(s): State<NodeRpcState>,
    Path(addr): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(master) = Address::from_krss_string(&addr) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid krss1_ address" })),
        );
    };
    let canonical = master.to_krss_string();
    let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
    let caps: Vec<serde_json::Value> = l
        .capabilities
        .iter()
        .filter(|((m, _), _)| *m == master)
        .map(|((_, d), cap)| {
            serde_json::json!({
                "delegate": d.to_krss_string(),
                "max_per_tx_krss": (cap.max_per_tx as f64) / (BASE_UNIT_QUANTA as f64),
                "max_per_epoch_krss": (cap.max_per_epoch as f64) / (BASE_UNIT_QUANTA as f64),
                "epoch_blocks": cap.epoch_blocks,
                "spent_this_epoch_krss": (cap.spent_this_epoch as f64) / (BASE_UNIT_QUANTA as f64),
                "expiry_height": cap.expiry_height,
                "revoked": cap.revoked,
                "whitelisted_recipients": cap.allowed_recipients.as_ref().map(|v| v.len()).unwrap_or(0)
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({ "master": canonical, "capabilities": caps })),
    )
}

async fn get_block(
    State(s): State<NodeRpcState>,
    Path(height): Path<u64>,
) -> (StatusCode, Json<serde_json::Value>) {
    let st = s.store.clone();
    let loaded = match tokio::task::spawn_blocking(move || st.load_block(height)).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("storage error: {e}") })),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("blocking worker error: {e}") })),
            );
        }
    };
    match loaded {
        Some(b) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "height": b.header.height,
                "prev_hash": hex::encode(b.header.prev_hash),
                "pow_hash": hex::encode(b.pow_hash),
                "tx_root": hex::encode(b.header.tx_root),
                "witness_root": hex::encode(b.header.witness_root),
                "state_root": hex::encode(b.header.state_root),
                "target": hex::encode(b.header.target),
                "nonce": b.header.nonce,
                "miner": b.header.miner.to_krss_string(),
                "tx_count": b.transactions.len(),
                "timestamp": b.header.timestamp
            })),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "block not found" })),
        ),
    }
}

async fn submit_tx(
    State(s): State<NodeRpcState>,
    Json(tx): Json<SignedTransaction>,
) -> (StatusCode, Json<serde_json::Value>) {
    let now = now_unix();
    let allowed = {
        let mut rl = s.tx_rate_limiter.lock().unwrap_or_else(|e| e.into_inner());
        if rl.0 != now {
            rl.0 = now;
            rl.1 = 1;
            true
        } else if rl.1 >= MAX_TX_SUBMISSIONS_PER_SEC {
            false
        } else {
            rl.1 += 1;
            true
        }
    };
    if !allowed {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "accepted": false, "error": "rate limit exceeded" })),
        );
    }

    let Ok(permit) = s.tx_validation_semaphore.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                serde_json::json!({ "accepted": false, "error": "validation queue busy; retry shortly" }),
            ),
        );
    };

    let ledger = s.ledger.clone();
    let mempool = s.mempool.clone();
    let chain_id = s.chain_id;
    let tx_for_val = tx.clone();
    let res = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let l = ledger.read().unwrap_or_else(|e| e.into_inner());
        let mut mp = mempool.write().unwrap_or_else(|e| e.into_inner());
        mp.insert_validated(tx_for_val, &l, chain_id)
    })
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::json!({ "accepted": false, "error": format!("validation worker error: {e}") }),
                ),
            );
        }
    };

    match res {
        Ok(hash) => {
            let peers: Vec<String> = s
                .peers
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned()
                .collect();
            let allow_private = s.chain_id == CHAIN_ID_DEVNET;
            if !peers.is_empty() {
                korsis_networking::enqueue_broadcast_to_peers(
                    &peers,
                    &P2pMessage::NewTransaction(tx),
                    &s.node_identity,
                    allow_private,
                );
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({ "accepted": true, "tx_hash": hex::encode(hash) })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "accepted": false, "error": e.to_string() })),
        ),
    }
}

/// External Mining Pool Interface (`GET /api/v1/block-template/:miner_addr`):
/// Builds the next canonical ASERT-2D `BlockHeader` template paying coinbase + fees to `miner_addr`,
/// including pre-serialized `header_bincode_hex`, `timestamp_offset`, `nonce_offset`, and `salt_hex`
/// so Stratum backends in any language can hash `KorsisHash-v1` directly without re-implementing bincode.
async fn get_block_template(
    State(s): State<NodeRpcState>,
    Path(miner_addr_str): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(miner_addr) = Address::from_krss_string(&miner_addr_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid krss1_ post-quantum miner address" })),
        );
    };

    let (next_h, prev_hash, mut sim_state, txs) = {
        let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
        let txs = s
            .mempool
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_sorted();
        (
            l.height.saturating_add(1),
            l.last_block_hash,
            l.clone(),
            txs,
        )
    };

    let st_c = s.store.clone();
    let devnet = s.devnet;
    let pow_cfg = s.pow_cfg;
    let (target, min_ts) = match tokio::task::spawn_blocking(move || {
        let t = expected_target_from_store(&st_c, next_h, devnet, pow_cfg)?;
        let mtp = recent_mtp_from_store(&st_c, next_h.saturating_sub(1))?;
        Ok::<([u8; 32], u64), StorageError>((t, mtp))
    })
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::json!({ "error": format!("storage error computing template: {e}") }),
                ),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("blocking worker error: {e}") })),
            );
        }
    };

    let now = now_unix();
    let ts = now.max(min_ts.saturating_add(1));
    let max_ts = now.saturating_add(MAX_FUTURE_DRIFT_SECS);
    if ts
        > now
            .saturating_add(MAX_FUTURE_DRIFT_SECS.saturating_sub(TEMPLATE_DRIFT_SAFETY_MARGIN_SECS))
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "MTP near future-drift cap; retry shortly" })),
        );
    }

    let mut accepted = Vec::new();
    let mut fees_quanta: u64 = 0;
    let mut packed_bytes: usize = 300;
    for tx in txs {
        let sz = tx.encoded_size();
        if packed_bytes.saturating_add(sz) > MAX_BLOCK_BYTES {
            continue;
        }
        if sim_state
            .apply_transaction(&tx, s.chain_id, Some(miner_addr), next_h)
            .is_ok()
        {
            packed_bytes = packed_bytes.saturating_add(sz);
            fees_quanta = fees_quanta.saturating_add(tx.payload.fee);
            accepted.push(tx);
        }
    }

    let reward_quanta = match sim_state.credit_coinbase(next_h, miner_addr) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("credit_coinbase failed: {e}") })),
            );
        }
    };
    sim_state.height = next_h;

    let header = BlockHeader {
        height: next_h,
        prev_hash,
        tx_root: compute_tx_root(&accepted),
        witness_root: compute_witness_root(&accepted),
        state_root: sim_state.state_root(),
        timestamp: ts,
        target,
        nonce: 0,
        miner: miner_addr,
    };

    let header_bytes = header.canonical_bytes();
    let (timestamp_offset, nonce_offset) = compute_header_field_offsets(&header, &header_bytes);
    let salt = compute_pow_salt(&header);

    let resp = BlockTemplateResponse {
        header,
        header_bincode_hex: hex::encode(&header_bytes),
        timestamp_offset,
        nonce_offset,
        transactions: accepted,
        pow_params: PowParamsResponse {
            algorithm: "KorsisHash-v1 (Argon2id + SHA3-256)",
            argon2_variant: "Argon2id",
            argon2_version: "0x13",
            memory_kib: pow_cfg.memory_kib,
            iterations: pow_cfg.iterations,
            parallelism: 1,
            output_len: 32,
            target_block_secs: pow_cfg.target_block_secs,
            asert_halflife_secs: pow_cfg.asert_halflife_secs,
            salt_hex: hex::encode(salt),
            target_hex: hex::encode(target),
        },
        min_timestamp_exclusive: min_ts,
        max_timestamp_inclusive: max_ts,
        reward_quanta,
        fees_quanta,
    };

    match serde_json::to_value(resp) {
        Ok(v) => (StatusCode::OK, Json(v)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("template serialization error: {e}") })),
        ),
    }
}

/// External Mining Pool Interface (`POST /api/v1/submit-block`):
/// Enforces cheap metadata/MTP/ASERT-target/tx_root/witness_root pre-checks before bounded
/// Argon2id PoW verification, commits via `apply_block_in_place` + `commit_block_with_undo`,
/// interrupts local solo mining, and gossips over authenticated ML-KEM-768 P2P.
async fn submit_block(
    State(s): State<NodeRpcState>,
    Json(block): Json<Block>,
) -> (StatusCode, Json<serde_json::Value>) {
    if block.transactions.len() > MAX_TXS_PER_BLOCK || block.encoded_size() > MAX_BLOCK_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({ "accepted": false, "code": "invalid_size", "error": "block exceeds MAX_TXS_PER_BLOCK or MAX_BLOCK_BYTES" }),
            ),
        );
    }

    let (cur_h, cur_hash) = {
        let l = s.ledger.read().unwrap_or_else(|e| e.into_inner());
        (l.height, l.last_block_hash)
    };
    if block.header.height != cur_h.saturating_add(1) || block.header.prev_hash != cur_hash {
        return (
            StatusCode::CONFLICT,
            Json(
                serde_json::json!({ "accepted": false, "code": "stale", "error": "stale block or height mismatch" }),
            ),
        );
    }

    if compute_tx_root(&block.transactions) != block.header.tx_root {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({ "accepted": false, "code": "invalid_tx_root", "error": "invalid tx_root" }),
            ),
        );
    }
    if compute_witness_root(&block.transactions) != block.header.witness_root {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({ "accepted": false, "code": "invalid_witness_root", "error": "invalid witness_root" }),
            ),
        );
    }

    let Ok(permit) = s.block_submit_sem.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                serde_json::json!({ "accepted": false, "code": "busy", "error": "block verification queue busy; retry shortly" }),
            ),
        );
    };

    let st_c = s.store.clone();
    let hdr_clone = block.header.clone();
    let submitted_pow = block.pow_hash;
    let devnet = s.devnet;
    let pow_cfg = s.pow_cfg;
    let precheck = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let min_ts = recent_mtp_from_store(&st_c, cur_h)
            .map_err(|e| ("storage_error", format!("storage error computing MTP: {e}")))?;
        let max_ts = now_unix().saturating_add(MAX_FUTURE_DRIFT_SECS);
        if hdr_clone.timestamp <= min_ts || hdr_clone.timestamp > max_ts {
            return Err((
                "invalid_timestamp",
                "block timestamp out of MTP / future-drift bounds".to_string(),
            ));
        }
        let exp_target =
            expected_target_from_store(&st_c, cur_h + 1, devnet, pow_cfg).map_err(|e| {
                (
                    "storage_error",
                    format!("storage error computing ASERT target: {e}"),
                )
            })?;
        if hdr_clone.target != exp_target {
            return Err((
                "invalid_target",
                "invalid ASERT difficulty target".to_string(),
            ));
        }
        let calc_hash = korsis_pow_hash(&hdr_clone, pow_cfg).map_err(|_| {
            (
                "pow_error",
                "Argon2id PoW hash computation failed".to_string(),
            )
        })?;
        if calc_hash != submitted_pow || !hash_meets_target(&calc_hash, &hdr_clone.target) {
            return Err((
                "invalid_pow",
                "invalid proof-of-work hash or target not met".to_string(),
            ));
        }
        Ok(())
    })
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::json!({ "accepted": false, "code": "worker_error", "error": format!("pow worker error: {e}") }),
                ),
            );
        }
    };

    if let Err((code_str, reason)) = precheck {
        let status = if code_str == "storage_error" {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            StatusCode::BAD_REQUEST
        };
        return (
            status,
            Json(serde_json::json!({ "accepted": false, "code": code_str, "error": reason })),
        );
    }

    // Atomic incremental commit with undo journal (matches node gossip & solo miner path)
    let committed_state = {
        let mut l = s.ledger.write().unwrap_or_else(|e| e.into_inner());
        if l.height.saturating_add(1) != block.header.height
            || l.last_block_hash != block.header.prev_hash
        {
            return (
                StatusCode::CONFLICT,
                Json(
                    serde_json::json!({ "accepted": false, "code": "stale", "error": "tip advanced during validation" }),
                ),
            );
        }
        let work_delta = block_work(&block.header.target);
        let undo = match l.apply_block_in_place(&block, s.chain_id, work_delta) {
            Ok(u) => u,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(
                        serde_json::json!({ "accepted": false, "code": "invalid_state", "error": format!("block state transition failed: {e}") }),
                    ),
                );
            }
        };
        if let Err(e) = s.store.commit_block_with_undo(&block, &l, &undo) {
            l.revert_block(&undo);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::json!({ "accepted": false, "code": "storage_error", "error": format!("storage commit failed: {e}") }),
                ),
            );
        }
        l.clone()
    };

    {
        let mut mp = s.mempool.write().unwrap_or_else(|e| e.into_inner());
        mp.remove_included(&block.transactions);
        mp.prune_invalid(&committed_state, s.chain_id);
    }
    s.miner_interrupt.store(true, Ordering::SeqCst);

    let pow_hex = hex::encode(block.pow_hash);
    let height = block.header.height;
    let peers: Vec<String> = s
        .peers
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();
    if !peers.is_empty() {
        korsis_networking::enqueue_broadcast_to_peers(
            &peers,
            &P2pMessage::NewBlock(block),
            &s.node_identity,
            s.devnet,
        );
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "accepted": true,
            "height": height,
            "pow_hash": pow_hex
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_cryptography::{Keypair, SlhDsaKeypair};
    use korsis_pow::mine_header_multithreaded;
    use korsis_protocol::{
        compute_tx_root, compute_witness_root, Block, BlockHeader, TransactionPayload, TxKind,
        Witness, CHAIN_ID_DEVNET, MIN_TX_FEE_QUANTA,
    };

    fn test_pow_cfg() -> PowConfig {
        PowConfig {
            memory_kib: 64,
            iterations: 1,
            target_block_secs: 10,
            asert_halflife_secs: 600,
        }
    }

    #[tokio::test]
    async fn test_e2e_genesis_proof_supply_sink_and_slh_clawback() {
        let dir = std::env::temp_dir().join(format!("korsis-rpc-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(ChainStore::open(&dir).unwrap());
        let anchor = [0x42u8; 32];
        store.init_or_verify_genesis_anchor(Some(anchor)).unwrap();

        let miner = Keypair::generate_ml_dsa_65().unwrap();
        let bob = Keypair::generate_ml_dsa_65().unwrap();
        let cold_slh = SlhDsaKeypair::generate().unwrap();

        let mut ledger_state = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&ledger_state).unwrap();
        for h in 1..=4 {
            let prev = ledger_state.last_block_hash;
            ledger_state.credit_coinbase(h, miner.address()).unwrap();
            ledger_state.height = h;
            ledger_state.last_block_hash = [h as u8; 32];
            let b = Block {
                header: BlockHeader {
                    height: h,
                    prev_hash: prev,
                    tx_root: compute_tx_root(&[]),
                    witness_root: compute_witness_root(&[]),
                    state_root: ledger_state.state_root(),
                    timestamp: 1_764_800_000 + h,
                    target: [0x0Fu8; 32],
                    nonce: 0,
                    miner: miner.address(),
                },
                pow_hash: [h as u8; 32],
                transactions: vec![],
            };
            store.commit_block(&b, &ledger_state).unwrap();
        }

        let rpc_state = NodeRpcState {
            ledger: Arc::new(RwLock::new(ledger_state)),
            mempool: Arc::new(RwLock::new(Mempool::default())),
            store: store.clone(),
            peers: Arc::new(RwLock::new(BTreeSet::new())),
            node_identity: Arc::new(NodeIdentity::generate(CHAIN_ID_DEVNET)),
            miner_interrupt: Arc::new(AtomicBool::new(false)),
            chain_id: CHAIN_ID_DEVNET,
            devnet: true,
            pow_cfg: test_pow_cfg(),
            total_hashes: Arc::new(AtomicU64::new(1000)),
            start_unix: 1_764_800_000,
            tx_rate_limiter: Arc::new(Mutex::new((0, 0))),
            tx_validation_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_NODE_TX_VALIDATIONS)),
            genesis_proof_cache: Arc::new(Mutex::new(None)),
            genesis_proof_sem: Arc::new(tokio::sync::Semaphore::new(MAX_GENESIS_PROOF_CONCURRENCY)),
            block_submit_sem: Arc::new(tokio::sync::Semaphore::new(
                MAX_BLOCK_SUBMISSIONS_CONCURRENCY,
            )),
            cors_allow_origin: Some("*".into()),
        };

        let (proof_code, Json(proof)) = genesis_proof(State(rpc_state.clone())).await;
        assert_eq!(proof_code, StatusCode::OK);
        assert_eq!(proof["zero_premine_verified"], true);
        assert_eq!(proof["supply_conserved"], true);
        assert_eq!(proof["block_1"]["prev_hash_anchor"], hex::encode(anchor));

        let p0 = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: miner.address(),
            fee: 10_000,
            nonce: 0,
            kind: TxKind::Transfer {
                recipient: bob.address(),
                amount: 250_000_000,
            },
        };
        let tx0 = SignedTransaction {
            witness: Witness {
                public_key: Some(miner.public_key_envelope()),
                signature: miner.sign(&p0.signing_hash()).unwrap(),
            },
            payload: p0,
        };
        let (code, Json(resp)) = submit_tx(State(rpc_state.clone()), Json(tx0.clone())).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(resp["accepted"], true);
        rpc_state
            .ledger
            .write()
            .unwrap()
            .apply_transaction(&tx0, CHAIN_ID_DEVNET, Some(miner.address()), 5)
            .unwrap();

        let p1 = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: miner.address(),
            fee: 10_000,
            nonce: 1,
            kind: TxKind::StartUnvault {
                destination: bob.address(),
                recovery_addr: cold_slh.address(),
                amount: 10 * BASE_UNIT_QUANTA,
                delay_blocks: 100,
            },
        };
        let unvault_id = p1.signing_hash();
        let tx1 = SignedTransaction {
            witness: Witness {
                public_key: None,
                signature: miner.sign(&unvault_id).unwrap(),
            },
            payload: p1,
        };
        let (code, _) = submit_tx(State(rpc_state.clone()), Json(tx1.clone())).await;
        assert_eq!(code, StatusCode::OK);
        rpc_state
            .ledger
            .write()
            .unwrap()
            .apply_transaction(&tx1, CHAIN_ID_DEVNET, Some(miner.address()), 5)
            .unwrap();

        let Json(sink) = supply_sink(State(rpc_state.clone())).await;
        assert_eq!(sink["vaulted_escrow_krss"], 10.0);
        assert_eq!(sink["pending_unvault_count"], 1);
        assert_eq!(sink["cached_pubkeys_count"], 1);

        let p2 = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: cold_slh.address(),
            fee: 10_000,
            nonce: 0,
            kind: TxKind::ClawbackUnvault { unvault_id },
        };
        let tx2 = SignedTransaction {
            witness: Witness {
                public_key: Some(cold_slh.public_key_envelope()),
                signature: cold_slh.sign(&p2.signing_hash()).unwrap(),
            },
            payload: p2,
        };
        let (code, _) = submit_tx(State(rpc_state.clone()), Json(tx2.clone())).await;
        assert_eq!(code, StatusCode::OK);
        rpc_state
            .ledger
            .write()
            .unwrap()
            .apply_transaction(&tx2, CHAIN_ID_DEVNET, Some(miner.address()), 5)
            .unwrap();

        let (code, Json(slh_bal)) = balance(
            State(rpc_state.clone()),
            Path(cold_slh.address().to_krss_string()),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(slh_bal["balance_quanta"], 10 * BASE_UNIT_QUANTA - 10_000);
        let (bad_code, _) = balance(State(rpc_state.clone()), Path("not_an_addr".into())).await;
        assert_eq!(bad_code, StatusCode::BAD_REQUEST);
        let (miss_code, _) = get_block(State(rpc_state.clone()), Path(999_999)).await;
        assert_eq!(miss_code, StatusCode::NOT_FOUND);
        let Json(sink_after) = supply_sink(State(rpc_state)).await;
        assert_eq!(sink_after["vaulted_escrow_krss"], 0.0);
        assert_eq!(sink_after["cached_pubkeys_count"], 2);
        let _ = MIN_TX_FEE_QUANTA;

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_permit_remains_held_when_async_handle_cancelled() {
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = sem.clone().try_acquire_owned().unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _ = started_tx.send(());
            let _ = release_rx.recv();
        });

        started_rx.recv().unwrap();
        handle.abort();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(sem.clone().try_acquire_owned().is_err());

        release_tx.send(()).unwrap();
        for _ in 0..50 {
            if sem.clone().try_acquire_owned().is_ok() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("validation semaphore permit was not released after blocking task completed");
    }

    #[tokio::test]
    async fn test_genesis_proof_caching_and_contradiction_rejection() {
        let dir = std::env::temp_dir().join(format!("korsis-rpc-r4m2l3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(ChainStore::open(&dir).unwrap());
        let anchor = [0x31u8; 32];
        store.init_or_verify_genesis_anchor(Some(anchor)).unwrap();
        let miner = Keypair::generate_ml_dsa_65().unwrap();

        let mut ledger_state = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&ledger_state).unwrap();
        let b1 = Block {
            header: BlockHeader {
                height: 1,
                prev_hash: anchor,
                tx_root: compute_tx_root(&[]),
                witness_root: compute_witness_root(&[]),
                state_root: ledger_state.state_root(),
                timestamp: 1_764_800_001,
                target: [0x0Fu8; 32],
                nonce: 0,
                miner: miner.address(),
            },
            pow_hash: [1u8; 32],
            transactions: vec![],
        };
        store.save_block(&b1).unwrap();

        let rpc_state = NodeRpcState {
            ledger: Arc::new(RwLock::new(ledger_state.clone())),
            mempool: Arc::new(RwLock::new(Mempool::default())),
            store: store.clone(),
            peers: Arc::new(RwLock::new(BTreeSet::new())),
            node_identity: Arc::new(NodeIdentity::generate_with_anchor(CHAIN_ID_DEVNET, anchor)),
            miner_interrupt: Arc::new(AtomicBool::new(false)),
            chain_id: CHAIN_ID_DEVNET,
            devnet: true,
            pow_cfg: test_pow_cfg(),
            total_hashes: Arc::new(AtomicU64::new(0)),
            start_unix: 1_764_800_000,
            tx_rate_limiter: Arc::new(Mutex::new((0, 0))),
            tx_validation_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_NODE_TX_VALIDATIONS)),
            genesis_proof_cache: Arc::new(Mutex::new(None)),
            genesis_proof_sem: Arc::new(tokio::sync::Semaphore::new(1)),
            block_submit_sem: Arc::new(tokio::sync::Semaphore::new(
                MAX_BLOCK_SUBMISSIONS_CONCURRENCY,
            )),
            cors_allow_origin: None,
        };
        let (code, _) = genesis_proof(State(rpc_state.clone())).await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);

        ledger_state.credit_coinbase(1, miner.address()).unwrap();
        ledger_state.height = 1;
        ledger_state.last_block_hash = [1u8; 32];
        ledger_state.last_timestamp = 1_764_800_001;
        ledger_state.cumulative_work = 100;
        let b1_ok = Block {
            header: BlockHeader {
                height: 1,
                prev_hash: anchor,
                tx_root: compute_tx_root(&[]),
                witness_root: compute_witness_root(&[]),
                state_root: ledger_state.state_root(),
                timestamp: 1_764_800_001,
                target: [0x0Fu8; 32],
                nonce: 0,
                miner: miner.address(),
            },
            pow_hash: [1u8; 32],
            transactions: vec![],
        };
        store.commit_block(&b1_ok, &ledger_state).unwrap();
        *rpc_state.ledger.write().unwrap() = ledger_state;

        let (ok_code, Json(ok_body)) = genesis_proof(State(rpc_state.clone())).await;
        assert_eq!(ok_code, StatusCode::OK);
        assert_eq!(ok_body["current_height"], 1);
        assert_eq!(ok_body["zero_premine_verified"], true);

        let _held = rpc_state
            .genesis_proof_sem
            .clone()
            .try_acquire_owned()
            .unwrap();
        let (hit_code, _) = genesis_proof(State(rpc_state.clone())).await;
        assert_eq!(hit_code, StatusCode::OK);

        rpc_state.ledger.write().unwrap().height = 2;
        let (busy_code, _) = genesis_proof(State(rpc_state)).await;
        assert_eq!(busy_code, StatusCode::SERVICE_UNAVAILABLE);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_pool_block_template_and_submit_block() {
        let dir = std::env::temp_dir().join(format!("korsis-rpc-pool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(ChainStore::open(&dir).unwrap());
        let anchor = [0x55u8; 32];
        store.init_or_verify_genesis_anchor(Some(anchor)).unwrap();
        let pool_miner = Keypair::generate_ml_dsa_65().unwrap();

        let ledger_state = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&ledger_state).unwrap();

        let cfg = test_pow_cfg();
        let rpc_state = NodeRpcState {
            ledger: Arc::new(RwLock::new(ledger_state)),
            mempool: Arc::new(RwLock::new(Mempool::default())),
            store: store.clone(),
            peers: Arc::new(RwLock::new(BTreeSet::new())),
            node_identity: Arc::new(NodeIdentity::generate_with_anchor(CHAIN_ID_DEVNET, anchor)),
            miner_interrupt: Arc::new(AtomicBool::new(false)),
            chain_id: CHAIN_ID_DEVNET,
            devnet: true,
            pow_cfg: cfg,
            total_hashes: Arc::new(AtomicU64::new(0)),
            start_unix: now_unix(),
            tx_rate_limiter: Arc::new(Mutex::new((0, 0))),
            tx_validation_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_NODE_TX_VALIDATIONS)),
            genesis_proof_cache: Arc::new(Mutex::new(None)),
            genesis_proof_sem: Arc::new(tokio::sync::Semaphore::new(MAX_GENESIS_PROOF_CONCURRENCY)),
            block_submit_sem: Arc::new(tokio::sync::Semaphore::new(
                MAX_BLOCK_SUBMISSIONS_CONCURRENCY,
            )),
            cors_allow_origin: None,
        };

        // 1. Invalid miner address rejected
        let (bad_addr_code, _) =
            get_block_template(State(rpc_state.clone()), Path("not_krss".into())).await;
        assert_eq!(bad_addr_code, StatusCode::BAD_REQUEST);

        // 2. Fetch canonical template for Block #1 and verify pre-serialized bincode + offsets + salt
        let (tpl_code, Json(tpl_val)) = get_block_template(
            State(rpc_state.clone()),
            Path(pool_miner.address().to_krss_string()),
        )
        .await;
        assert_eq!(tpl_code, StatusCode::OK);
        let header: BlockHeader = serde_json::from_value(tpl_val["header"].clone()).unwrap();
        let txs: Vec<SignedTransaction> =
            serde_json::from_value(tpl_val["transactions"].clone()).unwrap();
        assert_eq!(header.height, 1);
        assert_eq!(header.prev_hash, anchor);

        let mut raw_header = hex::decode(tpl_val["header_bincode_hex"].as_str().unwrap()).unwrap();
        assert_eq!(raw_header, header.canonical_bytes());
        let ts_off = tpl_val["timestamp_offset"].as_u64().unwrap() as usize;
        let nonce_off = tpl_val["nonce_offset"].as_u64().unwrap() as usize;
        assert_eq!(
            &raw_header[ts_off..ts_off + 8],
            &header.timestamp.to_le_bytes()
        );
        assert_eq!(
            &raw_header[nonce_off..nonce_off + 8],
            &header.nonce.to_le_bytes()
        );

        let salt_bytes = hex::decode(tpl_val["pow_params"]["salt_hex"].as_str().unwrap()).unwrap();
        assert_eq!(salt_bytes.len(), 16);
        assert_eq!(&salt_bytes[..8], &anchor[..8]);
        assert_eq!(&salt_bytes[8..16], &1u64.to_le_bytes());

        // 3. Unsolved block rejected cleanly (400)
        let bad_blk = Block {
            header: header.clone(),
            pow_hash: [0xFFu8; 32],
            transactions: txs.clone(),
        };
        let (rej_code, Json(rej_body)) =
            submit_block(State(rpc_state.clone()), Json(bad_blk)).await;
        assert_eq!(rej_code, StatusCode::BAD_REQUEST);
        assert_eq!(rej_body["accepted"], false);
        assert_eq!(rej_body["code"], "invalid_pow");

        // 4. Mine valid PoW, verify in-place nonce patching matches canonical_bytes(), and submit -> 200 OK
        let (solved_hdr, pow_hash) = mine_header_multithreaded(
            header,
            cfg,
            1,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        )
        .unwrap();
        raw_header[nonce_off..nonce_off + 8].copy_from_slice(&solved_hdr.nonce.to_le_bytes());
        assert_eq!(raw_header, solved_hdr.canonical_bytes());

        let good_blk = Block {
            header: solved_hdr,
            pow_hash,
            transactions: txs,
        };
        let (ok_code, Json(ok_body)) =
            submit_block(State(rpc_state.clone()), Json(good_blk.clone())).await;
        assert_eq!(ok_code, StatusCode::OK);
        assert_eq!(ok_body["accepted"], true);
        assert_eq!(ok_body["height"], 1);
        assert!(rpc_state.miner_interrupt.load(Ordering::SeqCst));
        assert_eq!(rpc_state.ledger.read().unwrap().height, 1);
        assert_eq!(
            rpc_state
                .ledger
                .read()
                .unwrap()
                .accounts
                .get(&pool_miner.address())
                .unwrap()
                .balance,
            5 * BASE_UNIT_QUANTA
        );

        // 5. Resubmitting the same block now returns 409 Conflict (stale)
        let (stale_code, Json(stale_body)) =
            submit_block(State(rpc_state.clone()), Json(good_blk)).await;
        assert_eq!(stale_code, StatusCode::CONFLICT);
        assert_eq!(stale_body["code"], "stale");

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
