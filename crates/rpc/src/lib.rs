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
use korsis_protocol::{
    block_reward, expected_cumulative_minted, LedgerState, Mempool, SignedTransaction,
    BASE_UNIT_QUANTA, CHAIN_ID_DEVNET, MAX_SUPPLY_QUANTA,
};
use korsis_storage::{ChainStore, GenesisProofSnapshot};
use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub const MAX_RPC_BODY_BYTES: usize = 128 * 1024;
pub const MAX_TX_SUBMISSIONS_PER_SEC: u64 = 50;
pub const MAX_NODE_TX_VALIDATIONS: usize = 16;
pub const MAX_GENESIS_PROOF_CONCURRENCY: usize = 2;

pub type GenesisProofCache = Arc<Mutex<Option<([u8; 32], u64, GenesisProofSnapshot)>>>;

#[derive(Clone)]
pub struct NodeRpcState {
    pub ledger: Arc<RwLock<LedgerState>>,
    pub mempool: Arc<RwLock<Mempool>>,
    pub store: Arc<ChainStore>,
    pub peers: Arc<RwLock<BTreeSet<String>>>,
    pub node_identity: Arc<NodeIdentity>,
    pub chain_id: u64,
    pub total_hashes: Arc<AtomicU64>,
    pub start_unix: u64,
    pub tx_rate_limiter: Arc<Mutex<(u64, u64)>>,
    pub tx_validation_semaphore: Arc<tokio::sync::Semaphore>,
    pub genesis_proof_cache: GenesisProofCache,
    pub genesis_proof_sem: Arc<tokio::sync::Semaphore>,
    pub cors_allow_origin: Option<String>,
}

#[derive(Serialize)]
struct MiningInfo {
    network: &'static str,
    version: &'static str,
    pow_algorithm: &'static str,
    block_height: u64,
    cumulative_work: String,
    next_block_reward_krss: f64,
    total_mined_krss: f64,
    max_supply_krss: f64,
    avg_local_hashrate_hs: f64,
    connected_peers: usize,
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
    Router::new()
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
        .layer(DefaultBodyLimit::max(MAX_RPC_BODY_BYTES))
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
        "version": "1.0.1",
        "status": "ok",
        "chain_id": s.chain_id,
        "peer_id": s.node_identity.peer_id().to_krss_string(),
        "block_height": l.height,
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
    // Serve tip-keyed cached genesis-proof snapshot in O(1) when tip is unchanged,
    // and bound concurrent uncached MVCC snapshot scans via `genesis_proof_sem`.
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
            // Reject contradictory height == 0 with block_1 present.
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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let elapsed = now.saturating_sub(s.start_unix).max(1) as f64;
    let hashes = s.total_hashes.load(Ordering::Relaxed) as f64;
    Json(MiningInfo {
        network: "Korsis (KRSS)",
        version: "1.0.1",
        pow_algorithm: "KorsisHash-v1 (Argon2id + SHA3-256)",
        block_height: l.height,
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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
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
    // Move `permit` into the blocking closure so cancelling the HTTP request cannot
    // release the semaphore permit before the blocking PQ validation actually finishes.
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

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_cryptography::{Keypair, SlhDsaKeypair};
    use korsis_protocol::{
        compute_tx_root, compute_witness_root, Block, BlockHeader, TransactionPayload, TxKind,
        Witness, CHAIN_ID_DEVNET, MIN_TX_FEE_QUANTA,
    };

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
            chain_id: CHAIN_ID_DEVNET,
            total_hashes: Arc::new(AtomicU64::new(1000)),
            start_unix: 1_764_800_000,
            tx_rate_limiter: Arc::new(Mutex::new((0, 0))),
            tx_validation_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_NODE_TX_VALIDATIONS)),
            genesis_proof_cache: Arc::new(Mutex::new(None)),
            genesis_proof_sem: Arc::new(tokio::sync::Semaphore::new(MAX_GENESIS_PROOF_CONCURRENCY)),
            cors_allow_origin: Some("*".into()),
        };

        // 1. Verify /api/v1/genesis-proof including supply conservation
        let (proof_code, Json(proof)) = genesis_proof(State(rpc_state.clone())).await;
        assert_eq!(proof_code, StatusCode::OK);
        assert_eq!(proof["zero_premine_verified"], true);
        assert_eq!(proof["supply_conserved"], true);
        assert_eq!(proof["block_1"]["prev_hash_anchor"], hex::encode(anchor));

        // 2. Submit full ML-DSA-65 tx (fee >= MIN_FEE_PER_BYTE * size)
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

        // 3. Submit compressed (--omit-pubkey) tx + StartUnvault of 10.0 KRSS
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

        // 4. Verify /api/v1/supply-sink reflects 10.0 KRSS vaulted + cached pubkey
        let Json(sink) = supply_sink(State(rpc_state.clone())).await;
        assert_eq!(sink["vaulted_escrow_krss"], 10.0);
        assert_eq!(sink["pending_unvault_count"], 1);
        assert_eq!(sink["cached_pubkeys_count"], 1);

        // 5. Fire zero-balance SLH-DSA-128s ClawbackUnvault (capped fee)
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
        // Inject contradictory Block #1 while state height remains 0 -> must return HTTP 500.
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
            chain_id: CHAIN_ID_DEVNET,
            total_hashes: Arc::new(AtomicU64::new(0)),
            start_unix: 1_764_800_000,
            tx_rate_limiter: Arc::new(Mutex::new((0, 0))),
            tx_validation_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_NODE_TX_VALIDATIONS)),
            genesis_proof_cache: Arc::new(Mutex::new(None)),
            genesis_proof_sem: Arc::new(tokio::sync::Semaphore::new(1)),
            cors_allow_origin: None,
        };
        let (code, _) = genesis_proof(State(rpc_state.clone())).await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);

        // Commit valid Block #1, update tip, verify cache populates and serves even while sem is saturated.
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

        // Hold the only semaphore permit: cached tip hit still returns 200 OK without touching disk.
        let _held = rpc_state
            .genesis_proof_sem
            .clone()
            .try_acquire_owned()
            .unwrap();
        let (hit_code, _) = genesis_proof(State(rpc_state.clone())).await;
        assert_eq!(hit_code, StatusCode::OK);

        // Invalidate cache by advancing tip: saturated semaphore now returns 503 SERVICE_UNAVAILABLE.
        rpc_state.ledger.write().unwrap().height = 2;
        let (busy_code, _) = genesis_proof(State(rpc_state)).await;
        assert_eq!(busy_code, StatusCode::SERVICE_UNAVAILABLE);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
