mod peer_cache;
use clap::{Parser, ValueEnum};
use korsis_cryptography::Address;
use korsis_networking::{
    announce_port_to_peer, bind_p2p_listener, enqueue_broadcast_to_peers, insert_peer_capped,
    request_blocks_from_peer, request_peers_from_peer, resolve_and_validate_peer_addr,
    serve_p2p_listener, NodeIdentity, P2pMessage, P2P_PROTOCOL_VERSION,
};
use korsis_pow::{
    block_work, hash_meets_target, initial_target, korsis_pow_hash, mine_header_multithreaded,
    pow_limit, retarget_asert, AsertAnchor, PowConfig,
};
use korsis_protocol::{
    compute_tx_root, compute_witness_root, median_time_past, Block, BlockHeader, LedgerState,
    Mempool, BASE_UNIT_QUANTA, CHAIN_ID_DEVNET, CHAIN_ID_MAINNET, MAX_BLOCK_BYTES,
    MAX_FUTURE_DRIFT_SECS, MAX_SUPPLY_QUANTA, MAX_TXS_PER_BLOCK, MTP_WINDOW,
};
use korsis_rpc::{
    build_router, NodeRpcState, MAX_BLOCK_SUBMISSIONS_CONCURRENCY, MAX_GENESIS_PROOF_CONCURRENCY,
    MAX_NODE_TX_VALIDATIONS,
};
use korsis_storage::{ChainStore, StorageError, MAX_REORG_DEPTH};
use peer_cache::PeerCache;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Semaphore};

const SYNC_COOLDOWN_SECS: u64 = 5;
const SYNC_BATCH_SIZE: u32 = 200;
const MINER_DRIFT_SAFETY_MARGIN_SECS: u64 = 15;
/// Maximum candidate fork blocks staged during a single reorg (separate from `MAX_REORG_DEPTH` rollback limit).
const MAX_FORK_CANDIDATE_BLOCKS: usize = (MAX_REORG_DEPTH as usize) * 2;

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum NetworkArg {
    Mainnet,
    Devnet,
}

#[derive(Parser)]
#[command(
    name = "korsis-node",
    version,
    about = "Korsis (KRSS) Zero-Premine Post-Quantum PoW Node & CPU Miner"
)]
struct Args {
    #[arg(long, default_value = "./korsis-pow-data")]
    data_dir: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8545")]
    rpc_addr: String,
    #[arg(long, default_value = "0.0.0.0:30333")]
    p2p_addr: String,
    #[arg(long)]
    peers: Vec<String>,
    #[arg(long)]
    mine: bool,
    #[arg(long)]
    miner_address: Option<String>,
    #[arg(long)]
    threads: Option<usize>,
    #[arg(long, value_enum)]
    network: Option<NetworkArg>,
    #[arg(long, conflicts_with = "network")]
    devnet: bool,
    #[arg(
        long,
        help = "Allowed CORS origin for HTTP RPC (defaults to '*' on --devnet, disabled on mainnet)"
    )]
    cors_origin: Option<String>,
    #[arg(
        long,
        help = "64-hex-char genesis anchor hash (mandatory non-zero Bitcoin block hash on mainnet init; optional on --devnet)"
    )]
    genesis_anchor: Option<String>,
    #[arg(
        long,
        help = "Path to canonical TOML launch configuration file (binds network, chain_id, P2P version, and authoritative genesis_anchor)"
    )]
    launch_config: Option<PathBuf>,
    #[arg(
        long,
        help = "Verify canonical database integrity (state root, issuance schedule, supply conservation, block linkage, exact cumulative PoW work, retained undo continuity) and exit"
    )]
    verify_db: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LaunchConfig {
    format_version: u32,
    status: String,
    project: String,
    network: String,
    chain_id: u64,
    software_version: String,
    p2p_protocol_version: u16,
    btc_target_height: u64,
    genesis_anchor: [u8; 32],
    pow_algorithm: Option<String>,
    target_block_secs: Option<u64>,
    asert_halflife_secs: Option<u64>,
    max_supply_quanta: Option<u64>,
    release_commit: Option<String>,
}

const ALLOWED_LAUNCH_CONFIG_KEYS: &[&str] = &[
    "format_version",
    "status",
    "project",
    "network",
    "chain_id",
    "software_version",
    "p2p_protocol_version",
    "btc_target_height",
    "genesis_anchor",
    "pow_algorithm",
    "target_block_secs",
    "asert_halflife_secs",
    "max_supply_quanta",
    "release_commit",
];

fn expected_pow_algorithm_label(pow_cfg: PowConfig) -> String {
    format!(
        "KorsisHash-v1 (Argon2id {} KiB, t={}, p=1 + SHA3-256)",
        pow_cfg.memory_kib, pow_cfg.iterations
    )
}

fn parse_toml_u64(raw: &str, key: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Some(hex_s) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex_s, 16).map_err(|_| format!("invalid hex integer for '{key}'"))
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("invalid integer for '{key}'"))
    }
}

fn parse_toml_str(raw: &str, key: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Ok(s[1..s.len() - 1].to_string())
    } else {
        Err(format!("expected double-quoted string for '{key}'"))
    }
}

/// Strictly parses and validates a canonical TOML launch configuration.
/// Enforces the key allowlist, rejects duplicate keys and trailing non-comment content,
/// verifies network/release/protocol identity, and validates every optional informational
/// metadata field against compiled consensus constants when present.
fn parse_and_validate_launch_config(
    raw: &str,
    expected_devnet: bool,
    expected_chain_id: u64,
) -> Result<LaunchConfig, String> {
    let mut fields = std::collections::BTreeMap::<String, String>::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(format!(
                "malformed launch config at line {}: expected key = value",
                idx + 1
            ));
        };
        let key = k.trim().to_string();
        if !ALLOWED_LAUNCH_CONFIG_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "unknown key '{key}' in launch config at line {}",
                idx + 1
            ));
        }
        let vt = v.trim();
        let v_clean = if let Some(rest) = vt.strip_prefix('"') {
            let Some(end_q) = rest.find('"') else {
                return Err(format!("unterminated string at line {}", idx + 1));
            };
            let trailing = rest[end_q + 1..].trim();
            if !trailing.is_empty() && !trailing.starts_with('#') {
                return Err(format!(
                    "unexpected trailing content after quoted string for '{key}' at line {}",
                    idx + 1
                ));
            }
            vt[..=end_q + 1].to_string()
        } else {
            let val = vt.split('#').next().unwrap_or("").trim();
            if val.is_empty() {
                return Err(format!("missing value for '{key}' at line {}", idx + 1));
            }
            val.to_string()
        };
        if fields.insert(key.clone(), v_clean).is_some() {
            return Err(format!("duplicate key '{key}' in launch config"));
        }
    }

    let req = |k: &str| -> Result<&str, String> {
        fields
            .get(k)
            .map(String::as_str)
            .ok_or_else(|| format!("missing required launch config field '{k}'"))
    };

    let format_version = u32::try_from(parse_toml_u64(req("format_version")?, "format_version")?)
        .map_err(|_| "invalid format_version".to_string())?;
    if format_version != 1 {
        return Err(format!(
            "unsupported launch config format_version {format_version} (expected 1)"
        ));
    }
    let status = parse_toml_str(req("status")?, "status")?;
    if status != "published" {
        return Err(format!(
            "refusing non-published launch config (status='{status}'; expected 'published')"
        ));
    }
    let project = parse_toml_str(req("project")?, "project")?;
    if project != "Korsis (KRSS)" {
        return Err(format!(
            "unexpected launch config project '{project}' (expected 'Korsis (KRSS)')"
        ));
    }
    let network = parse_toml_str(req("network")?, "network")?;
    let expected_net = if expected_devnet { "devnet" } else { "mainnet" };
    if network != expected_net {
        return Err(format!(
            "launch config network mismatch: file is '{network}', node requested '{expected_net}'"
        ));
    }
    let chain_id = parse_toml_u64(req("chain_id")?, "chain_id")?;
    if chain_id != expected_chain_id {
        return Err(format!(
            "launch config chain_id mismatch: file has 0x{chain_id:08x}, expected 0x{expected_chain_id:08x}"
        ));
    }
    let software_version = parse_toml_str(req("software_version")?, "software_version")?;
    // The published genesis document records the original launch release.
    if software_version != "1.0.1" && software_version != env!("CARGO_PKG_VERSION") {
        return Err(format!(
            "launch config software_version mismatch: file has '{software_version}', node is '{}'",
            env!("CARGO_PKG_VERSION")
        ));
    }
    let p2p_protocol_version = u16::try_from(parse_toml_u64(
        req("p2p_protocol_version")?,
        "p2p_protocol_version",
    )?)
    .map_err(|_| "invalid p2p_protocol_version".to_string())?;
    if p2p_protocol_version != P2P_PROTOCOL_VERSION {
        return Err(format!(
            "launch config p2p_protocol_version mismatch: file has {p2p_protocol_version}, node requires {P2P_PROTOCOL_VERSION}"
        ));
    }
    let btc_target_height = parse_toml_u64(req("btc_target_height")?, "btc_target_height")?;
    if !expected_devnet && btc_target_height == 0 {
        return Err("mainnet launch config cannot use placeholder btc_target_height = 0".into());
    }
    let anchor_str = parse_toml_str(req("genesis_anchor")?, "genesis_anchor")?;
    let genesis_anchor = parse_genesis_anchor(&anchor_str)?;
    if !expected_devnet && genesis_anchor == [0u8; 32] {
        return Err("mainnet launch config cannot use an all-zero genesis_anchor".into());
    }

    // Validate every optional informational metadata field when present so
    // an authoritative launch config cannot carry contradictory consensus metadata.
    let expected_pow = if expected_devnet {
        PowConfig::devnet()
    } else {
        PowConfig::mainnet()
    };
    let pow_algorithm = match fields.get("pow_algorithm") {
        Some(raw_v) => {
            let alg = parse_toml_str(raw_v, "pow_algorithm")?;
            let expected_alg = expected_pow_algorithm_label(expected_pow);
            if alg != expected_alg {
                return Err(format!(
                    "launch config pow_algorithm mismatch: file has '{alg}', expected '{expected_alg}'"
                ));
            }
            Some(alg)
        }
        None => None,
    };
    let target_block_secs = match fields.get("target_block_secs") {
        Some(raw_v) => {
            let secs = parse_toml_u64(raw_v, "target_block_secs")?;
            if secs != expected_pow.target_block_secs {
                return Err(format!(
                    "launch config target_block_secs mismatch: file has {secs}, compiled consensus is {}",
                    expected_pow.target_block_secs
                ));
            }
            Some(secs)
        }
        None => None,
    };
    let asert_halflife_secs = match fields.get("asert_halflife_secs") {
        Some(raw_v) => {
            let hl = parse_toml_u64(raw_v, "asert_halflife_secs")?;
            let expected_hl = u64::try_from(expected_pow.asert_halflife_secs).unwrap_or(0);
            if hl != expected_hl {
                return Err(format!(
                    "launch config asert_halflife_secs mismatch: file has {hl}, compiled consensus is {expected_hl}"
                ));
            }
            Some(hl)
        }
        None => None,
    };
    let max_supply_quanta = match fields.get("max_supply_quanta") {
        Some(raw_v) => {
            let cap = parse_toml_u64(raw_v, "max_supply_quanta")?;
            if cap != MAX_SUPPLY_QUANTA {
                return Err(format!(
                    "launch config max_supply_quanta mismatch: file has {cap}, compiled consensus is {MAX_SUPPLY_QUANTA}"
                ));
            }
            Some(cap)
        }
        None => None,
    };
    let release_commit = match fields.get("release_commit") {
        Some(raw_v) => {
            let commit = parse_toml_str(raw_v, "release_commit")?;
            if commit.len() != 40
                || !commit
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(
                    "invalid release_commit: expected 40-character lowercase hexadecimal Git SHA"
                        .into(),
                );
            }
            Some(commit)
        }
        None => None,
    };

    Ok(LaunchConfig {
        format_version,
        status,
        project,
        network,
        chain_id,
        software_version,
        p2p_protocol_version,
        btc_target_height,
        genesis_anchor,
        pow_algorithm,
        target_block_secs,
        asert_halflife_secs,
        max_supply_quanta,
        release_commit,
    })
}

fn parse_genesis_anchor(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.len() != 64 {
        return Err("invalid --genesis-anchor: expected 64 hex characters (32 bytes)".into());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(clean, &mut out)
        .map_err(|_| "invalid hex character in --genesis-anchor".to_string())?;
    Ok(out)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn load_block_with_staging(
    store: &ChainStore,
    height: u64,
    staged_lca: Option<u64>,
) -> Result<Option<Block>, StorageError> {
    if let Some(lca_h) = staged_lca {
        return store.load_staged_or_canonical_block(lca_h, height);
    }
    store.load_block(height)
}

/// Fail-closed ASERT-2D target calculation anchored to Block #1.
fn expected_target_from_store(
    store: &ChainStore,
    next_height: u64,
    devnet: bool,
    cfg: PowConfig,
    staged_lca: Option<u64>,
) -> Result<[u8; 32], StorageError> {
    if next_height <= 1 {
        return Ok(initial_target(devnet));
    }
    let b1 = load_block_with_staging(store, 1, staged_lca)?
        .ok_or_else(|| StorageError::Db("missing block #1 for ASERT anchor".into()))?;
    let prev_h = next_height - 1;
    let prev_b = load_block_with_staging(store, prev_h, staged_lca)?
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

/// Fail-closed Median-Time-Past over the last 11 blocks (returns `Ok(0)` only at height 0).
fn recent_mtp_from_store(
    store: &ChainStore,
    tip_height: u64,
    staged_lca: Option<u64>,
) -> Result<u64, StorageError> {
    if tip_height == 0 {
        return Ok(0);
    }
    let start = tip_height
        .saturating_sub((MTP_WINDOW as u64).saturating_sub(1))
        .max(1);
    let mut ts = Vec::with_capacity(MTP_WINDOW);
    for h in start..=tip_height {
        let b = load_block_with_staging(store, h, staged_lca)?
            .ok_or_else(|| StorageError::Db(format!("missing block #{h} for MTP")))?;
        ts.push(b.header.timestamp);
    }
    Ok(median_time_past(&ts))
}

/// Validates block header metadata, strict MTP, future-drift cap, and Argon2id PoW.
fn verify_block_header_and_pow(
    block: &Block,
    expected_height: u64,
    expected_prev_hash: [u8; 32],
    min_ts: u64,
    expected_target: [u8; 32],
    pow_cfg: PowConfig,
) -> bool {
    check_block_header_and_pow(
        block,
        expected_height,
        expected_prev_hash,
        min_ts,
        expected_target,
        pow_cfg,
    )
    .is_ok()
}

fn check_block_header_and_pow(
    block: &Block,
    expected_height: u64,
    expected_prev_hash: [u8; 32],
    min_ts: u64,
    expected_target: [u8; 32],
    pow_cfg: PowConfig,
) -> Result<(), &'static str> {
    if block.header.height != expected_height {
        return Err("height");
    }
    if block.header.prev_hash != expected_prev_hash {
        return Err("parent");
    }
    if block.transactions.len() > MAX_TXS_PER_BLOCK || block.encoded_size() > MAX_BLOCK_BYTES {
        return Err("block_limits");
    }
    let max_ts = now_unix().saturating_add(MAX_FUTURE_DRIFT_SECS);
    if block.header.timestamp <= min_ts {
        return Err("median_time");
    }
    if block.header.timestamp > max_ts {
        return Err("future_time");
    }
    if block.header.target != expected_target {
        return Err("target");
    }
    if compute_tx_root(&block.transactions) != block.header.tx_root {
        return Err("tx_root");
    }
    if compute_witness_root(&block.transactions) != block.header.witness_root {
        return Err("witness_root");
    }
    let calc_hash = korsis_pow_hash(&block.header, pow_cfg).map_err(|_| "local_pow_error")?;
    if calc_hash != block.pow_hash {
        return Err("hash_mismatch");
    }
    if !hash_meets_target(&calc_hash, &block.header.target) {
        return Err("insufficient_work");
    }
    Ok(())
}

#[cfg(test)]
fn apply_verified_block(state: &LedgerState, block: &Block, chain_id: u64) -> Option<LedgerState> {
    if block.header.height != state.height.saturating_add(1)
        || block.header.prev_hash != state.last_block_hash
    {
        return None;
    }
    let mut next = state.clone();
    for tx in &block.transactions {
        next.apply_transaction(tx, chain_id, Some(block.header.miner), block.header.height)
            .ok()?;
    }
    next.credit_coinbase(block.header.height, block.header.miner)
        .ok()?;
    next.height = block.header.height;
    next.last_block_hash = block.pow_hash;
    next.last_timestamp = block.header.timestamp;
    next.cumulative_work = next
        .cumulative_work
        .saturating_add(block_work(&block.header.target));
    if next.state_root() != block.header.state_root {
        return None;
    }
    Some(next)
}

#[derive(Clone, Copy)]
struct ChainConfig {
    chain_id: u64,
    devnet: bool,
    pow_cfg: PowConfig,
    genesis_anchor: [u8; 32],
}

static REORG_DIVERGENCE_COOLDOWN: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
> = std::sync::OnceLock::new();

fn reorg_cooldown_map(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    REORG_DIVERGENCE_COOLDOWN
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn peer_in_reorg_cooldown(peer: &str) -> bool {
    let Ok(mut map) = reorg_cooldown_map().lock() else {
        return false;
    };
    let now = std::time::Instant::now();
    map.retain(|_, until| *until > now);
    map.get(peer).is_some_and(|until| *until > now)
}

fn mark_peer_reorg_cooldown(peer: &str, secs: u64) {
    if let Ok(mut map) = reorg_cooldown_map().lock() {
        map.insert(
            peer.to_string(),
            std::time::Instant::now() + std::time::Duration::from_secs(secs),
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comparison {
    Same,
    Different,
    Empty,
    Unavailable,
}

fn compare_reply(height: u64, hash: [u8; 32], reply: Option<&[Block]>) -> Comparison {
    match reply {
        Some([]) => Comparison::Empty,
        Some([b]) if b.header.height == height => {
            if b.pow_hash == hash {
                Comparison::Same
            } else {
                Comparison::Different
            }
        }
        _ => Comparison::Unavailable,
    }
}

async fn compare_peer_block(
    store: &ChainStore,
    peer: &str,
    height: u64,
    identity: &NodeIdentity,
    allow_private: bool,
) -> Comparison {
    let hash = match store.load_block(height) {
        Ok(Some(b)) => b.pow_hash,
        Ok(None) => {
            tracing::error!("Missing canonical block #{} during peer comparison", height);
            return Comparison::Unavailable;
        }
        Err(e) => {
            tracing::error!("Storage error comparing block #{}: {}", height, e);
            return Comparison::Unavailable;
        }
    };
    let reply = request_blocks_from_peer(peer, height, 1, identity, allow_private).await;
    compare_reply(height, hash, reply.as_deref())
}

#[derive(Debug, PartialEq, Eq)]
enum Ancestor {
    Found(u64),
    FloorMismatch,
    Inconclusive,
}

// Only a different hash at the requested floor can trigger the divergence cooldown.
// Empty replies can bound the height of a shorter branch. They are not timeouts.
async fn find_lca_height<F, Fut>(cur_h: u64, mut probe: F) -> Ancestor
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Comparison>,
{
    let mut lo = cur_h.saturating_sub(MAX_REORG_DEPTH);
    let mut hi = cur_h;
    if lo > 0 {
        match probe(lo).await {
            Comparison::Same => {}
            Comparison::Different => return Ancestor::FloorMismatch,
            _ => return Ancestor::Inconclusive,
        }
    }
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        match probe(mid).await {
            Comparison::Same => lo = mid,
            Comparison::Different | Comparison::Empty => hi = mid - 1,
            Comparison::Unavailable => return Ancestor::Inconclusive,
        }
    }
    Ancestor::Found(lo)
}

const DISCOVERY_CONCURRENCY: usize = 4;

#[allow(clippy::too_many_arguments)]
async fn sync_and_discover_peers(
    peers: &Arc<RwLock<BTreeSet<String>>>,
    ledger: &Arc<RwLock<LedgerState>>,
    mempool: &Arc<RwLock<Mempool>>,
    store: &Arc<ChainStore>,
    miner_interrupt: &Arc<AtomicBool>,
    identity: &Arc<NodeIdentity>,
    listen_port: u16,
    cfg: ChainConfig,
    sync_lock: &Arc<tokio::sync::Mutex<()>>,
    cache: &mut PeerCache,
) {
    let Ok(_guard) = sync_lock.try_lock() else {
        return;
    };

    let peer_list: Vec<String> = peers
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();

    // Overlap only the initial GetPeers calls. Keep all staging and chain writes serial.
    let started = std::time::Instant::now();
    let total = peer_list.len();
    let mut responsive = 0usize;
    let mut pending = peer_list.into_iter().filter(|p| !peer_in_reorg_cooldown(p));
    let mut probes = tokio::task::JoinSet::new();
    loop {
        while probes.len() < DISCOVERY_CONCURRENCY {
            let Some(peer) = pending.next() else { break };
            let id = identity.clone();
            probes.spawn(async move {
                let answer = request_peers_from_peer(&peer, &id, cfg.devnet).await;
                (peer, answer)
            });
        }
        let Some(result) = probes.join_next().await else {
            break;
        };
        let (peer, discovered) = match result {
            Ok((peer, Some(discovered))) => (peer, discovered),
            Ok((_, None)) => continue,
            Err(e) => {
                tracing::warn!("Peer discovery task failed: {}", e);
                continue;
            }
        };
        responsive += 1;
        for p in discovered {
            let _ = insert_peer_capped(peers, p, cfg.devnet);
        }
        announce_port_to_peer(&peer, listen_port, identity, cfg.devnet).await;

        // 1. Streaming tip extension (works for BOTH fresh IBD cur_h == 0 and incremental sync,
        //    with ZERO 50,000-block ceiling and ZERO premature `count < 200` exit).
        let (cur_h, cur_hash) = {
            let l = ledger.read().unwrap_or_else(|e| e.into_inner());
            (l.height, l.last_block_hash)
        };

        let mut needs_lca_reorg = false;
        let mut next_cursor = cur_h.saturating_add(1);
        loop {
            match request_blocks_from_peer(
                &peer,
                next_cursor,
                SYNC_BATCH_SIZE,
                identity,
                cfg.devnet,
            )
            .await
            {
                Some(batch) if !batch.is_empty() => {
                    if batch.len() > SYNC_BATCH_SIZE as usize
                        || batch[0].header.height != next_cursor
                    {
                        needs_lca_reorg = cur_h > 0;
                        break;
                    }
                    if next_cursor == cur_h.saturating_add(1)
                        && batch[0].header.prev_hash != cur_hash
                    {
                        needs_lca_reorg = cur_h > 0;
                        break;
                    }
                    let count = batch.len() as u64;
                    let mut applied_any = false;
                    for b in batch {
                        let (tip_h, tip_hash) = {
                            let l = ledger.read().unwrap_or_else(|e| e.into_inner());
                            (l.height, l.last_block_hash)
                        };
                        if b.header.height <= tip_h {
                            match store.load_block(b.header.height) {
                                Ok(Some(existing)) if existing.pow_hash == b.pow_hash => {
                                    continue;
                                }
                                Ok(_) => {
                                    needs_lca_reorg = true;
                                    break;
                                }
                                Err(e) => {
                                    tracing::error!(
                                        "Storage error loading canonical block #{} during sync: {}",
                                        b.header.height,
                                        e
                                    );
                                    break;
                                }
                            }
                        }
                        let min_ts = match recent_mtp_from_store(store, tip_h, None) {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::error!(
                                    "Sync failed computing MTP at canonical height {} for candidate block #{}: {}",
                                    tip_h,
                                    b.header.height,
                                    e
                                );
                                break;
                            }
                        };
                        let exp_target = match expected_target_from_store(
                            store,
                            tip_h + 1,
                            cfg.devnet,
                            cfg.pow_cfg,
                            None,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::error!(
                                    "Sync failed computing ASERT target at canonical height {} for candidate block #{}: {}",
                                    tip_h,
                                    b.header.height,
                                    e
                                );
                                break;
                            }
                        };
                        let b_clone = b.clone();
                        let pow_ok = tokio::task::spawn_blocking(move || {
                            verify_block_header_and_pow(
                                &b_clone,
                                tip_h + 1,
                                tip_hash,
                                min_ts,
                                exp_target,
                                cfg.pow_cfg,
                            )
                        })
                        .await
                        .unwrap_or(false);
                        if !pow_ok {
                            needs_lca_reorg = tip_h > 0;
                            break;
                        }
                        let mut l = ledger.write().unwrap_or_else(|e| e.into_inner());
                        let work_delta = block_work(&b.header.target);
                        match l.apply_block_in_place(&b, cfg.chain_id, work_delta) {
                            Ok(undo) => {
                                if let Err(e) = store.commit_block_with_undo(&b, &l, &undo) {
                                    tracing::error!(
                                        "Failed to persist synced block #{}: {}",
                                        b.header.height,
                                        e
                                    );
                                    l.revert_block(&undo);
                                    break;
                                }
                                let state_ref = l.clone();
                                drop(l);
                                let mut mp = mempool.write().unwrap_or_else(|e| e.into_inner());
                                mp.remove_included(&b.transactions);
                                mp.prune_invalid(&state_ref, cfg.chain_id);
                                applied_any = true;
                            }
                            Err(_) => {
                                needs_lca_reorg = true;
                                break;
                            }
                        }
                    }
                    if applied_any {
                        miner_interrupt.store(true, Ordering::SeqCst);
                    }
                    if needs_lca_reorg {
                        break;
                    }
                    next_cursor = next_cursor.saturating_add(count);
                }
                _ => break,
            }
        }

        // Also check equal-height competing tip when no newer blocks were returned.
        let (post_h, post_work) = {
            let l = ledger.read().unwrap_or_else(|e| e.into_inner());
            (l.height, l.cumulative_work)
        };
        if !needs_lca_reorg && post_h > 0 {
            match compare_peer_block(store, &peer, post_h, identity, cfg.devnet).await {
                Comparison::Same => {
                    cache.remember(&peer);
                    continue;
                }
                Comparison::Unavailable => continue,
                // A shorter chain could still carry more work.
                Comparison::Different | Comparison::Empty => needs_lca_reorg = true,
            }
        }
        if !needs_lca_reorg {
            continue;
        }

        // 2. Binary-search LCA partial reorg (works cleanly at ANY height, past 50,000+).
        let lca_h = match find_lca_height(post_h, |h| {
            compare_peer_block(store, &peer, h, identity, cfg.devnet)
        })
        .await
        {
            Ancestor::Found(h) => h,
            Ancestor::Inconclusive => {
                tracing::debug!(
                    "Inconclusive ancestor search from {} at height {}",
                    peer,
                    post_h
                );
                continue;
            }
            Ancestor::FloorMismatch => {
                tracing::warn!(
                    "Peer {} returned a different block at rollback floor {}",
                    peer,
                    post_h.saturating_sub(MAX_REORG_DEPTH)
                );
                mark_peer_reorg_cooldown(&peer, 600);
                continue;
            }
        };

        let base_state = if lca_h == 0 {
            LedgerState::zero_premine_genesis_with_anchor(cfg.genesis_anchor)
        } else {
            match store.load_state_snapshot(lca_h) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    tracing::warn!("Missing state snapshot at LCA height {}", lca_h);
                    continue;
                }
                Err(e) => {
                    tracing::error!("Storage error loading LCA snapshot #{}: {}", lca_h, e);
                    continue;
                }
            }
        };
        let expected_lca_hash = base_state.last_block_hash;

        // Stream-validate fork batches on disk (O(1 batch + 1 state) RAM, no 64 MiB fork cap).
        if let Err(e) = store.clear_fork_staging() {
            tracing::error!("Failed to clear fork staging before reorg: {}", e);
            continue;
        }
        let mut working_state = Some(base_state);
        let mut cursor = lca_h.saturating_add(1);
        let max_fork_blocks = MAX_FORK_CANDIDATE_BLOCKS;
        let mut staged_count: usize = 0;
        let mut fork_valid = true;

        while staged_count < max_fork_blocks {
            match request_blocks_from_peer(&peer, cursor, SYNC_BATCH_SIZE, identity, cfg.devnet)
                .await
            {
                Some(batch) if !batch.is_empty() => {
                    if batch.len() > SYNC_BATCH_SIZE as usize || batch[0].header.height != cursor {
                        fork_valid = false;
                        break;
                    }
                    let batch_len = batch.len();
                    let st_c = store.clone();
                    let Some(mut st_in) = working_state.take() else {
                        fork_valid = false;
                        break;
                    };
                    let remaining = max_fork_blocks.saturating_sub(staged_count);
                    let batch_res = tokio::task::spawn_blocking(move || {
                        let mut applied = 0usize;
                        for b in batch.into_iter().take(remaining) {
                            let expected_h = st_in.height.saturating_add(1);
                            if b.header.height != expected_h || b.encoded_size() > MAX_BLOCK_BYTES {
                                return Err("invalid fork block height or size".to_string());
                            }
                            let min_ts = recent_mtp_from_store(&st_c, st_in.height, Some(lca_h))
                                .map_err(|e| e.to_string())?;
                            let exp_target = expected_target_from_store(
                                &st_c,
                                expected_h,
                                cfg.devnet,
                                cfg.pow_cfg,
                                Some(lca_h),
                            )
                            .map_err(|e| e.to_string())?;
                            check_block_header_and_pow(
                                &b, expected_h, st_in.last_block_hash, min_ts, exp_target, cfg.pow_cfg,
                            ).map_err(|reason| format!(
                                "fork block failed header/PoW verification: reason={} height={} hash={} parent={} expected_parent={} lca={}",
                                reason, expected_h, hex::encode(b.pow_hash), hex::encode(b.header.prev_hash),
                                hex::encode(st_in.last_block_hash), lca_h
                            ))?;
                            let work_delta = block_work(&b.header.target);
                            let undo = st_in
                                .apply_block_in_place(&b, cfg.chain_id, work_delta)
                                .map_err(|e| e.to_string())?;
                            st_c.stage_fork_block(&b, &undo)
                                .map_err(|e| e.to_string())?;
                            applied += 1;
                        }
                        Ok((st_in, applied))
                    })
                    .await;
                    match batch_res {
                        Ok(Ok((next_st, applied))) => {
                            working_state = Some(next_st);
                            staged_count = staged_count.saturating_add(applied);
                            cursor = cursor.saturating_add(applied as u64);
                            if applied == 0 || applied < batch_len {
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!("Rejected fork batch from {}: {}", peer, e);
                            fork_valid = false;
                            break;
                        }
                        Err(e) => {
                            tracing::error!("Fork validation worker error: {}", e);
                            fork_valid = false;
                            break;
                        }
                    }
                }
                _ => break,
            }
        }

        if let (true, Some(working_state)) = (fork_valid && staged_count > 0, working_state) {
            let mut l = ledger.write().unwrap_or_else(|e| e.into_inner());
            // Revalidate rollback depth and LCA canonicality under the final ledger write lock.
            let current_rollback = l.height.saturating_sub(lca_h);
            let lca_still_canonical = if lca_h == 0 {
                true
            } else {
                match store.load_block(lca_h) {
                    Ok(Some(b)) => b.pow_hash == expected_lca_hash,
                    Ok(None) => false,
                    Err(e) => {
                        tracing::error!("Storage error revalidating LCA #{}: {}", lca_h, e);
                        false
                    }
                }
            };
            if current_rollback > MAX_REORG_DEPTH || !lca_still_canonical {
                tracing::warn!(
                    "Aborted staged reorg from {}: rollback_depth={} (max {}), lca_canonical={}",
                    peer,
                    current_rollback,
                    MAX_REORG_DEPTH,
                    lca_still_canonical
                );
                if let Err(e) = store.clear_fork_staging() {
                    tracing::warn!("Failed to clear aborted fork staging: {}", e);
                }
            } else if working_state.cumulative_work > l.cumulative_work
                && working_state.cumulative_work > post_work
            {
                match store.commit_staged_reorg(lca_h, working_state.height, &working_state) {
                    Ok(()) => {
                        tracing::info!(
                            "LCA REORG from {} (lca={}): height {} -> {} (work {} -> {}) committed rollback={} added={} old_tip={} new_tip={} lca_hash={}",
                            peer, lca_h, l.height, working_state.height, l.cumulative_work,
                            working_state.cumulative_work, current_rollback, working_state.height.saturating_sub(lca_h),
                            hex::encode(l.last_block_hash), hex::encode(working_state.last_block_hash), hex::encode(expected_lca_hash)
                        );
                        cache.remember(&peer);
                        *l = working_state.clone();
                        drop(l);
                        mempool
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .prune_invalid(&working_state, cfg.chain_id);
                        miner_interrupt.store(true, Ordering::SeqCst);
                    }
                    Err(e) => {
                        tracing::error!("Failed to commit staged LCA reorg: {}", e);
                        if let Err(ce) = store.clear_fork_staging() {
                            tracing::warn!("Failed to clear fork staging after error: {}", ce);
                        }
                    }
                }
            } else if let Err(e) = store.clear_fork_staging() {
                tracing::warn!("Failed to clear lighter fork staging: {}", e);
            }
        } else if let Err(e) = store.clear_fork_staging() {
            tracing::warn!("Failed to clear rejected fork staging: {}", e);
        }
    }
    cache.flush().await;
    tracing::info!(
        "Sync pass complete: elapsed_ms={} peers={} responsive={}",
        started.elapsed().as_millis(),
        total,
        responsive
    );
}

/// Operator-invoked deep canonical database verification (`--verify-db`).
/// Validates `verify_canonical_consistency`, full block hash linkage from genesis anchor to tip,
/// and exact recomputed cumulative PoW work across every canonical block.
fn verify_database_full(
    store: &ChainStore,
    expected_genesis_anchor: [u8; 32],
) -> Result<(), String> {
    let state = store
        .load_state()
        .map_err(|e| format!("failed to load state: {e}"))?
        .ok_or_else(|| "database has no persisted state header".to_string())?;
    store
        .verify_canonical_consistency(&state, expected_genesis_anchor)
        .map_err(|e| format!("canonical consistency check failed: {e}"))?;

    let mut expected_prev = expected_genesis_anchor;
    let mut calc_work: u128 = 0;
    for h in 1..=state.height {
        let blk = store
            .load_block(h)
            .map_err(|e| format!("storage error loading block #{h}: {e}"))?
            .ok_or_else(|| format!("missing canonical block #{h}"))?;
        if blk.header.height != h {
            return Err(format!(
                "block #{h} header height mismatch (got {})",
                blk.header.height
            ));
        }
        if blk.header.prev_hash != expected_prev {
            return Err(format!("broken hash linkage at canonical block #{h}"));
        }
        calc_work = calc_work.saturating_add(block_work(&blk.header.target));
        expected_prev = blk.pow_hash;
    }
    if expected_prev != state.last_block_hash {
        return Err("tip hash mismatch after full canonical walk".into());
    }
    if calc_work != state.cumulative_work {
        return Err(format!(
            "cumulative_work mismatch: persisted={}, recomputed={}",
            state.cumulative_work, calc_work
        ));
    }
    println!(
        "OK: verified canonical database (height={}, cumulative_work={}, total_minted_quanta={}, state_root={})",
        state.height,
        state.cumulative_work,
        state.total_minted,
        hex::encode(state.state_root())
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt::init();
    match run_node().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run_node() -> Result<(), String> {
    let args = Args::parse();
    let is_devnet = args.devnet || matches!(args.network, Some(NetworkArg::Devnet));
    let chain_id = if is_devnet {
        CHAIN_ID_DEVNET
    } else {
        CHAIN_ID_MAINNET
    };
    let pow_cfg = if is_devnet {
        PowConfig::devnet()
    } else {
        PowConfig::mainnet()
    };
    let cors_allow_origin = args.cors_origin.or_else(|| {
        if is_devnet {
            Some("*".to_string())
        } else {
            None
        }
    });
    let launch_cfg_anchor = match args.launch_config.as_deref() {
        Some(path) => {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read --launch-config '{}': {e}", path.display()))?;
            let parsed = parse_and_validate_launch_config(&raw, is_devnet, chain_id)?;
            Some(parsed.genesis_anchor)
        }
        None => None,
    };
    let cli_anchor = match args.genesis_anchor.as_deref() {
        Some(raw) => Some(parse_genesis_anchor(raw)?),
        None => None,
    };
    let provided_anchor = match (launch_cfg_anchor, cli_anchor) {
        (Some(a), Some(b)) if a != b => {
            return Err(
                "--launch-config genesis_anchor conflicts with --genesis-anchor CLI flag".into(),
            );
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let validated_miner_addr = if args.mine {
        let raw_miner = args.miner_address.as_deref().ok_or_else(|| {
            "--miner-address krss1_... is required when --mine is enabled".to_string()
        })?;
        let addr = Address::from_krss_string(raw_miner).map_err(|_| {
            format!("invalid --miner-address '{raw_miner}' (expected 70-char lowercase krss1_... address)")
        })?;
        Some(addr)
    } else {
        None
    };

    let store = Arc::new(ChainStore::open(&args.data_dir).map_err(|e| {
        format!(
            "failed to open storage in '{}': {e}",
            args.data_dir.display()
        )
    })?);
    let _ = store
        .init_or_verify_chain_id(chain_id)
        .map_err(|e| format!("network/chain_id verification failed: {e}"))?;
    // Require a non-zero --genesis-anchor on mainnet initialization; allow zero on devnet.
    let effective_genesis_anchor = store
        .init_or_verify_genesis_anchor_strict(provided_anchor, !is_devnet)
        .map_err(|e| format!("genesis anchor verification failed: {e}"))?;

    if args.verify_db {
        verify_database_full(&store, effective_genesis_anchor)?;
        return Ok(());
    }

    let identity_path = args.data_dir.join("node_identity.key");
    let node_identity = Arc::new(
        NodeIdentity::load_or_generate(&identity_path, chain_id, effective_genesis_anchor)
            .map_err(|e| format!("failed to load/generate node_identity.key: {e}"))?,
    );

    // Fail-fast bind BOTH P2P and RPC listeners before spawning any background task.
    let p2p_listener = bind_p2p_listener(&args.p2p_addr)
        .await
        .map_err(|e| format!("failed to bind P2P listener on '{}': {e}", args.p2p_addr))?;
    let listen_port = p2p_listener.local_addr().map(|a| a.port()).unwrap_or(30333);
    let rpc_listener = tokio::net::TcpListener::bind(&args.rpc_addr)
        .await
        .map_err(|e| format!("failed to bind RPC listener on '{}': {e}", args.rpc_addr))?;

    let state = match store
        .load_state()
        .map_err(|e| format!("failed to load state: {e}"))?
    {
        Some(s) => {
            store
                .verify_canonical_consistency(&s, effective_genesis_anchor)
                .map_err(|e| format!("canonical database consistency check failed: {e}"))?;
            s
        }
        None => {
            let is_empty = store
                .is_canonical_store_empty()
                .map_err(|e| format!("failed to verify empty store before genesis init: {e}"))?;
            if !is_empty {
                return Err(
                    "corrupt or unsupported non-empty database: state header missing; refusing to initialize genesis"
                        .into(),
                );
            }
            let g = LedgerState::zero_premine_genesis_with_anchor(effective_genesis_anchor);
            store
                .save_state(&g)
                .map_err(|e| format!("failed to save zero-premine genesis: {e}"))?;
            g
        }
    };

    // Validate/resolve initial CLI peers (supporting both IP:port and DNS hostnames).
    let mut initial_peers = BTreeSet::new();
    for raw_peer in &args.peers {
        match resolve_and_validate_peer_addr(raw_peer, is_devnet).await {
            Ok(sock) => {
                initial_peers.insert(sock.to_string());
            }
            Err(e) => {
                tracing::warn!("Skipping invalid/disallowed CLI peer '{}': {}", raw_peer, e);
            }
        }
    }

    let ledger = Arc::new(RwLock::new(state));
    let mempool = Arc::new(RwLock::new(Mempool::default()));
    let peers = Arc::new(RwLock::new(initial_peers));
    let total_hashes = Arc::new(AtomicU64::new(0));
    let miner_interrupt = Arc::new(AtomicBool::new(false));
    let sync_requested = Arc::new(tokio::sync::Notify::new());
    let sync_lock = Arc::new(tokio::sync::Mutex::new(()));
    let tx_validation_semaphore = Arc::new(Semaphore::new(MAX_NODE_TX_VALIDATIONS));
    let (p2p_tx, mut p2p_rx) = broadcast::channel::<P2pMessage>(256);

    let chain_cfg = ChainConfig {
        chain_id,
        devnet: is_devnet,
        pow_cfg,
        genesis_anchor: effective_genesis_anchor,
    };

    let mut peer_cache = PeerCache::open(&args.data_dir, chain_cfg, &peers);
    tokio::spawn(serve_p2p_listener(
        p2p_listener,
        p2p_tx.clone(),
        store.clone(),
        peers.clone(),
        node_identity.clone(),
        is_devnet,
    ));

    sync_and_discover_peers(
        &peers,
        &ledger,
        &mempool,
        &store,
        &miner_interrupt,
        &node_identity,
        listen_port,
        chain_cfg,
        &sync_lock,
        &mut peer_cache,
    )
    .await;

    {
        let hb_peers = peers.clone();
        let hb_ledger = ledger.clone();
        let hb_mp = mempool.clone();
        let hb_store = store.clone();
        let hb_int = miner_interrupt.clone();
        let hb_id = node_identity.clone();
        let hb_sync = sync_lock.clone();
        let wake = sync_requested.clone();
        tokio::spawn(async move {
            let mut next_start = tokio::time::Instant::now();
            loop {
                // Notify retains one permit if competing gossip arrives during a pass.
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                    _ = wake.notified() => {
                        tokio::time::sleep_until(next_start).await;
                    }
                }
                next_start = tokio::time::Instant::now() + Duration::from_secs(SYNC_COOLDOWN_SECS);
                sync_and_discover_peers(
                    &hb_peers,
                    &hb_ledger,
                    &hb_mp,
                    &hb_store,
                    &hb_int,
                    &hb_id,
                    listen_port,
                    chain_cfg,
                    &hb_sync,
                    &mut peer_cache,
                )
                .await;
                tokio::time::sleep_until(next_start).await;
            }
        });
    }

    {
        let p2p_ledger = ledger.clone();
        let p2p_mp = mempool.clone();
        let p2p_store = store.clone();
        let p2p_interrupt = miner_interrupt.clone();
        let p2p_peers = peers.clone();
        let p2p_id = node_identity.clone();
        let tx_val_sem = tx_validation_semaphore.clone();
        tokio::spawn(async move {
            loop {
                let msg = match p2p_rx.recv().await {
                    Ok(m) => m,
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!("P2P event bus lagged by {} messages; continuing", skipped);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                match msg {
                    P2pMessage::NewTransaction(tx) => {
                        let Ok(val_permit) = tx_val_sem.clone().try_acquire_owned() else {
                            tracing::warn!(
                                "Node tx validation queue saturated; dropping gossip tx"
                            );
                            continue;
                        };
                        let l_ref = p2p_ledger.clone();
                        let mp_ref = p2p_mp.clone();
                        let peers_ref = p2p_peers.clone();
                        let relay_id = p2p_id.clone();
                        tokio::spawn(async move {
                            let tx_val = tx.clone();
                            // Move `val_permit` inside spawn_blocking so cancellation cannot release it early.
                            let accepted = tokio::task::spawn_blocking(move || {
                                let _val_permit = val_permit;
                                let l = l_ref.read().unwrap_or_else(|e| e.into_inner());
                                mp_ref
                                    .write()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert_validated(tx_val, &l, chain_id)
                                    .is_ok()
                            })
                            .await
                            .unwrap_or(false);
                            if accepted {
                                let plist: Vec<String> = peers_ref
                                    .read()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .iter()
                                    .cloned()
                                    .collect();
                                enqueue_broadcast_to_peers(
                                    &plist,
                                    &P2pMessage::NewTransaction(tx),
                                    &relay_id,
                                    is_devnet,
                                );
                            }
                        });
                    }
                    P2pMessage::NewBlock(block) => {
                        let (cur_h, cur_hash) = {
                            let l = p2p_ledger.read().unwrap_or_else(|e| e.into_inner());
                            (l.height, l.last_block_hash)
                        };
                        if block.header.height == cur_h.saturating_add(1)
                            && block.header.prev_hash == cur_hash
                        {
                            let st_c = p2p_store.clone();
                            let b_check = block.clone();
                            let pow_ok = tokio::task::spawn_blocking(move || {
                                let min_ts = match recent_mtp_from_store(&st_c, cur_h, None) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        tracing::error!(
                                            "Gossip block validation failed computing MTP at canonical height {} for candidate block #{}: {}",
                                            cur_h,
                                            b_check.header.height,
                                            e
                                        );
                                        return false;
                                    }
                                };
                                let exp_target = match expected_target_from_store(
                                    &st_c,
                                    cur_h + 1,
                                    chain_cfg.devnet,
                                    chain_cfg.pow_cfg,
                                    None,
                                ) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        tracing::error!(
                                            "Gossip block validation failed computing ASERT target at canonical height {} for candidate block #{}: {}",
                                            cur_h,
                                            b_check.header.height,
                                            e
                                        );
                                        return false;
                                    }
                                };
                                verify_block_header_and_pow(
                                    &b_check,
                                    cur_h + 1,
                                    cur_hash,
                                    min_ts,
                                    exp_target,
                                    chain_cfg.pow_cfg,
                                )
                            })
                            .await
                            .unwrap_or(false);

                            if pow_ok {
                                let committed_state = {
                                    let mut l =
                                        p2p_ledger.write().unwrap_or_else(|e| e.into_inner());
                                    let work_delta = block_work(&block.header.target);
                                    match l.apply_block_in_place(&block, chain_id, work_delta) {
                                        Ok(undo) => {
                                            if let Err(e) =
                                                p2p_store.commit_block_with_undo(&block, &l, &undo)
                                            {
                                                tracing::error!(
                                                    "Failed to persist peer block #{}: {}",
                                                    block.header.height,
                                                    e
                                                );
                                                l.revert_block(&undo);
                                                None
                                            } else {
                                                Some(l.clone())
                                            }
                                        }
                                        Err(_) => None,
                                    }
                                };
                                if let Some(new_state) = committed_state {
                                    {
                                        let mut mp =
                                            p2p_mp.write().unwrap_or_else(|e| e.into_inner());
                                        mp.remove_included(&block.transactions);
                                        mp.prune_invalid(&new_state, chain_id);
                                    }
                                    p2p_interrupt.store(true, Ordering::SeqCst);
                                    let h_hex = hex::encode(block.pow_hash);
                                    tracing::info!(
                                        "Accepted peer Block #{} (hash={})",
                                        block.header.height,
                                        h_hex.get(..12).unwrap_or(&h_hex)
                                    );
                                    let plist: Vec<String> = p2p_peers
                                        .read()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .iter()
                                        .cloned()
                                        .collect();
                                    enqueue_broadcast_to_peers(
                                        &plist,
                                        &P2pMessage::NewBlock(block),
                                        &p2p_id,
                                        is_devnet,
                                    );
                                }
                            }
                        } else if block.header.height >= cur_h && block.pow_hash != cur_hash {
                            // One worker handles heartbeat and competing tips without a queue of full passes.
                            sync_requested.notify_one();
                        }
                    }
                    _ => {}
                }
            }
        });
    }

    if let Some(miner_addr) = validated_miner_addr {
        let max_threads = num_cpus::get().saturating_mul(2).clamp(1, 256);
        let threads = args
            .threads
            .unwrap_or_else(|| num_cpus::get().saturating_sub(1).max(1))
            .clamp(1, max_threads);
        tracing::info!(
            "Starting KorsisHash-v1 CPU Miner: {} threads -> {}",
            threads,
            miner_addr.to_krss_string()
        );

        let m_ledger = ledger.clone();
        let m_mp = mempool.clone();
        let m_store = store.clone();
        let m_hashes = total_hashes.clone();
        let m_interrupt = miner_interrupt.clone();
        let m_peers = peers.clone();
        let m_id = node_identity.clone();

        tokio::spawn(async move {
            loop {
                m_interrupt.store(false, Ordering::SeqCst);
                let (next_h, prev_hash, mut sim_state, txs) = {
                    let l = m_ledger.read().unwrap_or_else(|e| e.into_inner());
                    let txs = m_mp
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

                let Ok(target) =
                    expected_target_from_store(&m_store, next_h, is_devnet, pow_cfg, None)
                else {
                    tracing::error!("Failed to compute ASERT target for block #{next_h}; retrying");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let Ok(min_ts) = recent_mtp_from_store(&m_store, next_h.saturating_sub(1), None)
                else {
                    tracing::error!("Failed to compute MTP for block #{next_h}; retrying");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };

                // Drop `.max(prev_ts)` so timestamps naturally recover toward `now`; guard against future drift.
                let now = now_unix();
                let ts = now.max(min_ts.saturating_add(1));
                let max_safe_ts =
                    now.saturating_add(MAX_FUTURE_DRIFT_SECS - MINER_DRIFT_SAFETY_MARGIN_SECS);
                if ts > max_safe_ts {
                    let wait = (ts - max_safe_ts).min(30);
                    tracing::warn!(
                        "MTP ({min_ts}) near future-drift cap; deferring mining for {wait}s"
                    );
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    continue;
                }

                let mut accepted = Vec::new();
                let mut packed_bytes: usize = 300;
                for tx in txs {
                    let sz = tx.encoded_size();
                    if packed_bytes.saturating_add(sz) > MAX_BLOCK_BYTES {
                        continue;
                    }
                    // `apply_transaction` is atomic on failure (TxOverlay), so `sim_state` is never poisoned.
                    if sim_state
                        .apply_transaction(&tx, chain_id, Some(miner_addr), next_h)
                        .is_ok()
                    {
                        packed_bytes = packed_bytes.saturating_add(sz);
                        accepted.push(tx);
                    }
                }
                let reward = match sim_state.credit_coinbase(next_h, miner_addr) {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::error!(
                            "credit_coinbase failed with mempool txs ({e}); falling back to empty block"
                        );
                        accepted.clear();
                        sim_state = m_ledger.read().unwrap_or_else(|e| e.into_inner()).clone();
                        match sim_state.credit_coinbase(next_h, miner_addr) {
                            Ok(r) => r,
                            Err(e2) => {
                                tracing::error!("subsidy-only credit_coinbase failed: {e2}");
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                continue;
                            }
                        }
                    }
                };
                sim_state.height = next_h;
                let template = BlockHeader {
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

                let stop_c = m_interrupt.clone();
                let hashes_c = m_hashes.clone();
                let mined = match tokio::task::spawn_blocking(move || {
                    mine_header_multithreaded(template, pow_cfg, threads, stop_c, hashes_c)
                })
                .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        tracing::error!("miner worker join error: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };

                if let Some((solved_hdr, pow_hash)) = mined {
                    let block = Block {
                        header: solved_hdr,
                        pow_hash,
                        transactions: accepted.clone(),
                    };
                    // Self-verify locally mined block through consensus rules before committing.
                    if !verify_block_header_and_pow(
                        &block, next_h, prev_hash, min_ts, target, pow_cfg,
                    ) {
                        tracing::warn!("Self-mined block #{next_h} failed pre-commit verification");
                        continue;
                    }

                    let committed_block = {
                        let mut l = m_ledger.write().unwrap_or_else(|e| e.into_inner());
                        if l.height.saturating_add(1) == block.header.height
                            && l.last_block_hash == block.header.prev_hash
                        {
                            let work_delta = block_work(&block.header.target);
                            let undo = match l.apply_block_in_place(&block, chain_id, work_delta) {
                                Ok(u) => u,
                                Err(e) => {
                                    tracing::error!(
                                        "Locally mined block #{} failed incremental apply: {}",
                                        block.header.height,
                                        e
                                    );
                                    continue;
                                }
                            };
                            if let Err(e) = m_store.commit_block_with_undo(&block, &l, &undo) {
                                tracing::error!(
                                    "Failed to persist locally mined block #{}: {}",
                                    block.header.height,
                                    e
                                );
                                l.revert_block(&undo);
                                continue;
                            }
                            let committed_ref = l.clone();
                            let bal = l.accounts.get(&miner_addr).map(|a| a.balance).unwrap_or(0)
                                as f64
                                / BASE_UNIT_QUANTA as f64;
                            drop(l);
                            {
                                let mut mp = m_mp.write().unwrap_or_else(|e| e.into_inner());
                                mp.remove_included(&accepted);
                                mp.prune_invalid(&committed_ref, chain_id);
                            }
                            let h_hex = hex::encode(pow_hash);
                            tracing::info!(
                                "MINED Block #{} | +{} KRSS | Balance: {:.2} KRSS | Hash: {}",
                                block.header.height,
                                reward as f64 / BASE_UNIT_QUANTA as f64,
                                bal,
                                h_hex.get(..14).unwrap_or(&h_hex)
                            );
                            Some(block)
                        } else {
                            None
                        }
                    };
                    if let Some(block) = committed_block {
                        let plist: Vec<String> = m_peers
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .iter()
                            .cloned()
                            .collect();
                        if !plist.is_empty() {
                            enqueue_broadcast_to_peers(
                                &plist,
                                &P2pMessage::NewBlock(block),
                                &m_id,
                                is_devnet,
                            );
                        }
                    }
                }
            }
        });
    }

    let rpc_state = NodeRpcState {
        ledger,
        mempool,
        store,
        peers,
        node_identity,
        miner_interrupt,
        chain_id,
        devnet: is_devnet,
        pow_cfg,
        total_hashes,
        start_unix: now_unix(),
        tx_rate_limiter: Arc::new(Mutex::new((0, 0))),
        tx_validation_semaphore,
        genesis_proof_cache: Arc::new(Mutex::new(None)),
        genesis_proof_sem: Arc::new(Semaphore::new(MAX_GENESIS_PROOF_CONCURRENCY)),
        block_submit_sem: Arc::new(Semaphore::new(MAX_BLOCK_SUBMISSIONS_CONCURRENCY)),
        cors_allow_origin,
    };
    tracing::info!(
        "Korsis (KRSS) v{} RPC listening on http://{}",
        env!("CARGO_PKG_VERSION"),
        args.rpc_addr
    );
    axum::serve(rpc_listener, build_router(rpc_state))
        .await
        .map_err(|e| format!("RPC server error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_cryptography::Keypair;
    use korsis_protocol::{SignedTransaction, TransactionPayload, TxKind, Witness};

    fn test_pow_cfg() -> PowConfig {
        PowConfig {
            memory_kib: 64,
            iterations: 1,
            target_block_secs: 10,
            asert_halflife_secs: 600,
        }
    }

    fn mine_test_block(
        store: &ChainStore,
        state: &LedgerState,
        txs: Vec<SignedTransaction>,
        miner: Address,
        ts: u64,
        cfg: PowConfig,
    ) -> (Block, LedgerState) {
        let next_h = state.height + 1;
        let target = expected_target_from_store(store, next_h, true, cfg, None).unwrap();
        let mut next = state.clone();
        for tx in &txs {
            next.apply_transaction(tx, CHAIN_ID_DEVNET, Some(miner), next_h)
                .unwrap();
        }
        next.credit_coinbase(next_h, miner).unwrap();
        next.height = next_h;
        let hdr = BlockHeader {
            height: next_h,
            prev_hash: state.last_block_hash,
            tx_root: compute_tx_root(&txs),
            witness_root: compute_witness_root(&txs),
            state_root: next.state_root(),
            timestamp: ts,
            target,
            nonce: 0,
            miner,
        };
        let (solved, pow_hash) = mine_header_multithreaded(
            hdr,
            cfg,
            1,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        )
        .unwrap();
        next.last_block_hash = pow_hash;
        next.last_timestamp = solved.timestamp;
        next.cumulative_work = next
            .cumulative_work
            .saturating_add(block_work(&solved.target));
        let blk = Block {
            header: solved,
            pow_hash,
            transactions: txs,
        };
        (blk, next)
    }

    #[test]
    fn test_node_mine_validate_and_restart_persistence() {
        let dir = std::env::temp_dir().join(format!("korsis-node-t1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let anchor = [0x11u8; 32];
        let cfg = test_pow_cfg();
        let miner = Keypair::generate_ml_dsa_65().unwrap();

        {
            let store = ChainStore::open(&dir).unwrap();
            assert_eq!(
                store.init_or_verify_genesis_anchor(Some(anchor)).unwrap(),
                anchor
            );
            let mut st = LedgerState::zero_premine_genesis_with_anchor(anchor);
            store.save_state(&st).unwrap();
            let base_ts = now_unix().saturating_sub(100);
            for i in 1..=3u64 {
                let min_ts = recent_mtp_from_store(&store, st.height, None).unwrap();
                let (blk, next_st) =
                    mine_test_block(&store, &st, vec![], miner.address(), base_ts + i * 10, cfg);
                assert!(verify_block_header_and_pow(
                    &blk,
                    i,
                    st.last_block_hash,
                    min_ts,
                    blk.header.target,
                    cfg
                ));
                let applied = apply_verified_block(&st, &blk, CHAIN_ID_DEVNET).unwrap();
                assert_eq!(applied.state_root(), next_st.state_root());
                store.commit_block(&blk, &applied).unwrap();
                st = applied;
            }
        }

        // Restart: auto-load persisted genesis anchor and verify height 3 persisted.
        let store2 = ChainStore::open(&dir).unwrap();
        assert_eq!(store2.init_or_verify_genesis_anchor(None).unwrap(), anchor);
        assert!(store2
            .init_or_verify_genesis_anchor(Some([0x22u8; 32]))
            .is_err());
        let loaded = store2.load_state().unwrap().unwrap();
        assert_eq!(loaded.height, 3);
        assert!(loaded.is_supply_conserved());
        drop(store2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ancestor_timeout_never_becomes_a_mismatch() {
        use std::future::ready;
        let tip = 11_011;
        let floor = tip - MAX_REORG_DEPTH;
        for absent in [Comparison::Unavailable, Comparison::Empty] {
            assert_eq!(
                find_lca_height(tip, |_| ready(absent)).await,
                Ancestor::Inconclusive
            );
        }
        assert_eq!(
            find_lca_height(tip, |_| ready(Comparison::Different)).await,
            Ancestor::FloorMismatch
        );
        let mut calls = 0;
        let outcome = find_lca_height(tip, |h| {
            calls += 1;
            ready(if h == floor {
                Comparison::Same
            } else {
                Comparison::Unavailable
            })
        })
        .await;
        assert_eq!(outcome, Ancestor::Inconclusive);
        assert_eq!(calls, 2);
    }

    #[tokio::test]
    async fn ancestor_at_boundary_and_on_shorter_branches() {
        let tip = 11_011;
        for (lca, remote_tip) in [
            (10_995, 11_012),
            (tip - MAX_REORG_DEPTH, tip),
            (10_995, 11_000),
            (11_000, 11_000),
            (tip, tip),
        ] {
            let found = find_lca_height(tip, |h| {
                std::future::ready(if h > remote_tip {
                    Comparison::Empty
                } else if h > lca {
                    Comparison::Different
                } else {
                    Comparison::Same
                })
            })
            .await;
            assert_eq!(found, Ancestor::Found(lca));
        }
    }

    #[test]
    fn test_node_rejects_zero_timestamp_future_drift_and_bad_pow() {
        let dir = std::env::temp_dir().join(format!("korsis-node-t2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        let st = LedgerState::zero_premine_genesis();
        store.save_state(&st).unwrap();
        let cfg = test_pow_cfg();
        let miner = Keypair::generate_ml_dsa_65().unwrap();

        let (mut blk, _) = mine_test_block(&store, &st, vec![], miner.address(), now_unix(), cfg);
        let original_ts = blk.header.timestamp;
        let valid = std::slice::from_ref(&blk);
        assert_eq!(
            compare_reply(1, blk.pow_hash, None),
            Comparison::Unavailable
        );
        assert_eq!(compare_reply(1, blk.pow_hash, Some(&[])), Comparison::Empty);
        assert_eq!(
            compare_reply(2, blk.pow_hash, Some(valid)),
            Comparison::Unavailable
        );
        assert_eq!(
            compare_reply(1, blk.pow_hash, Some(valid)),
            Comparison::Same
        );
        let mut other = blk.pow_hash;
        other[0] ^= 1;
        assert_eq!(compare_reply(1, other, Some(valid)), Comparison::Different);
        assert_eq!(
            compare_reply(1, other, Some(&[blk.clone(), blk.clone()])),
            Comparison::Unavailable
        );
        let check =
            |b: &Block| check_block_header_and_pow(b, 1, [0u8; 32], 0, b.header.target, cfg);
        assert_eq!(check(&blk), Ok(()));
        // Zero timestamp rejected even at Block #1 (min_ts == 0).
        blk.header.timestamp = 0;
        assert_eq!(check(&blk), Err("median_time"));
        assert!(!verify_block_header_and_pow(
            &blk,
            1,
            [0u8; 32],
            0,
            blk.header.target,
            cfg
        ));
        // Future drift > MAX_FUTURE_DRIFT_SECS (600s) rejected.
        blk.header.timestamp = now_unix() + MAX_FUTURE_DRIFT_SECS + 10;
        assert_eq!(check(&blk), Err("future_time"));
        assert!(!verify_block_header_and_pow(
            &blk,
            1,
            [0u8; 32],
            0,
            blk.header.target,
            cfg
        ));
        // Corrupted pow_hash rejected.
        blk.header.timestamp = original_ts;
        blk.pow_hash[0] ^= 0xFF;
        assert_eq!(check(&blk), Err("hash_mismatch"));
        assert!(!verify_block_header_and_pow(
            &blk,
            1,
            [0u8; 32],
            0,
            blk.header.target,
            cfg
        ));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_node_lca_partial_reorg_and_mempool_prune() {
        let dir = std::env::temp_dir().join(format!("korsis-node-t3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        store
            .init_or_verify_genesis_anchor(Some([0u8; 32]))
            .unwrap();
        let cfg = test_pow_cfg();
        let miner_a = Keypair::generate_ml_dsa_65().unwrap();
        let miner_b = Keypair::generate_ml_dsa_65().unwrap();
        let bob = Keypair::generate_ml_dsa_65().unwrap();

        let mut st = LedgerState::zero_premine_genesis();
        store.save_state(&st).unwrap();
        let base_ts = now_unix().saturating_sub(200);

        // Shared Block #1 (LCA)
        let (b1, s1) = mine_test_block(&store, &st, vec![], miner_a.address(), base_ts + 10, cfg);
        store.commit_block(&b1, &s1).unwrap();
        st = s1.clone();

        // Branch A: Block #2
        let (b2a, s2a) = mine_test_block(&store, &st, vec![], miner_a.address(), base_ts + 20, cfg);
        store.commit_block(&b2a, &s2a).unwrap();

        // Put a tx spending miner_a's reward into mempool.
        let p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: miner_a.address(),
            fee: 10_000,
            nonce: 0,
            kind: TxKind::Transfer {
                recipient: bob.address(),
                amount: 100_000,
            },
        };
        let tx = SignedTransaction {
            witness: Witness {
                public_key: Some(miner_a.public_key_envelope()),
                signature: miner_a.sign(&p.signing_hash()).unwrap(),
            },
            payload: p,
        };
        let mut mp = Mempool::default();
        mp.insert_validated(tx.clone(), &s2a, CHAIN_ID_DEVNET)
            .unwrap();

        // Branch B (heavier: Blocks #2b and #3b anchored on LCA Block #1, disk-staged in-place)
        store.clear_fork_staging().unwrap();
        let mut s_fork = store.load_state_snapshot(1).unwrap().unwrap();
        for i in 2..=3u64 {
            let target = expected_target_from_store(&store, i, true, cfg, Some(1)).unwrap();
            let mut sim = s_fork.clone();
            if i == 2 {
                sim.apply_transaction(&tx, CHAIN_ID_DEVNET, Some(miner_b.address()), i)
                    .unwrap();
            }
            sim.credit_coinbase(i, miner_b.address()).unwrap();
            sim.height = i;
            let txs = if i == 2 { vec![tx.clone()] } else { vec![] };
            let hdr = BlockHeader {
                height: i,
                prev_hash: s_fork.last_block_hash,
                tx_root: compute_tx_root(&txs),
                witness_root: compute_witness_root(&txs),
                state_root: sim.state_root(),
                timestamp: base_ts + i * 10 + 1,
                target,
                nonce: 0,
                miner: miner_b.address(),
            };
            let (solved, pow_hash) = mine_header_multithreaded(
                hdr,
                cfg,
                1,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicU64::new(0)),
            )
            .unwrap();
            let blk = Block {
                header: solved,
                pow_hash,
                transactions: txs,
            };
            let undo = s_fork
                .apply_block_in_place(&blk, CHAIN_ID_DEVNET, block_work(&blk.header.target))
                .unwrap();
            store.stage_fork_block(&blk, &undo).unwrap();
        }

        assert!(s_fork.cumulative_work > s2a.cumulative_work);
        store.commit_staged_reorg(1, 3, &s_fork).unwrap();
        assert_eq!(mp.prune_invalid(&s_fork, CHAIN_ID_DEVNET), 1);
        assert!(mp.is_empty());
        assert_eq!(store.load_state().unwrap().unwrap().height, 3);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_live_two_node_p2p_sync_and_heavier_fork_reorg() {
        let pid = std::process::id();
        let dir_a = std::env::temp_dir().join(format!("korsis-live2-a-{pid}"));
        let dir_b = std::env::temp_dir().join(format!("korsis-live2-b-{pid}"));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);

        let anchor = [0x77u8; 32];
        let cfg = test_pow_cfg();
        let chain_cfg = ChainConfig {
            chain_id: CHAIN_ID_DEVNET,
            devnet: true,
            pow_cfg: cfg,
            genesis_anchor: anchor,
        };
        let miner_a = Keypair::generate_ml_dsa_65().unwrap();
        let miner_b = Keypair::generate_ml_dsa_65().unwrap();

        let store_a = Arc::new(ChainStore::open(&dir_a).unwrap());
        store_a.init_or_verify_chain_id(CHAIN_ID_DEVNET).unwrap();
        store_a.init_or_verify_genesis_anchor(Some(anchor)).unwrap();
        let store_b = Arc::new(ChainStore::open(&dir_b).unwrap());
        store_b.init_or_verify_chain_id(CHAIN_ID_DEVNET).unwrap();
        store_b.init_or_verify_genesis_anchor(Some(anchor)).unwrap();

        let mut st_a = LedgerState::zero_premine_genesis_with_anchor(anchor);
        let mut st_b = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store_a.save_state(&st_a).unwrap();
        store_b.save_state(&st_b).unwrap();

        let base_ts = now_unix().saturating_sub(200);
        // Shared Block #1 committed on both nodes via incremental commit_block_with_undo.
        let (b1, _) = mine_test_block(
            &store_a,
            &st_a,
            vec![],
            miner_a.address(),
            base_ts + 10,
            cfg,
        );
        let u1_a = st_a
            .apply_block_in_place(&b1, CHAIN_ID_DEVNET, block_work(&b1.header.target))
            .unwrap();
        store_a.commit_block_with_undo(&b1, &st_a, &u1_a).unwrap();
        let u1_b = st_b
            .apply_block_in_place(&b1, CHAIN_ID_DEVNET, block_work(&b1.header.target))
            .unwrap();
        store_b.commit_block_with_undo(&b1, &st_b, &u1_b).unwrap();

        // Node A mines shorter branch (Block #2a).
        let (b2a, _) = mine_test_block(
            &store_a,
            &st_a,
            vec![],
            miner_a.address(),
            base_ts + 20,
            cfg,
        );
        let u2a = st_a
            .apply_block_in_place(&b2a, CHAIN_ID_DEVNET, block_work(&b2a.header.target))
            .unwrap();
        store_a.commit_block_with_undo(&b2a, &st_a, &u2a).unwrap();

        // Node B mines heavier branch (Blocks #2b, #3b, #4b).
        for h in 2..=4u64 {
            let (blk, _) = mine_test_block(
                &store_b,
                &st_b,
                vec![],
                miner_b.address(),
                base_ts + h * 10 + 1,
                cfg,
            );
            let undo = st_b
                .apply_block_in_place(&blk, CHAIN_ID_DEVNET, block_work(&blk.header.target))
                .unwrap();
            store_b.commit_block_with_undo(&blk, &st_b, &undo).unwrap();
        }
        assert_eq!(st_a.height, 2);
        assert_eq!(st_b.height, 4);

        // Start Node B's real ML-KEM-768 + ML-DSA-65 P2P listener on an ephemeral localhost port.
        // If running inside a socket-restricted sandbox (PermissionDenied), fall back to an
        // in-memory duplex transport exercising the exact same encrypted PqP2pSession wire protocol.
        match bind_p2p_listener("127.0.0.1:0").await {
            Ok(listener_b) => {
                let addr_b = listener_b.local_addr().unwrap().to_string();
                let id_b = Arc::new(NodeIdentity::generate_with_anchor(CHAIN_ID_DEVNET, anchor));
                let peers_b = Arc::new(RwLock::new(BTreeSet::new()));
                let (tx_b, _rx_b) = broadcast::channel::<P2pMessage>(16);
                let server_task = tokio::spawn(serve_p2p_listener(
                    listener_b,
                    tx_b,
                    store_b.clone(),
                    peers_b,
                    id_b,
                    true,
                ));

                let id_a = Arc::new(NodeIdentity::generate_with_anchor(CHAIN_ID_DEVNET, anchor));
                let mut peers_a_set = BTreeSet::new();
                peers_a_set.insert(addr_b);
                let peers_a = Arc::new(RwLock::new(peers_a_set));
                let ledger_a = Arc::new(RwLock::new(st_a));
                let mp_a = Arc::new(RwLock::new(Mempool::default()));
                let int_a = Arc::new(AtomicBool::new(false));
                let sync_lock_a = Arc::new(tokio::sync::Mutex::new(()));

                sync_and_discover_peers(
                    &peers_a,
                    &ledger_a,
                    &mp_a,
                    &store_a,
                    &int_a,
                    &id_a,
                    0,
                    chain_cfg,
                    &sync_lock_a,
                    &mut PeerCache::open(&dir_a, chain_cfg, &peers_a),
                )
                .await;

                server_task.abort();
                let restarted = RwLock::default();
                PeerCache::open(&dir_a, chain_cfg, &restarted);
                assert_eq!(*restarted.read().unwrap(), *peers_a.read().unwrap());
                let final_a = ledger_a.read().unwrap().clone();
                assert_eq!(final_a.height, 4);
                assert_eq!(final_a.last_block_hash, st_b.last_block_hash);
                assert_eq!(final_a.state_root(), st_b.state_root());
                store_a
                    .verify_canonical_consistency(&final_a, anchor)
                    .unwrap();
                assert!(int_a.load(Ordering::SeqCst));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let id_b = Arc::new(NodeIdentity::generate_with_anchor(CHAIN_ID_DEVNET, anchor));
                let id_a = Arc::new(NodeIdentity::generate_with_anchor(CHAIN_ID_DEVNET, anchor));
                let (client_io, server_io) = tokio::io::duplex(256 * 1024);
                let sb = store_b.clone();
                let srv = tokio::spawn(async move {
                    let mut sess = korsis_networking::PqP2pSession::accept(server_io, &id_b)
                        .await
                        .unwrap();
                    if let P2pMessage::GetBlocks { from_height, limit } =
                        sess.read_frame().await.unwrap()
                    {
                        let blks = sb
                            .load_block_range_bounded(from_height, limit, 16 * 1024 * 1024)
                            .unwrap();
                        sess.write_frame(&P2pMessage::Blocks(blks)).await.unwrap();
                    }
                });
                let mut cli = korsis_networking::PqP2pSession::connect(client_io, &id_a)
                    .await
                    .unwrap();
                cli.write_frame(&P2pMessage::GetBlocks {
                    from_height: 2,
                    limit: 10,
                })
                .await
                .unwrap();
                let fork_batch = match cli.read_frame().await.unwrap() {
                    P2pMessage::Blocks(blks) => blks,
                    other => panic!("unexpected frame: {:?}", other),
                };
                srv.await.unwrap();
                assert_eq!(fork_batch.len(), 3);

                store_a.clear_fork_staging().unwrap();
                let mut working = store_a.load_state_snapshot(1).unwrap().unwrap();
                for blk in fork_batch {
                    let expected_h = working.height + 1;
                    let min_ts = recent_mtp_from_store(&store_a, working.height, Some(1)).unwrap();
                    let exp_target =
                        expected_target_from_store(&store_a, expected_h, true, cfg, Some(1))
                            .unwrap();
                    assert!(verify_block_header_and_pow(
                        &blk,
                        expected_h,
                        working.last_block_hash,
                        min_ts,
                        exp_target,
                        cfg
                    ));
                    let undo = working
                        .apply_block_in_place(&blk, CHAIN_ID_DEVNET, block_work(&blk.header.target))
                        .unwrap();
                    store_a.stage_fork_block(&blk, &undo).unwrap();
                }
                assert!(working.cumulative_work > st_a.cumulative_work);
                store_a
                    .commit_staged_reorg(1, working.height, &working)
                    .unwrap();
                let final_a = store_a.load_state().unwrap().unwrap();
                assert_eq!(final_a.height, 4);
                assert_eq!(final_a.last_block_hash, st_b.last_block_hash);
                assert_eq!(final_a.state_root(), st_b.state_root());
                store_a
                    .verify_canonical_consistency(&final_a, anchor)
                    .unwrap();
            }
            Err(e) => panic!("unexpected P2P bind error: {e}"),
        }

        drop(store_a);
        drop(store_b);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn test_verify_database_full_detects_corrupt_work_and_linkage() {
        let dir = std::env::temp_dir().join(format!("korsis-node-t-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let anchor = [0x99u8; 32];
        let cfg = test_pow_cfg();
        let miner = Keypair::generate_ml_dsa_65().unwrap();

        let store = ChainStore::open(&dir).unwrap();
        store.init_or_verify_chain_id(CHAIN_ID_DEVNET).unwrap();
        store
            .init_or_verify_genesis_anchor_strict(Some(anchor), true)
            .unwrap();
        let mut st = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&st).unwrap();
        let base_ts = now_unix().saturating_sub(60);
        for h in 1..=2u64 {
            let (blk, _) =
                mine_test_block(&store, &st, vec![], miner.address(), base_ts + h * 10, cfg);
            let undo = st
                .apply_block_in_place(&blk, CHAIN_ID_DEVNET, block_work(&blk.header.target))
                .unwrap();
            store.commit_block_with_undo(&blk, &st, &undo).unwrap();
        }
        verify_database_full(&store, anchor).unwrap();

        // Tamper persisted cumulative_work -> verify_database_full must reject it.
        let mut tampered = st.clone();
        tampered.cumulative_work = tampered.cumulative_work.saturating_add(1);
        store.save_state(&tampered).unwrap();
        assert!(verify_database_full(&store, anchor).is_err());

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_launch_config_validation_and_network_isolation() {
        let valid_mainnet = r#"
format_version = 1
status = "published" # authoritative freeze
project = "Korsis (KRSS)"
network = "mainnet"
chain_id = 0x4B520000
software_version = "1.0.1"
p2p_protocol_version = 3
btc_target_height = 950000
genesis_anchor = "0000000000000000000123456789abcdef0123456789abcdef0123456789abcd"
"#;
        let parsed = parse_and_validate_launch_config(valid_mainnet, false, CHAIN_ID_MAINNET)
            .expect("valid published mainnet launch config must parse");
        assert_eq!(parsed.status, "published");
        assert_eq!(parsed.btc_target_height, 950_000);
        assert_eq!(parsed.p2p_protocol_version, P2P_PROTOCOL_VERSION);
        // Devnet must reject mainnet launch config.
        assert!(parse_and_validate_launch_config(valid_mainnet, true, CHAIN_ID_DEVNET).is_err());

        // Reject placeholder height 0, non-published status, wrong software_version,
        // unknown keys, duplicate keys, and trailing content after quoted strings.
        let zero_height =
            valid_mainnet.replace("btc_target_height = 950000", "btc_target_height = 0");
        assert!(parse_and_validate_launch_config(&zero_height, false, CHAIN_ID_MAINNET).is_err());
        let candidate_status = valid_mainnet.replace(
            "status = \"published\"",
            "status = \"candidate-unpublished\"",
        );
        assert!(
            parse_and_validate_launch_config(&candidate_status, false, CHAIN_ID_MAINNET).is_err()
        );
        let bad_ver = valid_mainnet.replace(
            "software_version = \"1.0.1\"",
            "software_version = \"1.0.0\"",
        );
        assert!(parse_and_validate_launch_config(&bad_ver, false, CHAIN_ID_MAINNET).is_err());
        let unknown_key = format!("{valid_mainnet}\nunexpected_key = \"foo\"\n");
        assert!(parse_and_validate_launch_config(&unknown_key, false, CHAIN_ID_MAINNET).is_err());
        let dup_key = format!("{valid_mainnet}\nnetwork = \"mainnet\"\n");
        assert!(parse_and_validate_launch_config(&dup_key, false, CHAIN_ID_MAINNET).is_err());
        let trailing_junk = valid_mainnet.replace(
            "software_version = \"1.0.1\"",
            "software_version = \"1.0.1\" trailing_token",
        );
        assert!(parse_and_validate_launch_config(&trailing_junk, false, CHAIN_ID_MAINNET).is_err());

        // Wrong chain_id, wrong p2p_protocol_version, malformed anchor, and all-zero anchor rejected.
        let bad_cid = valid_mainnet.replace("0x4B520000", "0x4B520001");
        assert!(parse_and_validate_launch_config(&bad_cid, false, CHAIN_ID_MAINNET).is_err());
        let bad_p2p = valid_mainnet.replace("p2p_protocol_version = 3", "p2p_protocol_version = 2");
        assert!(parse_and_validate_launch_config(&bad_p2p, false, CHAIN_ID_MAINNET).is_err());
        let bad_anchor = valid_mainnet.replace(
            "0000000000000000000123456789abcdef0123456789abcdef0123456789abcd",
            "not-a-hex-anchor",
        );
        assert!(parse_and_validate_launch_config(&bad_anchor, false, CHAIN_ID_MAINNET).is_err());
        let zero_anchor = valid_mainnet.replace(
            "0000000000000000000123456789abcdef0123456789abcdef0123456789abcd",
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(parse_and_validate_launch_config(&zero_anchor, false, CHAIN_ID_MAINNET).is_err());
        assert!(parse_and_validate_launch_config(
            "malformed line without equals",
            false,
            CHAIN_ID_MAINNET
        )
        .is_err());

        // Valid optional metadata fields pass and populate LaunchConfig.
        let with_optional = format!(
            "{valid_mainnet}\npow_algorithm = \"KorsisHash-v1 (Argon2id 16384 KiB, t=1, p=1 + SHA3-256)\"\ntarget_block_secs = 60\nasert_halflife_secs = 14400\nmax_supply_quanta = 2100000000000000\nrelease_commit = \"d8c075d164f5c09c121ab40e56155e69bcfc88a4\"\n"
        );
        let parsed_opt = parse_and_validate_launch_config(&with_optional, false, CHAIN_ID_MAINNET)
            .expect("valid optional metadata fields must parse");
        assert_eq!(parsed_opt.target_block_secs, Some(60));
        assert_eq!(parsed_opt.asert_halflife_secs, Some(14_400));
        assert_eq!(parsed_opt.max_supply_quanta, Some(MAX_SUPPLY_QUANTA));
        assert_eq!(
            parsed_opt.release_commit.as_deref(),
            Some("d8c075d164f5c09c121ab40e56155e69bcfc88a4")
        );

        // Invalid optional field types and contradictory consensus metadata rejected.
        let bad_pow = with_optional.replace("16384 KiB", "256 KiB");
        assert!(parse_and_validate_launch_config(&bad_pow, false, CHAIN_ID_MAINNET).is_err());
        let bad_pow_type = with_optional.replace(
            "pow_algorithm = \"KorsisHash-v1 (Argon2id 16384 KiB, t=1, p=1 + SHA3-256)\"",
            "pow_algorithm = 12345",
        );
        assert!(parse_and_validate_launch_config(&bad_pow_type, false, CHAIN_ID_MAINNET).is_err());
        let bad_secs = with_optional.replace("target_block_secs = 60", "target_block_secs = 10");
        assert!(parse_and_validate_launch_config(&bad_secs, false, CHAIN_ID_MAINNET).is_err());
        let bad_secs_type =
            with_optional.replace("target_block_secs = 60", "target_block_secs = \"60\"");
        assert!(parse_and_validate_launch_config(&bad_secs_type, false, CHAIN_ID_MAINNET).is_err());
        let bad_hl =
            with_optional.replace("asert_halflife_secs = 14400", "asert_halflife_secs = 600");
        assert!(parse_and_validate_launch_config(&bad_hl, false, CHAIN_ID_MAINNET).is_err());
        let bad_cap = with_optional.replace(
            "max_supply_quanta = 2100000000000000",
            "max_supply_quanta = 2100000000000001",
        );
        assert!(parse_and_validate_launch_config(&bad_cap, false, CHAIN_ID_MAINNET).is_err());
        let bad_commit_short =
            with_optional.replace("d8c075d164f5c09c121ab40e56155e69bcfc88a4", "d8c075d");
        assert!(
            parse_and_validate_launch_config(&bad_commit_short, false, CHAIN_ID_MAINNET).is_err()
        );
        let bad_commit_upper = with_optional.replace(
            "d8c075d164f5c09c121ab40e56155e69bcfc88a4",
            "D8C075D164F5C09C121AB40E56155E69BCFC88A4",
        );
        assert!(
            parse_and_validate_launch_config(&bad_commit_upper, false, CHAIN_ID_MAINNET).is_err()
        );

        // The distributed nonproduction example template MUST be rejected for production mainnet.
        let example_raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/mainnet-launch.example.toml"),
        )
        .unwrap();
        assert!(parse_and_validate_launch_config(&example_raw, false, CHAIN_ID_MAINNET).is_err());
    }
}
