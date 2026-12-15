use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use bincode::Options;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use korsis_cryptography::{
    verify_signature_with_context, Address, Keypair, PublicKeyEnvelope, SignatureEnvelope,
    DOMAIN_CTX_P2P_CLIENT, DOMAIN_CTX_P2P_SERVER,
};
use korsis_protocol::{bincode_options, Block, SignedTransaction};
use korsis_storage::ChainStore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Semaphore};
use tokio::time::timeout;
use tracing::{info, warn};
use zeroize::Zeroizing;

pub const P2P_PROTOCOL_VERSION: u16 = 3;
pub const MAX_P2P_FRAME: usize = 16 * 1024 * 1024;
pub const MAX_HANDSHAKE_FRAME: usize = 16 * 1024;
pub const MAX_CONCURRENT_P2P_CONNECTIONS: usize = 64;
pub const MAX_CONNS_PER_IP: usize = 2;
pub const MAX_PEERS_PER_IP: usize = 2;
pub const MAX_PEER_TABLE_SIZE: usize = 64;
pub const MAX_PEERS_PER_RESPONSE: usize = 32;
pub const MAX_BROADCAST_CONCURRENCY: usize = 32;
pub const MAX_BROADCAST_QUEUE: usize = 64;
pub const MAX_BROADCAST_QUEUED_BYTES: usize = 64 * 1024 * 1024;
pub const P2P_CONNECT_TIMEOUT: Duration = Duration::from_secs(2); // Kobold patch: was 5 s
pub const P2P_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
pub const ANNOUNCE_TTL: Duration = Duration::from_secs(30 * 60);

static BROADCAST_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
static BROADCAST_QUEUE_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
static BROADCAST_QUEUED_BYTES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static ANNOUNCE_TTL_CACHE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

fn broadcast_semaphore() -> Arc<Semaphore> {
    BROADCAST_SEMAPHORE
        .get_or_init(|| Arc::new(Semaphore::new(MAX_BROADCAST_CONCURRENCY)))
        .clone()
}

fn broadcast_queue_semaphore() -> Arc<Semaphore> {
    BROADCAST_QUEUE_SEMAPHORE
        .get_or_init(|| Arc::new(Semaphore::new(MAX_BROADCAST_QUEUE)))
        .clone()
}

struct SharedPayloadGuard {
    bytes: Vec<u8>,
}

impl SharedPayloadGuard {
    fn try_new(bytes: Vec<u8>) -> Option<Arc<Self>> {
        let len = bytes.len();
        let mut cur = BROADCAST_QUEUED_BYTES.load(std::sync::atomic::Ordering::Acquire);
        loop {
            let next = cur.checked_add(len)?;
            if next > MAX_BROADCAST_QUEUED_BYTES {
                return None;
            }
            match BROADCAST_QUEUED_BYTES.compare_exchange_weak(
                cur,
                next,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => return Some(Arc::new(Self { bytes })),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for SharedPayloadGuard {
    fn drop(&mut self) {
        BROADCAST_QUEUED_BYTES.fetch_sub(self.bytes.len(), std::sync::atomic::Ordering::AcqRel);
    }
}

fn should_announce_to_peer(peer: &str) -> bool {
    let cache = ANNOUNCE_TTL_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if map.len() > 256 {
        map.retain(|_, ts| now.saturating_duration_since(*ts) < ANNOUNCE_TTL);
    }
    if let Some(&last) = map.get(peer) {
        if now.saturating_duration_since(last) < ANNOUNCE_TTL {
            return false;
        }
    }
    map.insert(peer.to_string(), now);
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pMessage {
    NewTransaction(SignedTransaction),
    NewBlock(Block),
    GetBlocks { from_height: u64, limit: u32 },
    Blocks(Vec<Block>),
    GetPeers,
    Peers(Vec<String>),
    AnnouncePort(u16),
}

#[derive(Serialize, Deserialize)]
struct ServerHello {
    version: u16,
    chain_id: u64,
    genesis_anchor: [u8; 32],
    ek_bytes: Vec<u8>,
    identity_pk: PublicKeyEnvelope,
    signature: SignatureEnvelope,
}

#[derive(Serialize, Deserialize)]
struct ClientHello {
    version: u16,
    chain_id: u64,
    genesis_anchor: [u8; 32],
    ct_bytes: Vec<u8>,
    identity_pk: PublicKeyEnvelope,
    signature: SignatureEnvelope,
}

/// Persistent or ephemeral ML-DSA-65 node identity used to authenticate P2P handshakes,
/// cryptographically bound to `(P2P_PROTOCOL_VERSION, chain_id, genesis_anchor)`.
pub struct NodeIdentity {
    keypair: Keypair,
    pub chain_id: u64,
    pub genesis_anchor: [u8; 32],
}

impl NodeIdentity {
    pub fn generate(chain_id: u64) -> Self {
        Self::generate_with_anchor(chain_id, [0u8; 32])
    }

    pub fn generate_with_anchor(chain_id: u64, genesis_anchor: [u8; 32]) -> Self {
        Self {
            keypair: Keypair::generate_ml_dsa_65().expect("OS CSPRNG node identity keygen"),
            chain_id,
            genesis_anchor,
        }
    }

    pub fn from_seed(seed: &[u8; 32], chain_id: u64, genesis_anchor: [u8; 32]) -> Self {
        Self {
            keypair: Keypair::from_seed(seed),
            chain_id,
            genesis_anchor,
        }
    }

    /// Loads a persistent 32-byte ML-DSA-65 seed from `path` (or generates and saves one durably).
    pub fn load_or_generate(
        path: &Path,
        chain_id: u64,
        genesis_anchor: [u8; 32],
    ) -> std::io::Result<Self> {
        if path.exists() {
            let raw = Zeroizing::new(std::fs::read(path)?);
            let seed: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "node_identity.key must be exactly 32 bytes",
                )
            })?;
            return Ok(Self::from_seed(&seed, chain_id, genesis_anchor));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let (_, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|_| std::io::Error::other("node identity csprng keygen failed"))?;
        let dk_bytes = Zeroizing::new(dk.into_bytes());
        let mut h = Sha3_256::new();
        h.update(b"KORSIS-NODE-IDENTITY-SEED-V1");
        h.update(*dk_bytes);
        let seed = Zeroizing::new(<[u8; 32]>::from(h.finalize()));

        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(path) {
            Ok(mut f) => {
                f.write_all(&*seed)?;
                f.sync_all()?;
                Ok(Self::from_seed(&seed, chain_id, genesis_anchor))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let raw = Zeroizing::new(std::fs::read(path)?);
                let existing: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "node_identity.key must be exactly 32 bytes",
                    )
                })?;
                Ok(Self::from_seed(&existing, chain_id, genesis_anchor))
            }
            Err(e) => Err(e),
        }
    }

    pub fn peer_id(&self) -> Address {
        self.keypair.address()
    }

    fn public_key(&self) -> PublicKeyEnvelope {
        self.keypair.public_key_envelope()
    }

    fn sign_server(&self, transcript: &[u8]) -> std::io::Result<SignatureEnvelope> {
        self.keypair
            .sign_with_context(transcript, DOMAIN_CTX_P2P_SERVER)
            .map_err(|_| std::io::Error::other("node identity server signing failed"))
    }

    fn sign_client(&self, transcript: &[u8]) -> std::io::Result<SignatureEnvelope> {
        self.keypair
            .sign_with_context(transcript, DOMAIN_CTX_P2P_CLIENT)
            .map_err(|_| std::io::Error::other("node identity client signing failed"))
    }
}

/// Canonical bounded bincode options shared by P2P framing and fuzz targets.
pub fn p2p_bincode_options() -> impl Options {
    bincode_options(MAX_P2P_FRAME as u64)
}

fn bounded_bincode() -> impl Options {
    p2p_bincode_options()
}

fn bounded_handshake_bincode() -> impl Options {
    bincode_options(MAX_HANDSHAKE_FRAME as u64)
}

fn is_non_public_v4(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_this_net = octets[0] == 0;
    let is_reserved = octets[0] >= 240;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_benchmark
        || is_this_net
        || is_reserved
}

pub fn is_allowed_peer_ip(ip: IpAddr, allow_private: bool) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if allow_private {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => !is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                if is_non_public_v4(mapped_v4) {
                    return false;
                }
            }
            !(v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6.is_multicast())
        }
    }
}

/// Validates an IP `host:port` socket address. On mainnet (`allow_private == false`),
/// rejects loopback, unspecified, multicast, CGNAT, RFC1918/link-local, and IPv4-mapped IPv6 addresses.
pub fn is_valid_peer_addr(addr: &str, allow_private: bool) -> bool {
    let Ok(sock) = addr.parse::<SocketAddr>() else {
        return false;
    };
    sock.port() != 0 && is_allowed_peer_ip(sock.ip(), allow_private)
}

/// Resolves either a literal `ip:port` or DNS `hostname:port` and verifies the resolved IP is permitted.
pub async fn resolve_and_validate_peer_addr(
    addr: &str,
    allow_private: bool,
) -> std::io::Result<SocketAddr> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return if sa.port() != 0 && is_allowed_peer_ip(sa.ip(), allow_private) {
            Ok(sa)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "disallowed peer IP or port",
            ))
        };
    }
    let resolved = timeout(DNS_RESOLVE_TIMEOUT, tokio::net::lookup_host(addr))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS lookup timeout"))??;
    for sa in resolved {
        if sa.port() != 0 && is_allowed_peer_ip(sa.ip(), allow_private) {
            return Ok(sa);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "no permitted IP resolved for peer",
    ))
}

/// Inserts a peer into the shared peer set while enforcing `MAX_PEERS_PER_IP` and `MAX_PEER_TABLE_SIZE`.
pub fn insert_peer_capped(
    peers: &RwLock<BTreeSet<String>>,
    candidate: String,
    allow_private: bool,
) -> bool {
    let Ok(sock) = candidate.parse::<SocketAddr>() else {
        return false;
    };
    if sock.port() == 0 || !is_allowed_peer_ip(sock.ip(), allow_private) {
        return false;
    }
    let mut set = peers.write().unwrap_or_else(|e| e.into_inner());
    if set.contains(&candidate) {
        return true;
    }
    if set.len() >= MAX_PEER_TABLE_SIZE {
        return false;
    }
    let same_ip_count = set
        .iter()
        .filter_map(|p| p.parse::<SocketAddr>().ok())
        .filter(|s| s.ip() == sock.ip())
        .count();
    if same_ip_count >= MAX_PEERS_PER_IP {
        return false;
    }
    set.insert(candidate);
    true
}

fn update_lp(h: &mut Sha3_256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    h.update(len.to_le_bytes());
    h.update(bytes);
}

fn server_transcript(
    chain_id: u64,
    genesis_anchor: &[u8; 32],
    server_pk_bytes: &[u8],
    ek_bytes: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"KORSIS-P2P-SERVER-AUTH-V3");
    h.update(P2P_PROTOCOL_VERSION.to_be_bytes());
    h.update(chain_id.to_be_bytes());
    h.update(genesis_anchor);
    update_lp(&mut h, server_pk_bytes);
    update_lp(&mut h, ek_bytes);
    h.finalize().into()
}

fn client_transcript(
    chain_id: u64,
    genesis_anchor: &[u8; 32],
    server_pk_bytes: &[u8],
    client_pk_bytes: &[u8],
    ek_bytes: &[u8],
    ct_bytes: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"KORSIS-P2P-CLIENT-AUTH-V3");
    h.update(P2P_PROTOCOL_VERSION.to_be_bytes());
    h.update(chain_id.to_be_bytes());
    h.update(genesis_anchor);
    update_lp(&mut h, server_pk_bytes);
    update_lp(&mut h, client_pk_bytes);
    update_lp(&mut h, ek_bytes);
    update_lp(&mut h, ct_bytes);
    h.finalize().into()
}

#[allow(clippy::too_many_arguments)]
fn derive_session_key(
    ssk: &[u8; 32],
    chain_id: u64,
    genesis_anchor: &[u8; 32],
    server_pk_bytes: &[u8],
    client_pk_bytes: &[u8],
    ek_bytes: &[u8],
    ct_bytes: &[u8],
    role_tag: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(b"KORSIS-P2P-MLKEM768-AUTH-V3");
    h.update(P2P_PROTOCOL_VERSION.to_be_bytes());
    h.update(chain_id.to_be_bytes());
    h.update(genesis_anchor);
    update_lp(&mut h, role_tag);
    update_lp(&mut h, ssk);
    update_lp(&mut h, server_pk_bytes);
    update_lp(&mut h, client_pk_bytes);
    update_lp(&mut h, ek_bytes);
    update_lp(&mut h, ct_bytes);
    Zeroizing::new(h.finalize().into())
}

fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

async fn write_raw_handshake<S: AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
) -> std::io::Result<()> {
    if payload.len() > MAX_HANDSHAKE_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "oversized handshake",
        ));
    }
    let len_prefix = (payload.len() as u32).to_be_bytes();
    timeout(P2P_IO_TIMEOUT, async {
        stream.write_all(&len_prefix).await?;
        stream.write_all(payload).await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "p2p handshake write timeout"))?
}

async fn read_raw_handshake<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    timeout(P2P_IO_TIMEOUT, async {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_HANDSHAKE_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid handshake frame length",
            ));
        }
        let mut buf = Vec::with_capacity(len.min(4096));
        AsyncReadExt::take(stream, len as u64)
            .read_to_end(&mut buf)
            .await?;
        if buf.len() != len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated handshake frame",
            ));
        }
        Ok(buf)
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "p2p handshake read timeout"))?
}

struct PerIpConnTracker {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

struct PerIpConnGuard {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl PerIpConnTracker {
    fn new() -> Self {
        Self {
            counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn try_acquire(&self, ip: IpAddr) -> Option<PerIpConnGuard> {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(ip).or_insert(0);
        if *entry >= MAX_CONNS_PER_IP {
            return None;
        }
        *entry += 1;
        Some(PerIpConnGuard {
            counts: self.counts.clone(),
            ip,
        })
    }
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = map.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// Mutually authenticated, post-quantum encrypted P2P session using
/// NIST FIPS 203 (ML-KEM-768) + NIST FIPS 204 (ML-DSA-65) + AES-256-GCM.
pub struct PqP2pSession<S> {
    stream: S,
    tx_cipher: Aes256Gcm,
    rx_cipher: Aes256Gcm,
    tx_seq: u64,
    rx_seq: u64,
    pub remote_peer_id: Address,
}

impl<S: AsyncRead + AsyncWrite + Unpin> PqP2pSession<S> {
    pub async fn accept(mut stream: S, identity: &NodeIdentity) -> std::io::Result<Self> {
        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|_| std::io::Error::other("ml-kem-768 keygen failed"))?;
        let ek_bytes = ek.into_bytes();
        let server_pk_env = identity.public_key();
        let s_transcript = server_transcript(
            identity.chain_id,
            &identity.genesis_anchor,
            &server_pk_env.bytes,
            &ek_bytes,
        );
        let server_hello = ServerHello {
            version: P2P_PROTOCOL_VERSION,
            chain_id: identity.chain_id,
            genesis_anchor: identity.genesis_anchor,
            ek_bytes: ek_bytes.to_vec(),
            identity_pk: server_pk_env.clone(),
            signature: identity.sign_server(&s_transcript)?,
        };
        let hello_bytes = bounded_handshake_bincode()
            .serialize(&server_hello)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_raw_handshake(&mut stream, &hello_bytes).await?;

        let raw_client = read_raw_handshake(&mut stream).await?;
        let client_hello: ClientHello = bounded_handshake_bincode()
            .deserialize(&raw_client)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        if client_hello.version != P2P_PROTOCOL_VERSION
            || client_hello.chain_id != identity.chain_id
            || client_hello.genesis_anchor != identity.genesis_anchor
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "p2p protocol version, chain_id, or genesis_anchor mismatch",
            ));
        }
        let ct_arr: [u8; ml_kem_768::CT_LEN] =
            client_hello.ct_bytes.as_slice().try_into().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid ml-kem-768 ct len")
            })?;
        let c_transcript = client_transcript(
            identity.chain_id,
            &identity.genesis_anchor,
            &server_pk_env.bytes,
            &client_hello.identity_pk.bytes,
            &ek_bytes,
            &ct_arr,
        );
        verify_signature_with_context(
            &client_hello.identity_pk,
            &c_transcript,
            &client_hello.signature,
            DOMAIN_CTX_P2P_CLIENT,
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "client ML-DSA-65 handshake authentication failed",
            )
        })?;
        let remote_peer_id = Address::from_public_key(&client_hello.identity_pk);
        if remote_peer_id == identity.peer_id() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "self-connection rejected",
            ));
        }

        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid ml-kem-768 ciphertext",
            )
        })?;
        let ssk = Zeroizing::new(
            dk.try_decaps(&ct)
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "ml-kem-768 decaps failed")
                })?
                .into_bytes(),
        );

        let tx_key = derive_session_key(
            &ssk,
            identity.chain_id,
            &identity.genesis_anchor,
            &server_pk_env.bytes,
            &client_hello.identity_pk.bytes,
            &ek_bytes,
            &ct_arr,
            b"responder->initiator",
        );
        let rx_key = derive_session_key(
            &ssk,
            identity.chain_id,
            &identity.genesis_anchor,
            &server_pk_env.bytes,
            &client_hello.identity_pk.bytes,
            &ek_bytes,
            &ct_arr,
            b"initiator->responder",
        );
        let tx_cipher =
            Aes256Gcm::new_from_slice(&*tx_key).map_err(|_| std::io::Error::other("aes key"))?;
        let rx_cipher =
            Aes256Gcm::new_from_slice(&*rx_key).map_err(|_| std::io::Error::other("aes key"))?;
        Ok(Self {
            stream,
            tx_cipher,
            rx_cipher,
            tx_seq: 0,
            rx_seq: 0,
            remote_peer_id,
        })
    }

    pub async fn connect(mut stream: S, identity: &NodeIdentity) -> std::io::Result<Self> {
        let raw_server = read_raw_handshake(&mut stream).await?;
        let server_hello: ServerHello = bounded_handshake_bincode()
            .deserialize(&raw_server)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        if server_hello.version != P2P_PROTOCOL_VERSION
            || server_hello.chain_id != identity.chain_id
            || server_hello.genesis_anchor != identity.genesis_anchor
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "p2p protocol version, chain_id, or genesis_anchor mismatch",
            ));
        }
        let ek_arr: [u8; ml_kem_768::EK_LEN] =
            server_hello.ek_bytes.as_slice().try_into().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid ml-kem-768 ek len")
            })?;
        let s_transcript = server_transcript(
            identity.chain_id,
            &identity.genesis_anchor,
            &server_hello.identity_pk.bytes,
            &ek_arr,
        );
        verify_signature_with_context(
            &server_hello.identity_pk,
            &s_transcript,
            &server_hello.signature,
            DOMAIN_CTX_P2P_SERVER,
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "server ML-DSA-65 handshake authentication failed",
            )
        })?;
        let remote_peer_id = Address::from_public_key(&server_hello.identity_pk);
        if remote_peer_id == identity.peer_id() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "self-connection rejected",
            ));
        }

        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid ml-kem-768 encaps key",
            )
        })?;
        let (ssk_obj, ct) = ek
            .try_encaps()
            .map_err(|_| std::io::Error::other("ml-kem-768 encaps failed"))?;
        let ssk = Zeroizing::new(ssk_obj.into_bytes());
        let ct_arr = ct.into_bytes();

        let client_pk_env = identity.public_key();
        let c_transcript = client_transcript(
            identity.chain_id,
            &identity.genesis_anchor,
            &server_hello.identity_pk.bytes,
            &client_pk_env.bytes,
            &ek_arr,
            &ct_arr,
        );
        let client_hello = ClientHello {
            version: P2P_PROTOCOL_VERSION,
            chain_id: identity.chain_id,
            genesis_anchor: identity.genesis_anchor,
            ct_bytes: ct_arr.to_vec(),
            identity_pk: client_pk_env.clone(),
            signature: identity.sign_client(&c_transcript)?,
        };
        let client_bytes = bounded_handshake_bincode()
            .serialize(&client_hello)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_raw_handshake(&mut stream, &client_bytes).await?;

        let tx_key = derive_session_key(
            &ssk,
            identity.chain_id,
            &identity.genesis_anchor,
            &server_hello.identity_pk.bytes,
            &client_pk_env.bytes,
            &ek_arr,
            &ct_arr,
            b"initiator->responder",
        );
        let rx_key = derive_session_key(
            &ssk,
            identity.chain_id,
            &identity.genesis_anchor,
            &server_hello.identity_pk.bytes,
            &client_pk_env.bytes,
            &ek_arr,
            &ct_arr,
            b"responder->initiator",
        );
        let tx_cipher =
            Aes256Gcm::new_from_slice(&*tx_key).map_err(|_| std::io::Error::other("aes key"))?;
        let rx_cipher =
            Aes256Gcm::new_from_slice(&*rx_key).map_err(|_| std::io::Error::other("aes key"))?;
        Ok(Self {
            stream,
            tx_cipher,
            rx_cipher,
            tx_seq: 0,
            rx_seq: 0,
            remote_peer_id,
        })
    }

    pub async fn write_frame(&mut self, msg: &P2pMessage) -> std::io::Result<()> {
        let plaintext = bounded_bincode()
            .serialize(msg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        self.write_prebuilt_frame(&plaintext).await
    }

    pub async fn write_prebuilt_frame(&mut self, plaintext: &[u8]) -> std::io::Result<()> {
        if plaintext.len() > MAX_P2P_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "oversized outbound frame",
            ));
        }
        let nonce_bytes = seq_nonce(self.tx_seq);
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("tx sequence overflow"))?;
        let ciphertext = self
            .tx_cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| std::io::Error::other("p2p frame encryption failed"))?;
        let len_prefix = (ciphertext.len() as u32).to_be_bytes();
        timeout(P2P_IO_TIMEOUT, async {
            self.stream.write_all(&len_prefix).await?;
            self.stream.write_all(&ciphertext).await
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "p2p write timeout"))?
    }

    /// Reads an encrypted frame incrementally (never pre-allocating `len` up front) to prevent
    /// unauthenticated memory-exhaustion attacks.
    pub async fn read_frame(&mut self) -> std::io::Result<P2pMessage> {
        let ciphertext = timeout(P2P_IO_TIMEOUT, async {
            let mut len_buf = [0u8; 4];
            self.stream.read_exact(&mut len_buf).await?;
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_P2P_FRAME + 32 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid encrypted frame length",
                ));
            }
            let mut buf = Vec::with_capacity(len.min(64 * 1024));
            AsyncReadExt::take(&mut self.stream, len as u64)
                .read_to_end(&mut buf)
                .await?;
            if buf.len() != len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated encrypted frame",
                ));
            }
            Ok(buf)
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "p2p read timeout"))??;

        let nonce_bytes = seq_nonce(self.rx_seq);
        self.rx_seq = self
            .rx_seq
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("rx sequence overflow"))?;
        let plaintext = self
            .rx_cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "p2p frame authentication failed",
                )
            })?;
        bounded_bincode()
            .deserialize::<P2pMessage>(&plaintext)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub async fn shutdown(&mut self) {
        let _ = timeout(Duration::from_secs(2), self.stream.shutdown()).await;
    }
}

async fn connect_pq_peer(
    peer: &str,
    identity: &NodeIdentity,
    allow_private: bool,
) -> Option<PqP2pSession<TcpStream>> {
    let sock = resolve_and_validate_peer_addr(peer, allow_private)
        .await
        .ok()?;
    let stream = timeout(P2P_CONNECT_TIMEOUT, TcpStream::connect(sock))
        .await
        .ok()?
        .ok()?;
    PqP2pSession::connect(stream, identity).await.ok()
}

pub async fn bind_p2p_listener(bind_addr: &str) -> std::io::Result<TcpListener> {
    TcpListener::bind(bind_addr).await
}

pub async fn serve_p2p_listener(
    listener: TcpListener,
    tx_bus: broadcast::Sender<P2pMessage>,
    store: Arc<ChainStore>,
    peers: Arc<RwLock<BTreeSet<String>>>,
    identity: Arc<NodeIdentity>,
    allow_private: bool,
) {
    let conn_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_P2P_CONNECTIONS));
    let per_ip = Arc::new(PerIpConnTracker::new());
    let local_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".into());
    info!(
        "Korsis PoW P2P (ML-DSA-65 auth + ML-KEM-768 + AES-256-GCM, peer_id={}, max {} conns, {}/IP) listening on {}",
        identity.peer_id().to_krss_string(),
        MAX_CONCURRENT_P2P_CONNECTIONS,
        MAX_CONNS_PER_IP,
        local_addr
    );
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!("P2P accept error: {}; backing off 100ms", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = conn_limiter.clone().try_acquire_owned() else {
            warn!("P2P connection limit reached; dropping {}", peer);
            continue;
        };
        let Some(ip_guard) = per_ip.try_acquire(peer.ip()) else {
            warn!("P2P per-IP limit reached; dropping {}", peer);
            continue;
        };
        let bus = tx_bus.clone();
        let st = store.clone();
        let peers_ref = peers.clone();
        let id_ref = identity.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_guard = ip_guard;
            let mut session = match PqP2pSession::accept(stream, &id_ref).await {
                Ok(s) => s,
                Err(e) => {
                    warn!("P2P authenticated handshake failed from {}: {}", peer, e);
                    return;
                }
            };
            match session.read_frame().await {
                Ok(P2pMessage::GetBlocks { from_height, limit }) => {
                    let max_bytes = MAX_P2P_FRAME.saturating_sub(64 * 1024);
                    let lim = limit.min(200);
                    let blocks_res = tokio::task::spawn_blocking(move || {
                        st.load_block_range_bounded(from_height, lim, max_bytes)
                    })
                    .await;
                    if let Ok(Ok(packed)) = blocks_res {
                        let _ = session.write_frame(&P2pMessage::Blocks(packed)).await;
                    }
                }
                Ok(P2pMessage::GetPeers) => {
                    let list: Vec<String> = peers_ref
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .take(MAX_PEERS_PER_RESPONSE)
                        .cloned()
                        .collect();
                    let _ = session.write_frame(&P2pMessage::Peers(list)).await;
                }
                Ok(P2pMessage::AnnouncePort(port)) => {
                    let candidate = SocketAddr::new(peer.ip(), port).to_string();
                    let _ = insert_peer_capped(&peers_ref, candidate, allow_private);
                }
                Ok(msg) => {
                    let _ = bus.send(msg);
                }
                Err(e) => warn!("P2P frame error from {}: {}", peer, e),
            }
            session.shutdown().await;
        });
    }
}

/// Non-blocking bounded gossip broadcast: serializes `msg` once into a shared `Arc` buffer,
/// enforces `MAX_BROADCAST_QUEUED_BYTES` and `MAX_BROADCAST_QUEUE` admission BEFORE spawning
/// per-peer tasks, and drops excess deliveries cleanly under backpressure.
pub fn enqueue_broadcast_to_peers(
    peers: &[String],
    msg: &P2pMessage,
    identity: &Arc<NodeIdentity>,
    allow_private: bool,
) -> usize {
    if peers.is_empty() {
        return 0;
    }
    let Ok(plaintext) = bounded_bincode().serialize(msg) else {
        return 0;
    };
    if plaintext.len() > MAX_P2P_FRAME {
        return 0;
    }
    let Some(shared) = SharedPayloadGuard::try_new(plaintext) else {
        warn!("P2P outbound broadcast byte budget reached; dropping gossip frame");
        return 0;
    };
    let q_sem = broadcast_queue_semaphore();
    let act_sem = broadcast_semaphore();
    let mut admitted = 0usize;
    for peer in peers {
        let Ok(q_permit) = q_sem.clone().try_acquire_owned() else {
            warn!(
                "P2P outbound broadcast queue full ({} pending); dropping remaining peers",
                MAX_BROADCAST_QUEUE
            );
            break;
        };
        let peer = peer.clone();
        let payload = shared.clone();
        let id = identity.clone();
        let act_c = act_sem.clone();
        tokio::spawn(async move {
            let _q_permit = q_permit;
            let Ok(_act_permit) = act_c.acquire_owned().await else {
                return;
            };
            if let Some(mut session) = connect_pq_peer(&peer, &id, allow_private).await {
                let _ = session.write_prebuilt_frame(&payload.bytes).await;
                session.shutdown().await;
            }
        });
        admitted += 1;
    }
    admitted
}

pub async fn broadcast_to_peers(
    peers: &[String],
    msg: &P2pMessage,
    identity: &Arc<NodeIdentity>,
    allow_private: bool,
) {
    let _ = enqueue_broadcast_to_peers(peers, msg, identity, allow_private);
}

pub async fn request_blocks_from_peer(
    peer: &str,
    from_height: u64,
    limit: u32,
    identity: &NodeIdentity,
    allow_private: bool,
) -> Option<Vec<Block>> {
    let mut session = connect_pq_peer(peer, identity, allow_private).await?;
    session
        .write_frame(&P2pMessage::GetBlocks {
            from_height,
            limit: limit.min(200),
        })
        .await
        .ok()?;
    let res = match session.read_frame().await.ok()? {
        P2pMessage::Blocks(blocks) => Some(blocks),
        _ => None,
    };
    session.shutdown().await;
    res
}

pub async fn request_peers_from_peer(
    peer: &str,
    identity: &NodeIdentity,
    allow_private: bool,
) -> Option<Vec<String>> {
    let mut session = connect_pq_peer(peer, identity, allow_private).await?;
    session.write_frame(&P2pMessage::GetPeers).await.ok()?;
    let res = match session.read_frame().await.ok()? {
        P2pMessage::Peers(list) => Some(list.into_iter().take(MAX_PEERS_PER_RESPONSE).collect()),
        _ => None,
    };
    session.shutdown().await;
    res
}

/// Announces our listening P2P port to a remote peer (rate-limited per peer via 30-min TTL).
pub async fn announce_port_to_peer(
    peer: &str,
    listen_port: u16,
    identity: &NodeIdentity,
    allow_private: bool,
) {
    if listen_port == 0 || !should_announce_to_peer(peer) {
        return;
    }
    if let Some(mut session) = connect_pq_peer(peer, identity, allow_private).await {
        let _ = session
            .write_frame(&P2pMessage::AnnouncePort(listen_port))
            .await;
        session.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_protocol::{CHAIN_ID_DEVNET, CHAIN_ID_MAINNET};

    #[test]
    fn test_peer_addr_validation_and_per_ip_cap() {
        assert!(is_valid_peer_addr("8.8.8.8:30333", false));
        assert!(!is_valid_peer_addr("203.0.113.10:30333", false)); // RFC 5737 documentation IP
        assert!(!is_valid_peer_addr("127.0.0.1:30333", false));
        assert!(is_valid_peer_addr("127.0.0.1:30333", true));
        assert!(!is_valid_peer_addr("10.0.0.5:30333", false));
        assert!(!is_valid_peer_addr("100.64.0.1:30333", false));
        assert!(!is_valid_peer_addr("0.0.0.0:30333", true));
        assert!(!is_valid_peer_addr("8.8.8.8:0", true));
        assert!(!is_valid_peer_addr("not-an-addr", true));

        let peers = RwLock::new(BTreeSet::new());
        assert!(insert_peer_capped(&peers, "8.8.8.8:30333".into(), false));
        assert!(insert_peer_capped(&peers, "8.8.8.8:30334".into(), false));
        // 3rd port from same IP rejected (prevents single-IP eclipse).
        assert!(!insert_peer_capped(&peers, "8.8.8.8:30335".into(), false));
    }

    #[tokio::test]
    async fn test_ml_kem_768_authenticated_p2p_roundtrip() {
        let server_id = Arc::new(NodeIdentity::generate(CHAIN_ID_DEVNET));
        let client_id = Arc::new(NodeIdentity::generate(CHAIN_ID_DEVNET));
        let expected_client_peer = client_id.peer_id();
        let expected_server_peer = server_id.peer_id();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let s_id = server_id.clone();
        let server = tokio::spawn(async move {
            let mut s = PqP2pSession::accept(server_io, &s_id).await.unwrap();
            assert_eq!(s.remote_peer_id, expected_client_peer);
            let req = s.read_frame().await.unwrap();
            assert!(matches!(req, P2pMessage::GetPeers));
            s.write_frame(&P2pMessage::Peers(vec!["203.0.113.10:30333".into()]))
                .await
                .unwrap();
        });
        let mut c = PqP2pSession::connect(client_io, &client_id).await.unwrap();
        assert_eq!(c.remote_peer_id, expected_server_peer);
        c.write_frame(&P2pMessage::GetPeers).await.unwrap();
        match c.read_frame().await.unwrap() {
            P2pMessage::Peers(list) => assert_eq!(list, vec!["203.0.113.10:30333"]),
            other => panic!("unexpected message: {:?}", other),
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_p2p_rejects_mismatched_chain_id() {
        let server_id = Arc::new(NodeIdentity::generate(CHAIN_ID_MAINNET));
        let client_id = Arc::new(NodeIdentity::generate(CHAIN_ID_DEVNET));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { PqP2pSession::accept(server_io, &server_id).await });
        let client_res = PqP2pSession::connect(client_io, &client_id).await;
        assert!(client_res.is_err());
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn test_p2p_rejects_mismatched_genesis_anchor_same_chain_id() {
        let server_id = Arc::new(NodeIdentity::generate_with_anchor(
            CHAIN_ID_MAINNET,
            [0x11u8; 32],
        ));
        let client_id = Arc::new(NodeIdentity::generate_with_anchor(
            CHAIN_ID_MAINNET,
            [0x22u8; 32],
        ));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { PqP2pSession::accept(server_io, &server_id).await });
        let client_res = PqP2pSession::connect(client_io, &client_id).await;
        assert!(client_res.is_err());
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn test_broadcast_backpressure_caps_queued_tasks_and_bytes() {
        let id = Arc::new(NodeIdentity::generate(CHAIN_ID_DEVNET));
        let peers: Vec<String> = (40_000..40_100).map(|p| format!("127.0.0.1:{p}")).collect();
        let admitted = enqueue_broadcast_to_peers(&peers, &P2pMessage::GetPeers, &id, true);
        assert!(
            admitted <= MAX_BROADCAST_QUEUE,
            "admitted {admitted} exceeded MAX_BROADCAST_QUEUE ({MAX_BROADCAST_QUEUE})"
        );
        assert!(
            BROADCAST_QUEUED_BYTES.load(std::sync::atomic::Ordering::Acquire)
                <= MAX_BROADCAST_QUEUED_BYTES
        );
    }

    #[test]
    fn test_shared_payload_byte_budget_saturation_and_recovery() {
        let chunk = 16 * 1024 * 1024; // 16 MiB
        let mut guards = Vec::new();
        while let Some(g) = SharedPayloadGuard::try_new(vec![0u8; chunk]) {
            guards.push(g);
            if guards.len() > 8 {
                panic!("byte budget failed to cap allocations");
            }
        }
        assert!(
            !guards.is_empty(),
            "expected at least one 16 MiB payload guard to be admitted"
        );
        assert!(SharedPayloadGuard::try_new(vec![0u8; chunk]).is_none());
        let peak = BROADCAST_QUEUED_BYTES.load(std::sync::atomic::Ordering::Acquire);
        assert!(peak <= MAX_BROADCAST_QUEUED_BYTES);

        drop(guards);
        let recovered = SharedPayloadGuard::try_new(vec![0u8; chunk]);
        assert!(recovered.is_some());
        drop(recovered);
    }
}
