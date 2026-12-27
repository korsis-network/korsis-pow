//! Local bootstrap hints only. Every restored endpoint must still complete the normal
//! authenticated handshake and all block verification. Never persist relayed lists.
use super::{now_unix, ChainConfig, P2P_PROTOCOL_VERSION};
use korsis_networking::{insert_peer_capped, is_valid_peer_addr};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::RwLock,
    time::{Duration, Instant},
};

const LIMIT: usize = 16;
const TTL: u64 = 7 * 86400;
const MAX_BYTES: u64 = 4096;

pub(super) struct PeerCache {
    path: PathBuf,
    scope: String,
    devnet: bool,
    entries: BTreeMap<SocketAddr, u64>,
    last_write: Option<Instant>,
    dirty: bool,
}

impl PeerCache {
    pub(super) fn open(dir: &Path, cfg: ChainConfig, peers: &RwLock<BTreeSet<String>>) -> Self {
        let mut cache = Self {
            path: dir.join("sync-peers-v1.txt"),
            scope: format!(
                "v1 {} {} {}",
                cfg.chain_id,
                P2P_PROTOCOL_VERSION,
                hex::encode(cfg.genesis_anchor)
            ),
            devnet: cfg.devnet,
            entries: BTreeMap::new(),
            last_write: None,
            dirty: false,
        };
        if let Err(e) = cache.load(peers, now_unix()) {
            if e.kind() != io::ErrorKind::NotFound {
                tracing::warn!("Skipping local peer cache: {}", e);
            }
        }
        tracing::info!("Restored {} cached sync peers", cache.entries.len());
        cache
    }

    fn load(&mut self, peers: &RwLock<BTreeSet<String>>, now: u64) -> io::Result<()> {
        let meta = fs::symlink_metadata(&self.path)?;
        if !meta.is_file() || meta.len() > MAX_BYTES {
            return Err(io::Error::other("invalid peer cache type or size"));
        }
        let mut body = String::new();
        File::open(&self.path)?
            .take(MAX_BYTES + 1)
            .read_to_string(&mut body)?;
        let mut lines = body.lines();
        if body.len() > MAX_BYTES as usize || lines.next() != Some(self.scope.as_str()) {
            return Err(io::Error::other("peer cache size or network mismatch"));
        }
        // CLI peers were inserted first. The existing table and per-IP limits still apply.
        let mut ips = BTreeSet::new();
        for line in lines {
            let Some((ts, raw)) = line.split_once(' ') else {
                continue;
            };
            let (Ok(ts), Ok(addr)) = (ts.parse::<u64>(), raw.parse::<SocketAddr>()) else {
                continue;
            };
            if ts > now
                || now - ts >= TTL
                || !is_valid_peer_addr(raw, self.devnet)
                || !ips.insert(addr.ip())
            {
                continue;
            }
            if insert_peer_capped(peers, addr.to_string(), self.devnet) {
                self.entries.insert(addr, ts);
                if self.entries.len() >= LIMIT {
                    break;
                }
            }
        }
        Ok(())
    }

    pub(super) fn remember(&mut self, peer: &str) {
        let Ok(addr) = peer.parse::<SocketAddr>() else {
            return;
        };
        if !is_valid_peer_addr(peer, self.devnet) {
            return;
        }
        let now = now_unix();
        if self
            .entries
            .get(&addr)
            .is_some_and(|&ts| ts <= now && now - ts < 3600)
        {
            return;
        }
        self.entries.retain(|a, _| a.ip() != addr.ip());
        self.entries.insert(addr, now);
        if self.entries.len() > LIMIT {
            if let Some((&old, _)) = self.entries.iter().min_by_key(|(_, ts)| **ts) {
                self.entries.remove(&old);
            }
        }
        self.dirty = true;
    }

    pub(super) async fn flush(&mut self) {
        let now = now_unix();
        let count = self.entries.len();
        self.entries.retain(|_, ts| *ts <= now && now - *ts < TTL);
        self.dirty |= count != self.entries.len();
        if !self.dirty
            || self
                .last_write
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        self.last_write = Some(Instant::now());
        let mut body = format!("{}\n", self.scope);
        for (addr, ts) in &self.entries {
            body.push_str(&format!("{ts} {addr}\n"));
        }
        let path = self.path.clone();
        match tokio::task::spawn_blocking(move || replace(&path, body.as_bytes())).await {
            Ok(Ok(())) => self.dirty = false,
            Ok(Err(e)) => tracing::warn!("Cannot update local peer cache: {}", e),
            Err(e) => tracing::warn!("Peer cache writer stopped: {}", e),
        }
    }
}

fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension(format!("{}.{}.tmp", std::process::id(), now_unix()));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_pow::PowConfig;
    use korsis_protocol::CHAIN_ID_MAINNET;
    fn cfg() -> ChainConfig {
        ChainConfig {
            chain_id: CHAIN_ID_MAINNET,
            devnet: false,
            pow_cfg: PowConfig::mainnet(),
            genesis_anchor: [7; 32],
        }
    }
    fn scratch(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "krss-cache-{}-{}-{name}",
            std::process::id(),
            now_unix()
        ));
        fs::create_dir(&p).unwrap();
        p
    }
    #[tokio::test]
    async fn restart_restores_only_confirmed_peers_and_isolates_anchor() {
        let dir = scratch("restart");
        let cli = RwLock::new(BTreeSet::from(["9.9.9.9:30333".into()]));
        let mut c = PeerCache::open(&dir, cfg(), &cli);
        c.remember("8.8.8.8:30333");
        c.remember("127.0.0.1:30333");
        c.flush().await;
        let new = RwLock::default();
        let mut restored = PeerCache::open(&dir, cfg(), &new);
        assert_eq!(
            *new.read().unwrap(),
            BTreeSet::from(["8.8.8.8:30333".into()])
        );
        restored.remember("1.1.1.1:30333");
        restored.flush().await;
        assert_eq!(
            PeerCache::open(&dir, cfg(), &RwLock::default())
                .entries
                .len(),
            2
        );
        let mut other = cfg();
        other.genesis_anchor = [8; 32];
        assert!(PeerCache::open(&dir, other, &RwLock::default())
            .entries
            .is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&c.path).unwrap().permissions().mode() & 0o077,
                0
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn malformed_expired_future_private_and_oversize_entries_are_ignored() {
        let dir = scratch("filter");
        let peers = RwLock::default();
        let mut c = PeerCache::open(&dir, cfg(), &peers);
        let t = TTL + 1;
        fs::write(&c.path,format!("{}\n1 8.8.4.4:1\n{} 8.8.8.8:2\n{t} 10.0.0.1:1\n{t} malformed\n{t} 1.1.1.1:0\n{t} 9.9.9.9:1\n{t} 9.9.9.9:2\n",c.scope,t+1)).unwrap();
        c.load(&peers, t).unwrap();
        assert_eq!(*peers.read().unwrap(), BTreeSet::from(["9.9.9.9:1".into()]));
        for bad in [vec![255; 10], vec![32; MAX_BYTES as usize + 1]] {
            fs::write(&c.path, bad).unwrap();
            assert!(PeerCache::open(&dir, cfg(), &RwLock::default())
                .entries
                .is_empty());
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[tokio::test]
    async fn bounded_cache_survives_offline_pass_and_preserves_cli_priority() {
        let dir = scratch("limit");
        let mut c = PeerCache::open(&dir, cfg(), &RwLock::default());
        for n in 1..=40 {
            c.remember(&format!("8.8.8.{n}:30000"));
        }
        assert_eq!(c.entries.len(), LIMIT);
        let first = c.entries.keys().next().unwrap().ip();
        c.flush().await;
        let previous = fs::read(&c.path).unwrap();
        c.flush().await;
        assert_eq!(previous, fs::read(&c.path).unwrap());
        let peers = RwLock::new(BTreeSet::from([format!("{first}:1"), format!("{first}:2")]));
        let r = PeerCache::open(&dir, cfg(), &peers);
        assert_eq!(r.entries.len(), LIMIT - 1);
        assert!(peers.read().unwrap().contains(&format!("{first}:1")));
        fs::remove_dir_all(dir).unwrap();
    }
}
