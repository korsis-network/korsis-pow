use bincode::Options;
use korsis_cryptography::{Address, PublicKeyEnvelope};
use korsis_protocol::{
    bincode_options, block_work, expected_cumulative_minted, AccountState, Block, BlockUndo,
    LedgerState, PendingUnvault, SpendingCapability,
};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use thiserror::Error;

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Legacy v1 monolithic state table; checked fail-closed on startup so legacy
/// databases are never silently overwritten with a fresh height-0 genesis ledger.
const LEGACY_STATE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("state");
const STATE_META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("state_meta");
const ACCOUNTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("state_accounts");
const CAPABILITIES_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("state_capabilities");
const PUBKEYS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("state_pubkeys");
const UNVAULTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("state_unvaults");
const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
const UNDO_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("block_undos");
const FORK_STAGING_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("fork_staging");
const FORK_UNDO_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("fork_undo_staging");

const STATE_HEADER_KEY: &str = "header";
const GENESIS_ANCHOR_KEY: &str = "genesis_anchor";
const CHAIN_ID_KEY: &str = "chain_id";
const SCHEMA_VERSION_KEY: &str = "schema_version";
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

/// Per-record deserialization ceiling (each individual block, account, pubkey, capability,
/// unvault, or undo delta is well below 64 MiB; aggregate ledger state is unbounded).
pub const MAX_RECORD_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_REORG_DEPTH: u64 = 1_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StateHeader {
    height: u64,
    last_block_hash: [u8; 32],
    last_timestamp: u64,
    cumulative_work: u128,
    total_minted: u64,
}

impl From<&LedgerState> for StateHeader {
    fn from(s: &LedgerState) -> Self {
        Self {
            height: s.height,
            last_block_hash: s.last_block_hash,
            last_timestamp: s.last_timestamp,
            cumulative_work: s.cumulative_work,
            total_minted: s.total_minted,
        }
    }
}

/// Snapshot-consistent view of genesis-proof fields read within one MVCC `redb::ReadTransaction`.
#[derive(Debug, Clone)]
pub struct GenesisProofSnapshot {
    pub height: u64,
    pub total_minted: u64,
    pub last_block_hash: [u8; 32],
    pub supply_conserved: bool,
    pub block_1: Option<Block>,
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("codec error: {0}")]
    Codec(#[from] bincode::Error),
    #[error("database error: {0}")]
    Db(String),
}

impl From<redb::DatabaseError> for StorageError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::Db(e.to_string())
    }
}

impl From<redb::TransactionError> for StorageError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Db(e.to_string())
    }
}

impl From<redb::TableError> for StorageError {
    fn from(e: redb::TableError) -> Self {
        Self::Db(e.to_string())
    }
}

impl From<redb::StorageError> for StorageError {
    fn from(e: redb::StorageError) -> Self {
        Self::Db(e.to_string())
    }
}

impl From<redb::CommitError> for StorageError {
    fn from(e: redb::CommitError) -> Self {
        Self::Db(e.to_string())
    }
}

fn cap_key(master: &Address, delegate: &Address) -> [u8; 64] {
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(&master.0);
    k[32..64].copy_from_slice(&delegate.0);
    k
}

fn decode_cap_key(raw: &[u8]) -> Result<(Address, Address), StorageError> {
    if raw.len() != 64 {
        return Err(StorageError::Db("corrupt capability key length".into()));
    }
    let mut m = [0u8; 32];
    let mut d = [0u8; 32];
    m.copy_from_slice(&raw[..32]);
    d.copy_from_slice(&raw[32..64]);
    Ok((Address(m), Address(d)))
}

fn decode_addr_key(raw: &[u8]) -> Result<Address, StorageError> {
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| StorageError::Db("corrupt address key length".into()))?;
    Ok(Address(arr))
}

fn decode_id_key(raw: &[u8]) -> Result<[u8; 32], StorageError> {
    raw.try_into()
        .map_err(|_| StorageError::Db("corrupt 32-byte key length".into()))
}

fn collect_u64_keys<R: redb::KeyRange<u64>>(
    tbl: &redb::Table<u64, &[u8]>,
    range: R,
) -> Result<Vec<u64>, StorageError> {
    let mut keys = Vec::new();
    for entry in tbl.range(range)? {
        let (k, _) = entry?;
        keys.push(k.value());
    }
    Ok(keys)
}

fn collect_all_u64_keys(tbl: &redb::Table<u64, &[u8]>) -> Result<Vec<u64>, StorageError> {
    let mut keys = Vec::new();
    for entry in tbl.iter()? {
        let (k, _) = entry?;
        keys.push(k.value());
    }
    Ok(keys)
}

fn collect_all_bytes_keys(tbl: &redb::Table<&[u8], &[u8]>) -> Result<Vec<Vec<u8>>, StorageError> {
    let mut keys = Vec::new();
    for entry in tbl.iter()? {
        let (k, _) = entry?;
        keys.push(k.value().to_vec());
    }
    Ok(keys)
}

pub struct ChainStore {
    db: Database,
}

impl ChainStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, StorageError> {
        let root = path.as_ref();
        fs::create_dir_all(root)?;
        let db = Database::create(root.join("chain.redb"))?;
        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(META_TABLE)?;
            let _ = write_txn.open_table(LEGACY_STATE_TABLE)?;
            let _ = write_txn.open_table(STATE_META_TABLE)?;
            let _ = write_txn.open_table(ACCOUNTS_TABLE)?;
            let _ = write_txn.open_table(CAPABILITIES_TABLE)?;
            let _ = write_txn.open_table(PUBKEYS_TABLE)?;
            let _ = write_txn.open_table(UNVAULTS_TABLE)?;
            let _ = write_txn.open_table(BLOCKS_TABLE)?;
            let _ = write_txn.open_table(UNDO_TABLE)?;
            let _ = write_txn.open_table(FORK_STAGING_TABLE)?;
            let _ = write_txn.open_table(FORK_UNDO_TABLE)?;
        }
        write_txn.commit()?;
        Ok(Self { db })
    }

    fn is_canonical_store_empty_write(
        write_txn: &redb::WriteTransaction,
    ) -> Result<bool, StorageError> {
        Ok(write_txn.open_table(LEGACY_STATE_TABLE)?.is_empty()?
            && write_txn.open_table(STATE_META_TABLE)?.is_empty()?
            && write_txn.open_table(ACCOUNTS_TABLE)?.is_empty()?
            && write_txn.open_table(CAPABILITIES_TABLE)?.is_empty()?
            && write_txn.open_table(PUBKEYS_TABLE)?.is_empty()?
            && write_txn.open_table(UNVAULTS_TABLE)?.is_empty()?
            && write_txn.open_table(BLOCKS_TABLE)?.is_empty()?
            && write_txn.open_table(UNDO_TABLE)?.is_empty()?)
    }

    pub fn is_canonical_store_empty(&self) -> Result<bool, StorageError> {
        let read_txn = self.db.begin_read()?;
        Ok(read_txn.open_table(LEGACY_STATE_TABLE)?.is_empty()?
            && read_txn.open_table(STATE_META_TABLE)?.is_empty()?
            && read_txn.open_table(ACCOUNTS_TABLE)?.is_empty()?
            && read_txn.open_table(CAPABILITIES_TABLE)?.is_empty()?
            && read_txn.open_table(PUBKEYS_TABLE)?.is_empty()?
            && read_txn.open_table(UNVAULTS_TABLE)?.is_empty()?
            && read_txn.open_table(BLOCKS_TABLE)?.is_empty()?
            && read_txn.open_table(UNDO_TABLE)?.is_empty()?)
    }

    /// Persists `provided` on first launch (requiring a non-zero anchor when `require_nonzero` is true,
    /// i.e. mainnet), or loads and verifies the stored genesis anchor on restart.
    /// Fails closed nondestructively if an existing non-empty canonical store is missing `genesis_anchor`.
    pub fn init_or_verify_genesis_anchor_strict(
        &self,
        provided: Option<[u8; 32]>,
        require_nonzero: bool,
    ) -> Result<[u8; 32], StorageError> {
        let write_txn = self.db.begin_write()?;
        let anchor = {
            let is_empty = Self::is_canonical_store_empty_write(&write_txn)?;
            let mut meta = write_txn.open_table(META_TABLE)?;
            let existing_opt = meta.get(GENESIS_ANCHOR_KEY)?.map(|g| g.value().to_vec());
            if let Some(raw) = existing_opt {
                let persisted: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| StorageError::Db("corrupt genesis_anchor in meta table".into()))?;
                if require_nonzero && persisted == [0u8; 32] {
                    return Err(StorageError::Db(
                        "corrupt mainnet database: persisted genesis_anchor is all-zero".into(),
                    ));
                }
                if let Some(exp) = provided {
                    if persisted != exp {
                        return Err(StorageError::Db(format!(
                            "genesis_anchor mismatch: persisted={}, provided={}",
                            hex_bytes(&persisted),
                            hex_bytes(&exp)
                        )));
                    }
                }
                persisted
            } else {
                if !is_empty {
                    return Err(StorageError::Db(
                        "non-empty canonical database is missing genesis_anchor metadata; refusing to open"
                            .into(),
                    ));
                }
                let a = match provided {
                    Some(v) if require_nonzero && v == [0u8; 32] => {
                        return Err(StorageError::Db(
                            "mainnet requires a non-zero --genesis-anchor (64-hex Bitcoin block hash); pass --devnet for local testing"
                                .into(),
                        ));
                    }
                    Some(v) => v,
                    None if require_nonzero => {
                        return Err(StorageError::Db(
                            "mainnet requires an explicit non-zero --genesis-anchor (64-hex Bitcoin block hash); pass --devnet for local testing"
                                .into(),
                        ));
                    }
                    None => [0u8; 32],
                };
                meta.insert(GENESIS_ANCHOR_KEY, a.as_slice())?;
                a
            }
        };
        write_txn.commit()?;
        Ok(anchor)
    }

    /// Convenience wrapper for devnet/test initialization (`require_nonzero = false`).
    pub fn init_or_verify_genesis_anchor(
        &self,
        provided: Option<[u8; 32]>,
    ) -> Result<[u8; 32], StorageError> {
        self.init_or_verify_genesis_anchor_strict(provided, false)
    }

    /// Enforces storage schema v2 and chain_id consistency without modifying unsupported or
    /// non-empty legacy/metadata-less databases. Only genuinely empty stores are initialized.
    pub fn init_or_verify_chain_id(&self, chain_id: u64) -> Result<u64, StorageError> {
        let write_txn = self.db.begin_write()?;
        let verified = {
            // Fail closed immediately on any legacy v1 monolithic state table without modifying data.
            if !write_txn.open_table(LEGACY_STATE_TABLE)?.is_empty()? {
                return Err(StorageError::Db(
                    "unsupported legacy v1 database detected (monolithic 'state' table present); refusing to modify existing data—resync into a fresh --data-dir".into(),
                ));
            }

            let is_empty = Self::is_canonical_store_empty_write(&write_txn)?;
            let mut meta = write_txn.open_table(META_TABLE)?;

            // Verify or initialize schema version.
            let schema_opt = meta.get(SCHEMA_VERSION_KEY)?.map(|g| g.value().to_vec());
            match schema_opt {
                Some(raw) => {
                    let bytes: [u8; 4] = raw.as_slice().try_into().map_err(|_| {
                        StorageError::Db("corrupt schema_version in meta table".into())
                    })?;
                    let ver = u32::from_le_bytes(bytes);
                    if ver != CURRENT_SCHEMA_VERSION {
                        return Err(StorageError::Db(format!(
                            "unsupported storage schema version {ver} (expected {CURRENT_SCHEMA_VERSION}); resync into a fresh --data-dir"
                        )));
                    }
                }
                None => {
                    if !is_empty {
                        return Err(StorageError::Db(
                            "non-empty database is missing schema_version metadata; refusing to open without modifying existing data—resync into a fresh --data-dir".into(),
                        ));
                    }
                    meta.insert(
                        SCHEMA_VERSION_KEY,
                        CURRENT_SCHEMA_VERSION.to_le_bytes().as_slice(),
                    )?;
                }
            }

            let existing_opt = meta.get(CHAIN_ID_KEY)?.map(|g| g.value().to_vec());
            if let Some(raw) = existing_opt {
                let bytes: [u8; 8] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| StorageError::Db("corrupt chain_id in meta table".into()))?;
                let persisted = u64::from_le_bytes(bytes);
                if persisted != chain_id {
                    return Err(StorageError::Db(format!(
                        "chain_id mismatch: database is 0x{persisted:08x}, requested 0x{chain_id:08x}; use a separate --data-dir"
                    )));
                }
                persisted
            } else {
                if !is_empty {
                    return Err(StorageError::Db(
                        "non-empty database is missing chain_id metadata; refusing to open (use a fresh --data-dir)".into(),
                    ));
                }
                meta.insert(CHAIN_ID_KEY, chain_id.to_le_bytes().as_slice())?;
                chain_id
            }
        };
        write_txn.commit()?;
        Ok(verified)
    }

    /// Centralized height-0 genesis-state invariant validator.
    /// Verifies every protocol-defined genesis field and canonical state root.
    pub fn verify_genesis_state_invariants(
        state: &LedgerState,
        expected_genesis_anchor: [u8; 32],
    ) -> Result<(), StorageError> {
        if state.height != 0 {
            return Err(StorageError::Db(format!(
                "invalid genesis state: expected height 0, got {}",
                state.height
            )));
        }
        if state.last_block_hash != expected_genesis_anchor {
            return Err(StorageError::Db(
                "corrupt genesis state: last_block_hash does not match genesis_anchor".into(),
            ));
        }
        if state.cumulative_work != 0 {
            return Err(StorageError::Db(
                "corrupt genesis state: cumulative_work must be 0".into(),
            ));
        }
        if state.last_timestamp != 0 {
            return Err(StorageError::Db(
                "corrupt genesis state: last_timestamp must be 0".into(),
            ));
        }
        if state.total_minted != 0 {
            return Err(StorageError::Db(
                "corrupt genesis state: total_minted must be 0".into(),
            ));
        }
        if !state.accounts.is_empty()
            || !state.capabilities.is_empty()
            || !state.pubkey_registry.is_empty()
            || !state.pending_unvaults.is_empty()
        {
            return Err(StorageError::Db(
                "corrupt genesis state: accounts, capabilities, pubkeys, and unvaults must be empty"
                    .into(),
            ));
        }
        let expected_root =
            LedgerState::zero_premine_genesis_with_anchor(expected_genesis_anchor).state_root();
        if state.state_root() != expected_root {
            return Err(StorageError::Db(
                "corrupt genesis state: state_root does not match zero-premine genesis".into(),
            ));
        }
        Ok(())
    }

    /// Validates that the loaded canonical `LedgerState` is internally consistent with
    /// persisted blocks, genesis anchor, state root, issuance schedule, tip timestamp,
    /// exact retained cumulative-work transitions, supply conservation, and undo continuity
    ///.
    pub fn verify_canonical_consistency(
        &self,
        state: &LedgerState,
        expected_genesis_anchor: [u8; 32],
    ) -> Result<(), StorageError> {
        if !state.is_supply_conserved() {
            return Err(StorageError::Db(
                "corrupt database: persisted ledger fails supply conservation".into(),
            ));
        }
        let expected_minted = expected_cumulative_minted(state.height);
        if state.total_minted != expected_minted {
            return Err(StorageError::Db(format!(
                "corrupt database: total_minted ({}) does not match issuance schedule ({expected_minted}) at height {}",
                state.total_minted, state.height
            )));
        }
        let read_txn = self.db.begin_read()?;
        let blocks_tbl = read_txn.open_table(BLOCKS_TABLE)?;
        let undo_tbl = read_txn.open_table(UNDO_TABLE)?;
        let opts = bincode_options(MAX_RECORD_BYTES);

        if state.height == 0 {
            Self::verify_genesis_state_invariants(state, expected_genesis_anchor)?;
            if !blocks_tbl.is_empty()? || !undo_tbl.is_empty()? {
                return Err(StorageError::Db(
                    "corrupt database: state height is 0 but canonical blocks or undo table is non-empty"
                        .into(),
                ));
            }
            return Ok(());
        }

        // Verify highest block key == state.height (no orphaned canonical blocks above tip).
        let highest_block_height = match blocks_tbl.last()? {
            Some((k, _)) => k.value(),
            None => {
                return Err(StorageError::Db(format!(
                    "corrupt database: state is at height {} but blocks table is empty",
                    state.height
                )));
            }
        };
        if highest_block_height != state.height {
            return Err(StorageError::Db(format!(
                "corrupt database: highest canonical block is #{highest_block_height} but state height is {}",
                state.height
            )));
        }

        // Verify tip block matches state hash, timestamp, and state_root.
        let tip_raw = blocks_tbl.get(state.height)?.ok_or_else(|| {
            StorageError::Db(format!(
                "corrupt database: missing tip block #{}",
                state.height
            ))
        })?;
        let tip_blk: Block = opts.deserialize(tip_raw.value())?;
        if tip_blk.pow_hash != state.last_block_hash {
            return Err(StorageError::Db(
                "corrupt database: tip block pow_hash does not match state.last_block_hash".into(),
            ));
        }
        if tip_blk.header.timestamp != state.last_timestamp {
            return Err(StorageError::Db(
                "corrupt database: tip block timestamp does not match state.last_timestamp".into(),
            ));
        }
        if tip_blk.header.state_root != state.state_root() {
            return Err(StorageError::Db(
                "corrupt database: tip block state_root does not match persisted ledger state_root"
                    .into(),
            ));
        }
        if state.cumulative_work == 0 {
            return Err(StorageError::Db(
                "corrupt database: cumulative_work is 0 at positive block height".into(),
            ));
        }

        // Verify Block #1 exists and anchors to genesis_anchor.
        let b1_raw = blocks_tbl.get(1)?.ok_or_else(|| {
            StorageError::Db("corrupt database: missing Block #1 at positive height".into())
        })?;
        let b1: Block = opts.deserialize(b1_raw.value())?;
        if b1.header.prev_hash != expected_genesis_anchor {
            return Err(StorageError::Db(
                "corrupt database: Block #1 prev_hash does not match persisted genesis_anchor"
                    .into(),
            ));
        }

        // Verify retained undo continuity and exact cumulative-work transitions over the active reorg window.
        let window_start = state
            .height
            .saturating_sub(MAX_REORG_DEPTH)
            .saturating_add(1);
        let mut expected_prev_work: Option<u128> = None;
        for h in window_start..=state.height {
            let u_raw = undo_tbl.get(h)?.ok_or_else(|| {
                StorageError::Db(format!(
                    "corrupt database: missing undo record #{h} within retained reorg window"
                ))
            })?;
            let undo: BlockUndo = opts.deserialize(u_raw.value())?;
            let b_raw = blocks_tbl.get(h)?.ok_or_else(|| {
                StorageError::Db(format!(
                    "corrupt database: missing canonical block #{h} within retained reorg window"
                ))
            })?;
            let blk: Block = opts.deserialize(b_raw.value())?;
            if undo.prev_height != h - 1 || undo.prev_last_block_hash != blk.header.prev_hash {
                return Err(StorageError::Db(format!(
                    "corrupt database: undo record #{h} parent linkage mismatch"
                )));
            }
            if undo.prev_total_minted != expected_cumulative_minted(h - 1) {
                return Err(StorageError::Db(format!(
                    "corrupt database: undo record #{h} prev_total_minted mismatch"
                )));
            }
            if h == 1 && undo.prev_cumulative_work != 0 {
                return Err(StorageError::Db(
                    "corrupt database: undo record #1 must have prev_cumulative_work == 0".into(),
                ));
            }
            if let Some(exp_w) = expected_prev_work {
                if undo.prev_cumulative_work != exp_w {
                    return Err(StorageError::Db(format!(
                        "corrupt database: undo record #{h} prev_cumulative_work ({}) does not match exact prior work ({exp_w})",
                        undo.prev_cumulative_work
                    )));
                }
            }
            let after_h = undo
                .prev_cumulative_work
                .saturating_add(block_work(&blk.header.target));
            if h == state.height && after_h != state.cumulative_work {
                return Err(StorageError::Db(format!(
                    "corrupt database: tip cumulative_work ({}) does not match undo + block_work ({after_h})",
                    state.cumulative_work
                )));
            }
            expected_prev_work = Some(after_h);
        }
        Ok(())
    }

    /// Reads an atomic, MVCC snapshot-consistent view for `/api/v1/genesis-proof` within one
    /// `redb::ReadTransaction`, eliminating height 0 -> 1 observation races.
    pub fn load_genesis_proof_snapshot(&self) -> Result<GenesisProofSnapshot, StorageError> {
        let read_txn = self.db.begin_read()?;
        let opts = bincode_options(MAX_RECORD_BYTES);
        let sm = read_txn.open_table(STATE_META_TABLE)?;
        let hdr_raw = sm.get(STATE_HEADER_KEY)?.ok_or_else(|| {
            StorageError::Db("missing state header while reading genesis proof snapshot".into())
        })?;
        let hdr: StateHeader = opts.deserialize(hdr_raw.value())?;

        let mut acct_sum: u128 = 0;
        for entry in read_txn.open_table(ACCOUNTS_TABLE)?.iter()? {
            let (_, v) = entry?;
            let acct: AccountState = opts.deserialize(v.value())?;
            acct_sum = acct_sum
                .checked_add(acct.balance as u128)
                .ok_or_else(|| StorageError::Db("account balance sum overflow".into()))?;
        }
        let mut uv_sum: u128 = 0;
        for entry in read_txn.open_table(UNVAULTS_TABLE)?.iter()? {
            let (_, v) = entry?;
            let uv: PendingUnvault = opts.deserialize(v.value())?;
            uv_sum = uv_sum
                .checked_add(uv.amount as u128)
                .ok_or_else(|| StorageError::Db("unvault balance sum overflow".into()))?;
        }
        let supply_conserved = acct_sum.checked_add(uv_sum) == Some(hdr.total_minted as u128);

        let blocks_tbl = read_txn.open_table(BLOCKS_TABLE)?;
        let block_1 = match blocks_tbl.get(1)? {
            Some(v) => Some(opts.deserialize::<Block>(v.value())?),
            None => None,
        };

        Ok(GenesisProofSnapshot {
            height: hdr.height,
            total_minted: hdr.total_minted,
            last_block_hash: hdr.last_block_hash,
            supply_conserved,
            block_1,
        })
    }

    pub fn load_genesis_anchor(&self) -> Result<Option<[u8; 32]>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        let res = match meta.get(GENESIS_ANCHOR_KEY)? {
            Some(v) => {
                let arr: [u8; 32] = v
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Db("corrupt genesis_anchor".into()))?;
                Ok(Some(arr))
            }
            None => Ok(None),
        };
        res
    }

    fn write_full_state_in_txn(
        write_txn: &redb::WriteTransaction,
        state: &LedgerState,
    ) -> Result<(), StorageError> {
        let opts = bincode_options(MAX_RECORD_BYTES);
        let hdr_bytes = opts.serialize(&StateHeader::from(state))?;
        {
            let mut sm = write_txn.open_table(STATE_META_TABLE)?;
            sm.insert(STATE_HEADER_KEY, hdr_bytes.as_slice())?;
        }
        {
            let mut tbl = write_txn.open_table(ACCOUNTS_TABLE)?;
            for k in collect_all_bytes_keys(&tbl)? {
                tbl.remove(k.as_slice())?;
            }
            for (addr, acct) in &state.accounts {
                let v = opts.serialize(acct)?;
                tbl.insert(addr.0.as_slice(), v.as_slice())?;
            }
        }
        {
            let mut tbl = write_txn.open_table(CAPABILITIES_TABLE)?;
            for k in collect_all_bytes_keys(&tbl)? {
                tbl.remove(k.as_slice())?;
            }
            for ((m, d), cap) in &state.capabilities {
                let k = cap_key(m, d);
                let v = opts.serialize(cap)?;
                tbl.insert(k.as_slice(), v.as_slice())?;
            }
        }
        {
            let mut tbl = write_txn.open_table(PUBKEYS_TABLE)?;
            for k in collect_all_bytes_keys(&tbl)? {
                tbl.remove(k.as_slice())?;
            }
            for (addr, pk) in &state.pubkey_registry {
                let v = opts.serialize(pk)?;
                tbl.insert(addr.0.as_slice(), v.as_slice())?;
            }
        }
        {
            let mut tbl = write_txn.open_table(UNVAULTS_TABLE)?;
            for k in collect_all_bytes_keys(&tbl)? {
                tbl.remove(k.as_slice())?;
            }
            for (id, uv) in &state.pending_unvaults {
                let v = opts.serialize(uv)?;
                tbl.insert(id.as_slice(), v.as_slice())?;
            }
        }
        Ok(())
    }

    pub fn save_state(&self, state: &LedgerState) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write()?;
        Self::write_full_state_in_txn(&write_txn, state)?;
        write_txn.commit()?;
        Ok(())
    }

    fn load_state_in_read_txn(
        read_txn: &redb::ReadTransaction,
    ) -> Result<Option<LedgerState>, StorageError> {
        let opts = bincode_options(MAX_RECORD_BYTES);
        let sm = read_txn.open_table(STATE_META_TABLE)?;
        let Some(hdr_raw) = sm.get(STATE_HEADER_KEY)? else {
            return Ok(None);
        };
        let hdr: StateHeader = opts.deserialize(hdr_raw.value())?;

        let mut accounts = BTreeMap::new();
        for entry in read_txn.open_table(ACCOUNTS_TABLE)?.iter()? {
            let (k, v) = entry?;
            let addr = decode_addr_key(k.value())?;
            let acct: AccountState = opts.deserialize(v.value())?;
            accounts.insert(addr, acct);
        }

        let mut capabilities = BTreeMap::new();
        for entry in read_txn.open_table(CAPABILITIES_TABLE)?.iter()? {
            let (k, v) = entry?;
            let key = decode_cap_key(k.value())?;
            let cap: SpendingCapability = opts.deserialize(v.value())?;
            capabilities.insert(key, cap);
        }

        let mut pubkey_registry = BTreeMap::new();
        for entry in read_txn.open_table(PUBKEYS_TABLE)?.iter()? {
            let (k, v) = entry?;
            let addr = decode_addr_key(k.value())?;
            let pk: PublicKeyEnvelope = opts.deserialize(v.value())?;
            pubkey_registry.insert(addr, pk);
        }

        let mut pending_unvaults = BTreeMap::new();
        for entry in read_txn.open_table(UNVAULTS_TABLE)?.iter()? {
            let (k, v) = entry?;
            let id = decode_id_key(k.value())?;
            let uv: PendingUnvault = opts.deserialize(v.value())?;
            pending_unvaults.insert(id, uv);
        }

        Ok(Some(LedgerState {
            height: hdr.height,
            last_block_hash: hdr.last_block_hash,
            last_timestamp: hdr.last_timestamp,
            cumulative_work: hdr.cumulative_work,
            accounts,
            capabilities,
            pubkey_registry,
            pending_unvaults,
            total_minted: hdr.total_minted,
        }))
    }

    pub fn load_state(&self) -> Result<Option<LedgerState>, StorageError> {
        let read_txn = self.db.begin_read()?;
        Self::load_state_in_read_txn(&read_txn)
    }

    /// Reconstructs the historical `LedgerState` at `height` within ONE MVCC `redb::ReadTransaction`,
    /// strictly validating every rollback step (height progression, block hash linkage, exact
    /// cumulative-work transitions via `saturating_add(block_work)`, supply/issuance invariants,
    /// complete height-0 genesis invariants, and target ancestor metadata/state_root) without
    /// bypassing validation on current-height requests.
    pub fn load_state_snapshot(&self, height: u64) -> Result<Option<LedgerState>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(mut state) = Self::load_state_in_read_txn(&read_txn)? else {
            return Ok(None);
        };
        if height > state.height {
            return Ok(None);
        }
        let steps_needed = state.height.saturating_sub(height);
        if steps_needed > MAX_REORG_DEPTH {
            return Ok(None);
        }
        let meta_tbl = read_txn.open_table(META_TABLE)?;
        let undo_tbl = read_txn.open_table(UNDO_TABLE)?;
        let blocks_tbl = read_txn.open_table(BLOCKS_TABLE)?;
        let opts = bincode_options(MAX_RECORD_BYTES);

        for _ in 0..steps_needed {
            let cur_h = state.height;
            let cur_work = state.cumulative_work;
            let Some(raw) = undo_tbl.get(cur_h)? else {
                return Err(StorageError::Db(format!(
                    "missing undo record #{cur_h} during historical snapshot reconstruction"
                )));
            };
            let undo: BlockUndo = opts.deserialize(raw.value())?;
            if undo.prev_height != cur_h - 1 {
                return Err(StorageError::Db(format!(
                    "corrupt undo #{cur_h}: expected prev_height {}, got {}",
                    cur_h - 1,
                    undo.prev_height
                )));
            }
            if cur_h == 1 && undo.prev_cumulative_work != 0 {
                return Err(StorageError::Db(
                    "corrupt undo #1: prev_cumulative_work must be 0".into(),
                ));
            }
            let cur_blk_raw = blocks_tbl.get(cur_h)?.ok_or_else(|| {
                StorageError::Db(format!("missing canonical block #{cur_h} during rollback"))
            })?;
            let cur_blk: Block = opts.deserialize(cur_blk_raw.value())?;
            let expected_cur_work = undo
                .prev_cumulative_work
                .saturating_add(block_work(&cur_blk.header.target));
            if expected_cur_work != cur_work {
                return Err(StorageError::Db(format!(
                    "corrupt undo #{cur_h}: prev_cumulative_work ({}) + block_work != current work ({cur_work})",
                    undo.prev_cumulative_work
                )));
            }
            if cur_blk.pow_hash != state.last_block_hash
                || cur_blk.header.prev_hash != undo.prev_last_block_hash
            {
                return Err(StorageError::Db(format!(
                    "corrupt undo #{cur_h}: block hash linkage mismatch"
                )));
            }
            state.revert_block(&undo);
            if state.height != cur_h - 1 {
                return Err(StorageError::Db(
                    "undo rollback did not decrement height".into(),
                ));
            }
        }

        if !state.is_supply_conserved()
            || state.total_minted != expected_cumulative_minted(state.height)
        {
            return Err(StorageError::Db(format!(
                "reconstructed historical state #{height} failed supply/issuance invariant"
            )));
        }
        if state.height == 0 {
            let expected_anchor: [u8; 32] = match meta_tbl.get(GENESIS_ANCHOR_KEY)? {
                Some(v) => v
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Db("corrupt genesis_anchor in meta table".into()))?,
                None => {
                    return Err(StorageError::Db(
                        "missing genesis_anchor metadata in meta table".into(),
                    ));
                }
            };
            Self::verify_genesis_state_invariants(&state, expected_anchor)?;
            if steps_needed == 0 && (!blocks_tbl.is_empty()? || !undo_tbl.is_empty()?) {
                return Err(StorageError::Db(
                    "corrupt height-0 snapshot: canonical blocks or undo table is non-empty".into(),
                ));
            }
        } else {
            if state.cumulative_work == 0 {
                return Err(StorageError::Db(format!(
                    "reconstructed historical state #{} has zero cumulative_work",
                    state.height
                )));
            }
            let target_blk_raw = blocks_tbl.get(state.height)?.ok_or_else(|| {
                StorageError::Db(format!(
                    "missing canonical ancestor block #{} during snapshot validation",
                    state.height
                ))
            })?;
            let target_blk: Block = opts.deserialize(target_blk_raw.value())?;
            if target_blk.pow_hash != state.last_block_hash
                || target_blk.header.timestamp != state.last_timestamp
                || target_blk.header.state_root != state.state_root()
            {
                return Err(StorageError::Db(format!(
                    "reconstructed historical state #{} does not match canonical block metadata/state_root",
                    state.height
                )));
            }
            if let Some(u_raw) = undo_tbl.get(state.height)? {
                let target_undo: BlockUndo = opts.deserialize(u_raw.value())?;
                let exp_work = target_undo
                    .prev_cumulative_work
                    .saturating_add(block_work(&target_blk.header.target));
                if exp_work != state.cumulative_work {
                    return Err(StorageError::Db(format!(
                        "reconstructed historical state #{} cumulative_work ({}) does not match undo + block_work ({exp_work})",
                        state.height, state.cumulative_work
                    )));
                }
            }
        }
        Ok(Some(state))
    }

    pub fn save_block(&self, block: &Block) -> Result<(), StorageError> {
        let bytes = bincode_options(MAX_RECORD_BYTES).serialize(block)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(BLOCKS_TABLE)?;
            table.insert(block.header.height, bytes.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn load_block(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(BLOCKS_TABLE)?;
        let res = match table.get(height)? {
            Some(v) => Ok(Some(
                bincode_options(MAX_RECORD_BYTES).deserialize(v.value())?,
            )),
            None => Ok(None),
        };
        res
    }

    fn prune_undo_table(
        undo_tbl: &mut redb::Table<u64, &[u8]>,
        tip_height: u64,
    ) -> Result<(), StorageError> {
        if let Some(prune_below) = tip_height.checked_sub(MAX_REORG_DEPTH) {
            for h in collect_u64_keys(undo_tbl, 1..=prune_below)? {
                undo_tbl.remove(h)?;
            }
        }
        Ok(())
    }

    /// Atomically commits a validated block using its precomputed `BlockUndo` in O(touched keys)
    /// time, with zero monolithic ledger serialization ceiling.
    pub fn commit_block_with_undo(
        &self,
        block: &Block,
        new_state: &LedgerState,
        undo: &BlockUndo,
    ) -> Result<(), StorageError> {
        if block.header.height != new_state.height || block.header.height == 0 {
            return Err(StorageError::Db(
                "block height does not match ledger state height".into(),
            ));
        }
        let opts = bincode_options(MAX_RECORD_BYTES);
        let block_bytes = opts.serialize(block)?;
        let undo_bytes = opts.serialize(undo)?;
        let hdr_bytes = opts.serialize(&StateHeader::from(new_state))?;

        let write_txn = self.db.begin_write()?;
        {
            let mut sm = write_txn.open_table(STATE_META_TABLE)?;
            if let Some(existing_raw) = sm.get(STATE_HEADER_KEY)? {
                let persisted: StateHeader = opts.deserialize(existing_raw.value())?;
                if block.header.height != persisted.height.saturating_add(1) {
                    return Err(StorageError::Db(format!(
                        "non-contiguous commit_block height: expected {}, got {}",
                        persisted.height.saturating_add(1),
                        block.header.height
                    )));
                }
                if block.header.prev_hash != persisted.last_block_hash {
                    return Err(StorageError::Db(
                        "commit_block prev_hash does not match persisted tip".into(),
                    ));
                }
            }
            sm.insert(STATE_HEADER_KEY, hdr_bytes.as_slice())?;

            let mut accts = write_txn.open_table(ACCOUNTS_TABLE)?;
            for (addr, _) in &undo.prev_accounts {
                match new_state.accounts.get(addr) {
                    Some(a) => {
                        let v = opts.serialize(a)?;
                        accts.insert(addr.0.as_slice(), v.as_slice())?;
                    }
                    None => {
                        accts.remove(addr.0.as_slice())?;
                    }
                }
            }

            let mut caps = write_txn.open_table(CAPABILITIES_TABLE)?;
            for (k, _) in &undo.prev_capabilities {
                let raw_k = cap_key(&k.0, &k.1);
                match new_state.capabilities.get(k) {
                    Some(c) => {
                        let v = opts.serialize(c)?;
                        caps.insert(raw_k.as_slice(), v.as_slice())?;
                    }
                    None => {
                        caps.remove(raw_k.as_slice())?;
                    }
                }
            }

            let mut pks = write_txn.open_table(PUBKEYS_TABLE)?;
            for (addr, _) in &undo.prev_pubkeys {
                match new_state.pubkey_registry.get(addr) {
                    Some(pk) => {
                        let v = opts.serialize(pk)?;
                        pks.insert(addr.0.as_slice(), v.as_slice())?;
                    }
                    None => {
                        pks.remove(addr.0.as_slice())?;
                    }
                }
            }

            let mut uvs = write_txn.open_table(UNVAULTS_TABLE)?;
            for (id, _) in &undo.prev_unvaults {
                match new_state.pending_unvaults.get(id) {
                    Some(u) => {
                        let v = opts.serialize(u)?;
                        uvs.insert(id.as_slice(), v.as_slice())?;
                    }
                    None => {
                        uvs.remove(id.as_slice())?;
                    }
                }
            }

            let mut blocks_table = write_txn.open_table(BLOCKS_TABLE)?;
            blocks_table.insert(block.header.height, block_bytes.as_slice())?;

            let mut undo_tbl = write_txn.open_table(UNDO_TABLE)?;
            undo_tbl.insert(new_state.height, undo_bytes.as_slice())?;
            Self::prune_undo_table(&mut undo_tbl, new_state.height)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Atomically commits a validated block, computing the exact diff & `BlockUndo` against
    /// the persisted keyed tables. Supports arbitrarily large ledger states (> 64 MiB).
    pub fn commit_block(&self, block: &Block, new_state: &LedgerState) -> Result<(), StorageError> {
        if block.header.height != new_state.height || block.header.height == 0 {
            return Err(StorageError::Db(
                "block height does not match ledger state height".into(),
            ));
        }
        let opts = bincode_options(MAX_RECORD_BYTES);
        let block_bytes = opts.serialize(block)?;
        let hdr_bytes = opts.serialize(&StateHeader::from(new_state))?;

        let write_txn = self.db.begin_write()?;
        {
            let mut sm = write_txn.open_table(STATE_META_TABLE)?;
            let prev_hdr = if let Some(existing_raw) = sm.get(STATE_HEADER_KEY)? {
                let persisted: StateHeader = opts.deserialize(existing_raw.value())?;
                if block.header.height != persisted.height.saturating_add(1) {
                    return Err(StorageError::Db(format!(
                        "non-contiguous commit_block height: expected {}, got {}",
                        persisted.height.saturating_add(1),
                        block.header.height
                    )));
                }
                if block.header.prev_hash != persisted.last_block_hash {
                    return Err(StorageError::Db(
                        "commit_block prev_hash does not match persisted tip".into(),
                    ));
                }
                persisted
            } else {
                StateHeader {
                    height: 0,
                    last_block_hash: block.header.prev_hash,
                    last_timestamp: 0,
                    cumulative_work: 0,
                    total_minted: 0,
                }
            };
            sm.insert(STATE_HEADER_KEY, hdr_bytes.as_slice())?;

            let mut undo = BlockUndo {
                prev_height: prev_hdr.height,
                prev_last_block_hash: prev_hdr.last_block_hash,
                prev_last_timestamp: prev_hdr.last_timestamp,
                prev_cumulative_work: prev_hdr.cumulative_work,
                prev_total_minted: prev_hdr.total_minted,
                prev_accounts: Vec::new(),
                prev_capabilities: Vec::new(),
                prev_pubkeys: Vec::new(),
                prev_unvaults: Vec::new(),
            };

            // Diff accounts
            {
                let mut accts = write_txn.open_table(ACCOUNTS_TABLE)?;
                let mut removed = Vec::new();
                for entry in accts.iter()? {
                    let (k, v) = entry?;
                    let addr = decode_addr_key(k.value())?;
                    if !new_state.accounts.contains_key(&addr) {
                        let old: AccountState = opts.deserialize(v.value())?;
                        removed.push((addr, old));
                    }
                }
                for (addr, old) in removed {
                    accts.remove(addr.0.as_slice())?;
                    undo.prev_accounts.push((addr, Some(old)));
                }
                for (addr, new_a) in &new_state.accounts {
                    let new_v = opts.serialize(new_a)?;
                    let prev_raw = accts.get(addr.0.as_slice())?.map(|g| g.value().to_vec());
                    if prev_raw.as_deref() != Some(new_v.as_slice()) {
                        let old = match prev_raw {
                            Some(b) => Some(opts.deserialize::<AccountState>(&b)?),
                            None => None,
                        };
                        accts.insert(addr.0.as_slice(), new_v.as_slice())?;
                        undo.prev_accounts.push((*addr, old));
                    }
                }
            }

            // Diff capabilities
            {
                let mut caps = write_txn.open_table(CAPABILITIES_TABLE)?;
                let mut removed = Vec::new();
                for entry in caps.iter()? {
                    let (k, v) = entry?;
                    let key = decode_cap_key(k.value())?;
                    if !new_state.capabilities.contains_key(&key) {
                        let old: SpendingCapability = opts.deserialize(v.value())?;
                        removed.push((key, old));
                    }
                }
                for (key, old) in removed {
                    let rk = cap_key(&key.0, &key.1);
                    caps.remove(rk.as_slice())?;
                    undo.prev_capabilities.push((key, Some(old)));
                }
                for (key, new_c) in &new_state.capabilities {
                    let rk = cap_key(&key.0, &key.1);
                    let new_v = opts.serialize(new_c)?;
                    let prev_raw = caps.get(rk.as_slice())?.map(|g| g.value().to_vec());
                    if prev_raw.as_deref() != Some(new_v.as_slice()) {
                        let old = match prev_raw {
                            Some(b) => Some(opts.deserialize::<SpendingCapability>(&b)?),
                            None => None,
                        };
                        caps.insert(rk.as_slice(), new_v.as_slice())?;
                        undo.prev_capabilities.push((*key, old));
                    }
                }
            }

            // Diff pubkeys
            {
                let mut pks = write_txn.open_table(PUBKEYS_TABLE)?;
                let mut existing_keys = HashSet::new();
                let mut removed = Vec::new();
                for entry in pks.iter()? {
                    let (k, v) = entry?;
                    let addr = decode_addr_key(k.value())?;
                    existing_keys.insert(addr);
                    if !new_state.pubkey_registry.contains_key(&addr) {
                        let old: PublicKeyEnvelope = opts.deserialize(v.value())?;
                        removed.push((addr, old));
                    }
                }
                for (addr, old) in removed {
                    pks.remove(addr.0.as_slice())?;
                    undo.prev_pubkeys.push((addr, Some(old)));
                }
                for (addr, new_pk) in &new_state.pubkey_registry {
                    if !existing_keys.contains(addr) {
                        let new_v = opts.serialize(new_pk)?;
                        pks.insert(addr.0.as_slice(), new_v.as_slice())?;
                        undo.prev_pubkeys.push((*addr, None));
                    }
                }
            }

            // Diff unvaults
            {
                let mut uvs = write_txn.open_table(UNVAULTS_TABLE)?;
                let mut removed = Vec::new();
                for entry in uvs.iter()? {
                    let (k, v) = entry?;
                    let id = decode_id_key(k.value())?;
                    if !new_state.pending_unvaults.contains_key(&id) {
                        let old: PendingUnvault = opts.deserialize(v.value())?;
                        removed.push((id, old));
                    }
                }
                for (id, old) in removed {
                    uvs.remove(id.as_slice())?;
                    undo.prev_unvaults.push((id, Some(old)));
                }
                for (id, new_u) in &new_state.pending_unvaults {
                    let new_v = opts.serialize(new_u)?;
                    let prev_raw = uvs.get(id.as_slice())?.map(|g| g.value().to_vec());
                    if prev_raw.as_deref() != Some(new_v.as_slice()) {
                        let old = match prev_raw {
                            Some(b) => Some(opts.deserialize::<PendingUnvault>(&b)?),
                            None => None,
                        };
                        uvs.insert(id.as_slice(), new_v.as_slice())?;
                        undo.prev_unvaults.push((*id, old));
                    }
                }
            }

            let mut blocks_table = write_txn.open_table(BLOCKS_TABLE)?;
            blocks_table.insert(block.header.height, block_bytes.as_slice())?;

            let undo_bytes = opts.serialize(&undo)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE)?;
            undo_tbl.insert(new_state.height, undo_bytes.as_slice())?;
            Self::prune_undo_table(&mut undo_tbl, new_state.height)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Reads contiguous blocks from `from_height`, stopping before exceeding `max_count` OR `max_bytes`.
    pub fn load_block_range_bounded(
        &self,
        from_height: u64,
        max_count: u32,
        max_bytes: usize,
    ) -> Result<Vec<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(BLOCKS_TABLE)?;
        let start = from_height.max(1);
        let mut out = Vec::new();
        let mut total_bytes: usize = 0;
        for offset in 0..max_count.min(500) {
            let h = start.saturating_add(offset as u64);
            match table.get(h)? {
                Some(v) => {
                    let raw = v.value();
                    if !out.is_empty() && total_bytes.saturating_add(raw.len()) > max_bytes {
                        break;
                    }
                    let blk: Block = bincode_options(MAX_RECORD_BYTES).deserialize(raw)?;
                    total_bytes = total_bytes.saturating_add(raw.len());
                    out.push(blk);
                }
                None => break,
            }
        }
        Ok(out)
    }

    pub fn load_block_range(
        &self,
        from_height: u64,
        limit: u32,
    ) -> Result<Vec<Block>, StorageError> {
        self.load_block_range_bounded(from_height, limit, 16 * 1024 * 1024)
    }

    /// Clears disk-backed fork staging tables.
    pub fn clear_fork_staging(&self) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut fs_tbl = write_txn.open_table(FORK_STAGING_TABLE)?;
            for k in collect_all_u64_keys(&fs_tbl)? {
                fs_tbl.remove(k)?;
            }
            let mut fu_tbl = write_txn.open_table(FORK_UNDO_TABLE)?;
            for k in collect_all_u64_keys(&fu_tbl)? {
                fu_tbl.remove(k)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Persists one validated fork block and its compact `BlockUndo` into disk-backed staging,
    /// enabling arbitrarily large forks (> 64 MiB) with O(1) RAM.
    pub fn stage_fork_block(&self, block: &Block, undo: &BlockUndo) -> Result<(), StorageError> {
        let opts = bincode_options(MAX_RECORD_BYTES);
        let b_bytes = opts.serialize(block)?;
        let u_bytes = opts.serialize(undo)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut fs_tbl = write_txn.open_table(FORK_STAGING_TABLE)?;
            fs_tbl.insert(block.header.height, b_bytes.as_slice())?;
            let mut fu_tbl = write_txn.open_table(FORK_UNDO_TABLE)?;
            fu_tbl.insert(block.header.height, u_bytes.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Loads block at `height` from `FORK_STAGING_TABLE` if `height > lca_h`, else from `BLOCKS_TABLE`.
    pub fn load_staged_or_canonical_block(
        &self,
        lca_h: u64,
        height: u64,
    ) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let opts = bincode_options(MAX_RECORD_BYTES);
        if height > lca_h {
            let tbl = read_txn.open_table(FORK_STAGING_TABLE)?;
            let res = match tbl.get(height)? {
                Some(v) => Ok(Some(opts.deserialize(v.value())?)),
                None => Ok(None),
            };
            return res;
        }
        let tbl = read_txn.open_table(BLOCKS_TABLE)?;
        let res = match tbl.get(height)? {
            Some(v) => Ok(Some(opts.deserialize(v.value())?)),
            None => Ok(None),
        };
        res
    }

    /// Atomically promotes a validated disk-staged fork (`lca_h + 1 ..= tip_h`) into the canonical
    /// chain, requiring a complete, valid `(Block, BlockUndo)` pair for every promoted height,
    /// verifying linkage at `lca_h`, predecessor timestamp/issuance/work monotonicity, and final
    /// tip state consistency, pruning orphaned blocks and stale undos, updating keyed state tables,
    /// and clearing staging.
    pub fn commit_staged_reorg(
        &self,
        lca_h: u64,
        tip_h: u64,
        new_state: &LedgerState,
    ) -> Result<(), StorageError> {
        if tip_h <= lca_h || tip_h != new_state.height {
            return Err(StorageError::Db(
                "invalid staged reorg height bounds".into(),
            ));
        }
        if !new_state.is_supply_conserved()
            || new_state.total_minted != expected_cumulative_minted(tip_h)
        {
            return Err(StorageError::Db(
                "refusing staged reorg: candidate state violates supply/issuance invariant".into(),
            ));
        }
        if new_state.cumulative_work == 0 {
            return Err(StorageError::Db(
                "refusing staged reorg: candidate state has zero cumulative_work at positive height"
                    .into(),
            ));
        }
        let start_h = lca_h.saturating_add(1);
        let opts = bincode_options(MAX_RECORD_BYTES);

        let write_txn = self.db.begin_write()?;
        {
            let meta = write_txn.open_table(META_TABLE)?;
            let mut blocks_table = write_txn.open_table(BLOCKS_TABLE)?;
            let mut fs_tbl = write_txn.open_table(FORK_STAGING_TABLE)?;
            let mut fu_tbl = write_txn.open_table(FORK_UNDO_TABLE)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE)?;

            // Verify anchor linkage, predecessor timestamp, and exact LCA cumulative work.
            let (mut expected_prev, mut expected_prev_ts, mut expected_prev_work): (
                [u8; 32],
                u64,
                Option<u128>,
            ) = if lca_h == 0 {
                let anchor = match meta.get(GENESIS_ANCHOR_KEY)? {
                    Some(v) => v.value().try_into().map_err(|_| {
                        StorageError::Db("corrupt genesis_anchor in meta table".into())
                    })?,
                    None => {
                        return Err(StorageError::Db(
                            "missing genesis_anchor metadata in meta table".into(),
                        ));
                    }
                };
                (anchor, 0, Some(0))
            } else {
                let lca_raw = blocks_table.get(lca_h)?.ok_or_else(|| {
                    StorageError::Db(format!("missing LCA block {lca_h} during staged reorg"))
                })?;
                let lca_blk: Block = opts.deserialize(lca_raw.value())?;
                let lca_work = match undo_tbl.get(lca_h)? {
                    Some(u_raw) => {
                        let lca_undo: BlockUndo = opts.deserialize(u_raw.value())?;
                        Some(
                            lca_undo
                                .prev_cumulative_work
                                .saturating_add(block_work(&lca_blk.header.target)),
                        )
                    }
                    None => None,
                };
                (lca_blk.pow_hash, lca_blk.header.timestamp, lca_work)
            };

            // Remove stale undos from start_h upward before inserting verified replacements.
            for h in collect_u64_keys(&undo_tbl, start_h..)? {
                undo_tbl.remove(h)?;
            }

            // Stream staged (block, undo) pairs one at a time, validating exact cumulative-work
            // transitions (`prev_cumulative_work.saturating_add(block_work(&target))`).
            let mut final_blk: Option<Block> = None;
            for h in start_h..=tip_h {
                let b_raw = fs_tbl
                    .get(h)?
                    .ok_or_else(|| StorageError::Db(format!("missing staged fork block #{h}")))?
                    .value()
                    .to_vec();
                let blk: Block = opts.deserialize(&b_raw)?;
                if blk.header.height != h || blk.header.prev_hash != expected_prev {
                    return Err(StorageError::Db(
                        "non-contiguous or broken hash chain in staged reorg".into(),
                    ));
                }

                let u_raw = fu_tbl
                    .get(h)?
                    .ok_or_else(|| StorageError::Db(format!("missing staged undo record #{h}")))?
                    .value()
                    .to_vec();
                let undo: BlockUndo = opts.deserialize(&u_raw)?;
                if undo.prev_height != h - 1 || undo.prev_last_block_hash != blk.header.prev_hash {
                    return Err(StorageError::Db(format!(
                        "staged undo record #{h} does not match block parent linkage"
                    )));
                }
                if undo.prev_last_timestamp != expected_prev_ts {
                    return Err(StorageError::Db(format!(
                        "staged undo record #{h} prev_last_timestamp ({}) does not match parent timestamp ({expected_prev_ts})",
                        undo.prev_last_timestamp
                    )));
                }
                let expected_prev_minted = expected_cumulative_minted(h - 1);
                if undo.prev_total_minted != expected_prev_minted {
                    return Err(StorageError::Db(format!(
                        "staged undo record #{h} prev_total_minted ({}) does not match issuance schedule ({expected_prev_minted})",
                        undo.prev_total_minted
                    )));
                }
                if h == 1 && undo.prev_cumulative_work != 0 {
                    return Err(StorageError::Db(
                        "staged undo record #1 must have prev_cumulative_work == 0".into(),
                    ));
                }
                if let Some(exp_w) = expected_prev_work {
                    if undo.prev_cumulative_work != exp_w {
                        return Err(StorageError::Db(format!(
                            "staged undo record #{h} prev_cumulative_work ({}) does not match exact expected work ({exp_w})",
                            undo.prev_cumulative_work
                        )));
                    }
                }
                expected_prev_work = Some(
                    undo.prev_cumulative_work
                        .saturating_add(block_work(&blk.header.target)),
                );

                expected_prev = blk.pow_hash;
                expected_prev_ts = blk.header.timestamp;
                blocks_table.insert(h, b_raw.as_slice())?;
                undo_tbl.insert(h, u_raw.as_slice())?;
                if h == tip_h {
                    final_blk = Some(blk);
                }
            }
            if expected_prev_work != Some(new_state.cumulative_work) {
                return Err(StorageError::Db(format!(
                    "staged reorg candidate cumulative_work ({}) does not match validated fork work ({:?})",
                    new_state.cumulative_work, expected_prev_work
                )));
            }

            let tip_blk = final_blk.ok_or_else(|| {
                StorageError::Db("missing final tip block in staged reorg".into())
            })?;
            if tip_blk.pow_hash != new_state.last_block_hash
                || tip_blk.header.timestamp != new_state.last_timestamp
                || tip_blk.header.state_root != new_state.state_root()
            {
                return Err(StorageError::Db(
                    "staged reorg tip block metadata does not match candidate LedgerState".into(),
                ));
            }

            // Prune orphaned canonical blocks above new tip.
            for h in collect_u64_keys(&blocks_table, (tip_h.saturating_add(1))..)? {
                blocks_table.remove(h)?;
            }

            // Enforce rolling undo retention boundary.
            Self::prune_undo_table(&mut undo_tbl, tip_h)?;

            // Clear staging tables.
            for k in collect_all_u64_keys(&fs_tbl)? {
                fs_tbl.remove(k)?;
            }
            for k in collect_all_u64_keys(&fu_tbl)? {
                fu_tbl.remove(k)?;
            }
        }
        Self::write_full_state_in_txn(&write_txn, new_state)?;
        write_txn.commit()?;
        Ok(())
    }
}

fn hex_bytes(b: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for byte in b {
        use std::fmt::Write;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_cryptography::AlgorithmId;
    use korsis_protocol::BlockHeader;

    fn dummy_block(
        height: u64,
        prev_hash: [u8; 32],
        pow_hash: [u8; 32],
        state_root: [u8; 32],
    ) -> Block {
        Block {
            header: BlockHeader {
                height,
                prev_hash,
                tx_root: [0u8; 32],
                witness_root: [0u8; 32],
                state_root,
                timestamp: 1_764_800_000 + height,
                target: [0x0Fu8; 32],
                nonce: 0,
                miner: Default::default(),
            },
            pow_hash,
            transactions: vec![],
        }
    }

    #[test]
    fn test_storage_atomic_save_bounded_range_and_staged_lca_reorg() {
        let dir =
            std::env::temp_dir().join(format!("korsis-redb-storage-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        let anchor = [0xAAu8; 32];
        assert_eq!(
            store.init_or_verify_chain_id(0x4B52_0001).unwrap(),
            0x4B52_0001
        );
        assert!(store.init_or_verify_chain_id(0x4B52_0000).is_err());
        assert_eq!(
            store.init_or_verify_genesis_anchor(Some(anchor)).unwrap(),
            anchor
        );
        assert!(store
            .init_or_verify_genesis_anchor(Some([0xBBu8; 32]))
            .is_err());

        let mut st = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&st).unwrap();
        store.verify_canonical_consistency(&st, anchor).unwrap();

        let blk_w = block_work(&[0x0Fu8; 32]);
        for h in 1..=5u64 {
            let prev = st.last_block_hash;
            let pow = [h as u8; 32];
            st.height = h;
            st.last_block_hash = pow;
            st.last_timestamp = 1_764_800_000 + h;
            st.cumulative_work = st.cumulative_work.saturating_add(blk_w);
            st.credit_coinbase(h, Address([h as u8; 32])).unwrap();
            let blk = dummy_block(h, prev, pow, st.state_root());
            store.commit_block(&blk, &st).unwrap();
        }
        store.verify_canonical_consistency(&st, anchor).unwrap();
        let snap_proof = store.load_genesis_proof_snapshot().unwrap();
        assert_eq!(snap_proof.height, 5);
        assert!(snap_proof.supply_conserved);
        assert!(snap_proof.block_1.is_some());

        assert!(store.load_block(5).unwrap().is_some());
        assert_eq!(
            store
                .load_block_range_bounded(1, 10, 1024 * 1024)
                .unwrap()
                .len(),
            5
        );
        let snap2 = store.load_state_snapshot(2).unwrap().unwrap();
        assert_eq!(snap2.height, 2);
        assert_eq!(snap2.accounts.len(), 2);
        let snap0 = store.load_state_snapshot(0).unwrap().unwrap();
        assert_eq!(snap0.height, 0);
        assert_eq!(snap0.last_block_hash, anchor);

        // Disk-staged partial LCA reorg anchored at height 2 -> replacing 3..=4 and pruning height 5.
        store.clear_fork_staging().unwrap();
        let mut s_fork = snap2;
        let u3 = BlockUndo {
            prev_height: 2,
            prev_last_block_hash: [2u8; 32],
            prev_last_timestamp: s_fork.last_timestamp,
            prev_cumulative_work: s_fork.cumulative_work,
            prev_total_minted: s_fork.total_minted,
            prev_accounts: vec![(Address([0x33u8; 32]), None)],
            prev_capabilities: vec![],
            prev_pubkeys: vec![],
            prev_unvaults: vec![],
        };
        s_fork.height = 3;
        s_fork.last_block_hash = [0x33u8; 32];
        s_fork.last_timestamp = 1_764_800_003;
        s_fork.cumulative_work = s_fork.cumulative_work.saturating_add(blk_w);
        s_fork.credit_coinbase(3, Address([0x33u8; 32])).unwrap();
        let b3 = dummy_block(3, [2u8; 32], [0x33u8; 32], s_fork.state_root());
        store.stage_fork_block(&b3, &u3).unwrap();

        let u4 = BlockUndo {
            prev_height: 3,
            prev_last_block_hash: [0x33u8; 32],
            prev_last_timestamp: s_fork.last_timestamp,
            prev_cumulative_work: s_fork.cumulative_work,
            prev_total_minted: s_fork.total_minted,
            prev_accounts: vec![(Address([0x44u8; 32]), None)],
            prev_capabilities: vec![],
            prev_pubkeys: vec![],
            prev_unvaults: vec![],
        };
        s_fork.height = 4;
        s_fork.last_block_hash = [0x44u8; 32];
        s_fork.last_timestamp = 1_764_800_004;
        s_fork.cumulative_work = s_fork.cumulative_work.saturating_add(blk_w);
        s_fork.credit_coinbase(4, Address([0x44u8; 32])).unwrap();
        let b4 = dummy_block(4, [0x33u8; 32], [0x44u8; 32], s_fork.state_root());
        store.stage_fork_block(&b4, &u4).unwrap();

        store.commit_staged_reorg(2, 4, &s_fork).unwrap();
        assert_eq!(store.load_block(4).unwrap().unwrap().pow_hash, [0x44u8; 32]);
        assert!(store.load_block(5).unwrap().is_none());
        let loaded = store.load_state().unwrap().unwrap();
        assert_eq!(loaded.height, 4);
        store.verify_canonical_consistency(&loaded, anchor).unwrap();
        assert_eq!(store.load_state_snapshot(2).unwrap().unwrap().height, 2);

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_staged_reorg_rejects_missing_undo_without_modifying_canonical() {
        let dir =
            std::env::temp_dir().join(format!("korsis-redb-case1-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        let anchor = [0u8; 32];
        store.init_or_verify_chain_id(0x4B52_0001).unwrap();
        store.init_or_verify_genesis_anchor(Some(anchor)).unwrap();

        let blk_w = block_work(&[0x0Fu8; 32]);
        let mut st = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&st).unwrap();
        st.height = 1;
        st.last_block_hash = [1u8; 32];
        st.last_timestamp = 1_764_800_001;
        st.cumulative_work = blk_w;
        st.credit_coinbase(1, Address([1u8; 32])).unwrap();
        store
            .commit_block(&dummy_block(1, anchor, [1u8; 32], st.state_root()), &st)
            .unwrap();

        // Stage block #2, then fault-inject by deleting its staged undo record.
        let mut s_fork = st.clone();
        let u2 = BlockUndo {
            prev_height: 1,
            prev_last_block_hash: [1u8; 32],
            prev_last_timestamp: st.last_timestamp,
            prev_cumulative_work: st.cumulative_work,
            prev_total_minted: st.total_minted,
            prev_accounts: vec![(Address([2u8; 32]), None)],
            prev_capabilities: vec![],
            prev_pubkeys: vec![],
            prev_unvaults: vec![],
        };
        s_fork.height = 2;
        s_fork.last_block_hash = [0x22u8; 32];
        s_fork.last_timestamp = 1_764_800_002;
        s_fork.cumulative_work = s_fork.cumulative_work.saturating_add(blk_w);
        s_fork.credit_coinbase(2, Address([2u8; 32])).unwrap();
        let b2 = dummy_block(2, [1u8; 32], [0x22u8; 32], s_fork.state_root());
        store.stage_fork_block(&b2, &u2).unwrap();
        {
            let w = store.db.begin_write().unwrap();
            w.open_table(FORK_UNDO_TABLE).unwrap().remove(2).unwrap();
            w.commit().unwrap();
        }
        assert!(store.commit_staged_reorg(1, 2, &s_fork).is_err());
        // Canonical chain must remain completely untouched at height 1.
        assert_eq!(store.load_state().unwrap().unwrap().height, 1);
        assert!(store.load_block(2).unwrap().is_none());

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_strict_mainnet_genesis_anchor_enforcement() {
        let dir =
            std::env::temp_dir().join(format!("korsis-redb-case2-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();

        // Missing or all-zero anchor rejected on strict mainnet initialization.
        assert!(store
            .init_or_verify_genesis_anchor_strict(None, true)
            .is_err());
        assert!(store
            .init_or_verify_genesis_anchor_strict(Some([0u8; 32]), true)
            .is_err());

        // Valid non-zero anchor succeeds and persists; restart without CLI flag reloads it.
        let anchor = [0x77u8; 32];
        assert_eq!(
            store
                .init_or_verify_genesis_anchor_strict(Some(anchor), true)
                .unwrap(),
            anchor
        );
        assert_eq!(
            store
                .init_or_verify_genesis_anchor_strict(None, true)
                .unwrap(),
            anchor
        );
        assert!(store
            .init_or_verify_genesis_anchor_strict(Some([0x88u8; 32]), true)
            .is_err());
        drop(store);
        let _ = fs::remove_dir_all(&dir);

        // Non-empty canonical store missing genesis_anchor fails closed.
        let dir2 =
            std::env::temp_dir().join(format!("korsis-redb-case3-nonempty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        let store2 = ChainStore::open(&dir2).unwrap();
        store2
            .save_block(&dummy_block(1, [0u8; 32], [1u8; 32], [0u8; 32]))
            .unwrap();
        assert!(store2
            .init_or_verify_genesis_anchor_strict(Some(anchor), true)
            .is_err());
        drop(store2);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn test_snapshot_consistency_and_staged_undo_validation() {
        let dir =
            std::env::temp_dir().join(format!("korsis-redb-case4-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        let anchor = [0x55u8; 32];
        store.init_or_verify_chain_id(0x4B52_0001).unwrap();
        store
            .init_or_verify_genesis_anchor_strict(Some(anchor), true)
            .unwrap();

        let blk_w = block_work(&[0x0Fu8; 32]);
        let mut st = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&st).unwrap();
        for h in 1..=2u64 {
            let prev = st.last_block_hash;
            st.height = h;
            st.last_block_hash = [h as u8; 32];
            st.last_timestamp = 1_764_800_000 + h;
            st.cumulative_work = st.cumulative_work.saturating_add(blk_w);
            st.credit_coinbase(h, Address([h as u8; 32])).unwrap();
            store
                .commit_block(&dummy_block(h, prev, [h as u8; 32], st.state_root()), &st)
                .unwrap();
        }
        store.verify_canonical_consistency(&st, anchor).unwrap();

        // Bad timestamp and zero cumulative_work rejected.
        let mut bad_ts = st.clone();
        bad_ts.last_timestamp += 99;
        assert!(store.verify_canonical_consistency(&bad_ts, anchor).is_err());
        let mut bad_work = st.clone();
        bad_work.cumulative_work = 0;
        assert!(store
            .verify_canonical_consistency(&bad_work, anchor)
            .is_err());

        // Incorrect positive persisted work rejected.
        let mut wrong_pos_work = st.clone();
        wrong_pos_work.cumulative_work = blk_w + 1;
        assert!(store
            .verify_canonical_consistency(&wrong_pos_work, anchor)
            .is_err());

        // Corrupt staged undo timestamp rejected without touching canonical chain.
        let mut s_fork = store.load_state_snapshot(1).unwrap().unwrap();
        let bad_u2 = BlockUndo {
            prev_height: 1,
            prev_last_block_hash: [1u8; 32],
            prev_last_timestamp: 999_999, // wrong parent timestamp
            prev_cumulative_work: s_fork.cumulative_work,
            prev_total_minted: s_fork.total_minted,
            prev_accounts: vec![(Address([0x22u8; 32]), None)],
            prev_capabilities: vec![],
            prev_pubkeys: vec![],
            prev_unvaults: vec![],
        };
        s_fork.height = 2;
        s_fork.last_block_hash = [0x22u8; 32];
        s_fork.last_timestamp = 1_764_800_002;
        s_fork.cumulative_work = s_fork.cumulative_work.saturating_add(blk_w);
        s_fork.credit_coinbase(2, Address([0x22u8; 32])).unwrap();
        let b2 = dummy_block(2, [1u8; 32], [0x22u8; 32], s_fork.state_root());
        store.clear_fork_staging().unwrap();
        store.stage_fork_block(&b2, &bad_u2).unwrap();
        assert!(store.commit_staged_reorg(1, 2, &s_fork).is_err());
        assert_eq!(store.load_block(2).unwrap().unwrap().pow_hash, [2u8; 32]);

        // Incorrect smaller staged undo prev_cumulative_work and wrong final candidate work rejected.
        let bad_work_u2 = BlockUndo {
            prev_height: 1,
            prev_last_block_hash: [1u8; 32],
            prev_last_timestamp: 1_764_800_001,
            prev_cumulative_work: blk_w - 1,
            prev_total_minted: expected_cumulative_minted(1),
            prev_accounts: vec![(Address([0x22u8; 32]), None)],
            prev_capabilities: vec![],
            prev_pubkeys: vec![],
            prev_unvaults: vec![],
        };
        store.clear_fork_staging().unwrap();
        store.stage_fork_block(&b2, &bad_work_u2).unwrap();
        assert!(store.commit_staged_reorg(1, 2, &s_fork).is_err());
        assert_eq!(store.load_block(2).unwrap().unwrap().pow_hash, [2u8; 32]);

        let ok_u2 = BlockUndo {
            prev_height: 1,
            prev_last_block_hash: [1u8; 32],
            prev_last_timestamp: 1_764_800_001,
            prev_cumulative_work: blk_w,
            prev_total_minted: expected_cumulative_minted(1),
            prev_accounts: vec![(Address([0x22u8; 32]), None)],
            prev_capabilities: vec![],
            prev_pubkeys: vec![],
            prev_unvaults: vec![],
        };
        store.clear_fork_staging().unwrap();
        store.stage_fork_block(&b2, &ok_u2).unwrap();
        let mut wrong_final_work = s_fork.clone();
        wrong_final_work.cumulative_work = wrong_final_work.cumulative_work.saturating_add(7);
        assert!(store.commit_staged_reorg(1, 2, &wrong_final_work).is_err());
        assert_eq!(store.load_block(2).unwrap().unwrap().pow_hash, [2u8; 32]);

        // Incorrect smaller predecessor work in canonical undo rejected by load_state_snapshot.
        {
            let corrupt_undo = BlockUndo {
                prev_height: 1,
                prev_last_block_hash: [1u8; 32],
                prev_last_timestamp: 1_764_800_001,
                prev_cumulative_work: blk_w - 1,
                prev_total_minted: expected_cumulative_minted(1),
                prev_accounts: vec![(Address([2u8; 32]), None)],
                prev_capabilities: vec![],
                prev_pubkeys: vec![],
                prev_unvaults: vec![],
            };
            let raw = bincode_options(MAX_RECORD_BYTES)
                .serialize(&corrupt_undo)
                .unwrap();
            let w = store.db.begin_write().unwrap();
            w.open_table(UNDO_TABLE)
                .unwrap()
                .insert(2, raw.as_slice())
                .unwrap();
            w.commit().unwrap();
        }
        assert!(store.load_state_snapshot(1).is_err());
        assert!(store.verify_canonical_consistency(&st, anchor).is_err());

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_genesis_invariants_and_current_height_snapshot_validation() {
        let dir =
            std::env::temp_dir().join(format!("korsis-redb-case5-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        let anchor = [0x66u8; 32];
        store.init_or_verify_chain_id(0x4B52_0001).unwrap();
        store
            .init_or_verify_genesis_anchor_strict(Some(anchor), true)
            .unwrap();

        let genesis = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&genesis).unwrap();
        assert_eq!(store.load_state_snapshot(0).unwrap().unwrap().height, 0);

        // Verify every individual genesis invariant failure.
        let mut bad_anchor = genesis.clone();
        bad_anchor.last_block_hash = [0x77u8; 32];
        assert!(ChainStore::verify_genesis_state_invariants(&bad_anchor, anchor).is_err());

        let mut bad_work = genesis.clone();
        bad_work.cumulative_work = 1;
        assert!(ChainStore::verify_genesis_state_invariants(&bad_work, anchor).is_err());

        let mut bad_ts = genesis.clone();
        bad_ts.last_timestamp = 1;
        assert!(ChainStore::verify_genesis_state_invariants(&bad_ts, anchor).is_err());

        let mut bad_minted = genesis.clone();
        bad_minted.total_minted = 1;
        assert!(ChainStore::verify_genesis_state_invariants(&bad_minted, anchor).is_err());

        let mut bad_acct = genesis.clone();
        bad_acct.accounts.insert(
            Address([1u8; 32]),
            AccountState {
                balance: 0,
                nonce: 1,
            },
        );
        assert!(ChainStore::verify_genesis_state_invariants(&bad_acct, anchor).is_err());

        let mut bad_cap = genesis.clone();
        bad_cap.capabilities.insert(
            (Address([1u8; 32]), Address([2u8; 32])),
            SpendingCapability {
                delegate_addr: Address([2u8; 32]),
                master_addr: Address([1u8; 32]),
                max_per_tx: 10,
                max_per_epoch: 10,
                epoch_blocks: 10,
                expiry_height: 100,
                allowed_recipients: None,
                spent_this_epoch: 0,
                last_epoch: 0,
                revoked: false,
            },
        );
        assert!(ChainStore::verify_genesis_state_invariants(&bad_cap, anchor).is_err());

        let mut bad_pk = genesis.clone();
        bad_pk.pubkey_registry.insert(
            Address([1u8; 32]),
            PublicKeyEnvelope {
                algorithm: AlgorithmId::MlDsa65,
                bytes: vec![1u8; 4],
            },
        );
        assert!(ChainStore::verify_genesis_state_invariants(&bad_pk, anchor).is_err());

        let mut bad_uv = genesis.clone();
        bad_uv.pending_unvaults.insert(
            [9u8; 32],
            PendingUnvault {
                unvault_id: [9u8; 32],
                owner: Address([1u8; 32]),
                destination: Address([2u8; 32]),
                recovery_addr: Address([3u8; 32]),
                amount: 0,
                unlock_height: 10,
            },
        );
        assert!(ChainStore::verify_genesis_state_invariants(&bad_uv, anchor).is_err());

        // Current-height snapshot must NOT bypass validation when height-0 metadata is corrupt.
        store.save_state(&bad_work).unwrap();
        assert!(store.load_state_snapshot(0).is_err());

        // Saturation boundary test (`u128::MAX` work) + valid rollback to height 0.
        store.save_state(&genesis).unwrap();
        let sat_target = [0u8; 32];
        let mut st = genesis;
        st.height = 1;
        st.last_block_hash = [1u8; 32];
        st.last_timestamp = 1_764_800_001;
        st.cumulative_work = u128::MAX;
        st.credit_coinbase(1, Address([1u8; 32])).unwrap();
        let mut sat_blk = dummy_block(1, anchor, [1u8; 32], st.state_root());
        sat_blk.header.target = sat_target;
        store.commit_block(&sat_blk, &st).unwrap();
        store.verify_canonical_consistency(&st, anchor).unwrap();

        st.height = 2;
        st.last_block_hash = [2u8; 32];
        st.last_timestamp = 1_764_800_002;
        st.cumulative_work = st.cumulative_work.saturating_add(block_work(&sat_target));
        st.credit_coinbase(2, Address([2u8; 32])).unwrap();
        let mut sat_blk2 = dummy_block(2, [1u8; 32], [2u8; 32], st.state_root());
        sat_blk2.header.target = sat_target;
        store.commit_block(&sat_blk2, &st).unwrap();
        store.verify_canonical_consistency(&st, anchor).unwrap();
        assert_eq!(store.load_state_snapshot(0).unwrap().unwrap().height, 0);

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_and_inconsistent_databases_fail_closed_nondestructively() {
        let dir =
            std::env::temp_dir().join(format!("korsis-redb-case6-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();

        // Simulate a legacy v1 database: valid chain_id + monolithic LEGACY_STATE_TABLE + Block #1.
        let legacy_payload = b"legacy-v1-serialized-state";
        let b1 = dummy_block(1, [0u8; 32], [1u8; 32], [0u8; 32]);
        store.save_block(&b1).unwrap();
        {
            let w = store.db.begin_write().unwrap();
            w.open_table(META_TABLE)
                .unwrap()
                .insert(CHAIN_ID_KEY, 0x4B52_0001u64.to_le_bytes().as_slice())
                .unwrap();
            w.open_table(LEGACY_STATE_TABLE)
                .unwrap()
                .insert("canonical", legacy_payload.as_slice())
                .unwrap();
            w.commit().unwrap();
        }
        // Must fail closed without modifying legacy state or blocks.
        assert!(store.init_or_verify_chain_id(0x4B52_0001).is_err());
        assert!(!store.is_canonical_store_empty().unwrap());
        {
            let r = store.db.begin_read().unwrap();
            let raw = r
                .open_table(LEGACY_STATE_TABLE)
                .unwrap()
                .get("canonical")
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            assert_eq!(raw, legacy_payload);
            assert!(r
                .open_table(BLOCKS_TABLE)
                .unwrap()
                .get(1)
                .unwrap()
                .is_some());
        }
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_nonempty_any_persistent_table_missing_metadata_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("korsis-redb-case7-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        // Populate ONLY PUBKEYS_TABLE without chain_id or schema_version.
        {
            let w = store.db.begin_write().unwrap();
            w.open_table(PUBKEYS_TABLE)
                .unwrap()
                .insert([9u8; 32].as_slice(), b"pk".as_slice())
                .unwrap();
            w.commit().unwrap();
        }
        assert!(!store.is_canonical_store_empty().unwrap());
        assert!(store.init_or_verify_chain_id(0x4B52_0001).is_err());
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_storage_persists_state_exceeding_64_mib_aggregate() {
        let dir = std::env::temp_dir().join(format!("korsis-redb-h1-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        store.init_or_verify_chain_id(0x4B52_0001).unwrap();

        let mut st = LedgerState::zero_premine_genesis();
        let dummy_pk = PublicKeyEnvelope {
            algorithm: AlgorithmId::MlDsa65,
            bytes: vec![0x5Au8; 1_952],
        };
        for i in 0..33_500u32 {
            let mut raw = [0u8; 32];
            raw[..4].copy_from_slice(&i.to_le_bytes());
            let addr = Address(raw);
            st.accounts.insert(
                addr,
                AccountState {
                    balance: 1_000,
                    nonce: 1,
                },
            );
            st.pubkey_registry.insert(addr, dummy_pk.clone());
        }
        let agg_size = bincode_options(u64::MAX).serialized_size(&st).unwrap();
        assert!(
            agg_size > MAX_RECORD_BYTES,
            "expected > 64 MiB aggregate state, got {agg_size}"
        );

        store.save_state(&st).unwrap();
        let loaded = store.load_state().unwrap().unwrap();
        assert_eq!(loaded.accounts.len(), 33_500);
        assert_eq!(loaded.pubkey_registry.len(), 33_500);
        assert_eq!(loaded.state_root(), st.state_root());

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_load_state_snapshot_rejects_missing_malformed_or_conflicting_genesis_anchor() {
        let dir =
            std::env::temp_dir().join(format!("korsis-redb-case8-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ChainStore::open(&dir).unwrap();
        let anchor = [0x42u8; 32];
        store.init_or_verify_chain_id(0x4B52_0001).unwrap();
        store
            .init_or_verify_genesis_anchor_strict(Some(anchor), true)
            .unwrap();

        let mut st = LedgerState::zero_premine_genesis_with_anchor(anchor);
        store.save_state(&st).unwrap();
        let blk_w = block_work(&[0x0Fu8; 32]);
        st.height = 1;
        st.last_block_hash = [1u8; 32];
        st.last_timestamp = 1_764_800_001;
        st.cumulative_work = blk_w;
        st.credit_coinbase(1, Address([1u8; 32])).unwrap();
        let b1 = dummy_block(1, anchor, [1u8; 32], st.state_root());
        store.commit_block(&b1, &st).unwrap();

        // Baseline: valid anchor passes rollback to height 0.
        assert_eq!(store.load_state_snapshot(0).unwrap().unwrap().height, 0);

        // 1. Missing genesis_anchor metadata -> must fail closed without modifying canonical data.
        {
            let w = store.db.begin_write().unwrap();
            w.open_table(META_TABLE)
                .unwrap()
                .remove(GENESIS_ANCHOR_KEY)
                .unwrap();
            w.commit().unwrap();
        }
        assert!(store.load_state_snapshot(0).is_err());
        assert_eq!(store.load_state().unwrap().unwrap().height, 1);
        assert_eq!(store.load_block(1).unwrap().unwrap().pow_hash, [1u8; 32]);

        // 2. Malformed (wrong-length) genesis_anchor metadata -> must fail closed.
        {
            let w = store.db.begin_write().unwrap();
            w.open_table(META_TABLE)
                .unwrap()
                .insert(GENESIS_ANCHOR_KEY, [0x42u8; 16].as_slice())
                .unwrap();
            w.commit().unwrap();
        }
        assert!(store.load_state_snapshot(0).is_err());
        assert_eq!(store.load_state().unwrap().unwrap().height, 1);

        // 3. Conflicting 32-byte genesis_anchor metadata -> must fail closed.
        {
            let w = store.db.begin_write().unwrap();
            w.open_table(META_TABLE)
                .unwrap()
                .insert(GENESIS_ANCHOR_KEY, [0x99u8; 32].as_slice())
                .unwrap();
            w.commit().unwrap();
        }
        assert!(store.load_state_snapshot(0).is_err());
        assert_eq!(store.load_state().unwrap().unwrap().height, 1);

        // 4. Direct height-0 snapshot with missing genesis_anchor -> must also fail closed.
        let genesis = LedgerState::zero_premine_genesis_with_anchor(anchor);
        let dir2 =
            std::env::temp_dir().join(format!("korsis-redb-case9-h0-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        let store2 = ChainStore::open(&dir2).unwrap();
        store2.save_state(&genesis).unwrap();
        assert!(store2.load_state_snapshot(0).is_err());
        assert_eq!(store2.load_state().unwrap().unwrap().height, 0);

        drop(store2);
        let _ = fs::remove_dir_all(&dir2);
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}
