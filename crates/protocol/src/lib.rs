use bincode::Options;
use korsis_cryptography::{verify_signature, Address, PublicKeyEnvelope, SignatureEnvelope};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use thiserror::Error;

pub const CHAIN_ID_MAINNET: u64 = 0x4B52_0000;
pub const CHAIN_ID_DEVNET: u64 = 0x4B52_0001;

pub const BASE_UNIT_QUANTA: u64 = 100_000_000;
pub const INITIAL_BLOCK_REWARD: u64 = 5 * BASE_UNIT_QUANTA;
pub const HALVING_INTERVAL: u64 = 2_100_000;
pub const MAX_SUPPLY_QUANTA: u64 = 21_000_000 * BASE_UNIT_QUANTA;

pub const MAX_MEMPOOL_SIZE: usize = 2_000;
pub const MAX_MEMPOOL_TXS_PER_SENDER: usize = 16;
pub const MIN_TX_FEE_QUANTA: u64 = 1_000;
pub const MIN_FEE_PER_BYTE: u64 = 1;
pub const MAX_ESCROW_FEE_QUANTA: u64 = 10 * MIN_TX_FEE_QUANTA;
pub const MAX_DELEGATE_FEE_QUANTA: u64 = 10 * MIN_TX_FEE_QUANTA;

pub const MAX_TXS_PER_BLOCK: usize = 500;
pub const MAX_TX_BYTES: usize = 16_384;
pub const MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ALLOWED_RECIPIENTS: usize = 64;
pub const MAX_CAPABILITIES_PER_ACCOUNT: usize = 32;
pub const MAX_PENDING_UNVAULTS_PER_ACCOUNT: usize = 16;
pub const MAX_FUTURE_DRIFT_SECS: u64 = 600;
pub const MTP_WINDOW: usize = 11;
pub const MIN_UNVAULT_AMOUNT: u64 = 10_000_000; // 0.1 KRSS
pub const MIN_UNVAULT_DELAY_BLOCKS: u64 = 1;
pub const MAX_UNVAULT_DELAY_BLOCKS: u64 = 43_200; // ~30 days at 60s blocks

const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;
const WITNESS_LEAF_PREFIX: u8 = 0x02;

/// Canonical deterministic bincode configuration shared across consensus, storage, P2P, and fuzzing.
pub fn bincode_options(limit: u64) -> impl Options + Copy {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_little_endian()
        .reject_trailing_bytes()
        .with_limit(limit)
}

struct HashWriter<'a>(&'a mut Sha3_256);

impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn median_time_past(recent_timestamps: &[u64]) -> u64 {
    if recent_timestamps.is_empty() {
        return 0;
    }
    let mut sorted = recent_timestamps.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

pub fn block_reward(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    let era = (height - 1) / HALVING_INTERVAL;
    if era >= 64 {
        0
    } else {
        INITIAL_BLOCK_REWARD >> era
    }
}

/// Exact O(29) integer cumulative coinbase subsidy minted across blocks `1..=height`.
pub fn expected_cumulative_minted(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    let mut remaining = height;
    let mut total: u64 = 0;
    for era in 0u64..64 {
        let reward = INITIAL_BLOCK_REWARD >> era;
        if reward == 0 || remaining == 0 {
            break;
        }
        let blocks_in_era = remaining.min(HALVING_INTERVAL);
        total = total.saturating_add(blocks_in_era.saturating_mul(reward));
        remaining -= blocks_in_era;
    }
    total.min(MAX_SUPPLY_QUANTA)
}

/// Canonical panic-free PoW work metric proportional to `2^128 / top_128_bits(target)`,
/// shared across consensus, PoW mining, storage validation, and `--verify-db`.
pub fn block_work(target: &[u8; 32]) -> u128 {
    let top = u128::from_be_bytes(std::array::from_fn(|i| target[i]));
    if top == 0 {
        return u128::MAX;
    }
    (u128::MAX / top).max(1)
}

fn merkle_root_from_hashes(hashes: &[[u8; 32]]) -> [u8; 32] {
    if hashes.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = hashes
        .iter()
        .map(|h| {
            let mut hasher = Sha3_256::new();
            hasher.update([MERKLE_LEAF_PREFIX]);
            hasher.update(h);
            hasher.finalize().into()
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut hasher = Sha3_256::new();
            hasher.update([MERKLE_NODE_PREFIX]);
            hasher.update(left);
            hasher.update(right);
            next.push(hasher.finalize().into());
        }
        level = next;
    }
    level[0]
}

/// Domain-separated binary Merkle tree root over transaction payload hashes.
pub fn compute_tx_root(txs: &[SignedTransaction]) -> [u8; 32] {
    let hashes: Vec<[u8; 32]> = txs.iter().map(|tx| tx.payload.signing_hash()).collect();
    merkle_root_from_hashes(&hashes)
}

/// Domain-separated binary Merkle tree root over transaction witnesses, committing to
/// optional public key presence, algorithm ID, and length-prefixed public key & signature bytes.
pub fn compute_witness_root(txs: &[SignedTransaction]) -> [u8; 32] {
    let witness_hashes: Vec<[u8; 32]> = txs
        .iter()
        .map(|tx| {
            let mut h = Sha3_256::new();
            h.update([WITNESS_LEAF_PREFIX]);
            match &tx.witness.public_key {
                None => h.update([0x00]),
                Some(pk) => {
                    h.update([0x01, pk.algorithm.to_u8()]);
                    let pk_len = u32::try_from(pk.bytes.len()).unwrap_or(u32::MAX);
                    h.update(pk_len.to_le_bytes());
                    h.update(&pk.bytes);
                }
            }
            h.update([tx.witness.signature.algorithm.to_u8()]);
            let sig_len = u32::try_from(tx.witness.signature.bytes.len()).unwrap_or(u32::MAX);
            h.update(sig_len.to_le_bytes());
            h.update(&tx.witness.signature.bytes);
            h.finalize().into()
        })
        .collect();
    merkle_root_from_hashes(&witness_hashes)
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("wrong chain id")]
    InvalidChainId,
    #[error("sender public key does not match signer address")]
    AddressMismatch,
    #[error("public key omitted for an unregistered address")]
    MissingPublicKey,
    #[error("invalid post-quantum signature")]
    InvalidSignature,
    #[error("invalid nonce: expected {expected}, got {got}")]
    InvalidNonce { expected: u64, got: u64 },
    #[error("insufficient balance")]
    InsufficientBalance,
    #[error("arithmetic overflow")]
    Overflow,
    #[error("transfer amount must be > 0")]
    ZeroAmount,
    #[error("capability violation: {0}")]
    CapabilityViolation(&'static str),
    #[error("vault violation: {0}")]
    VaultViolation(&'static str),
    #[error("hard cap exceeded")]
    HardCapExceeded,
    #[error("mempool error: {0}")]
    MempoolRejected(&'static str),
    #[error("transaction exceeds maximum allowed byte size")]
    TxTooLarge,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendingCapability {
    pub delegate_addr: Address,
    pub master_addr: Address,
    pub max_per_tx: u64,
    pub max_per_epoch: u64,
    pub epoch_blocks: u64,
    pub expiry_height: u64,
    pub allowed_recipients: Option<Vec<Address>>,
    pub spent_this_epoch: u64,
    pub last_epoch: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingUnvault {
    pub unvault_id: [u8; 32],
    pub owner: Address,
    pub destination: Address,
    pub recovery_addr: Address,
    pub amount: u64,
    pub unlock_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TxKind {
    Transfer {
        recipient: Address,
        amount: u64,
    },
    CreateCapability {
        delegate_addr: Address,
        max_per_tx: u64,
        max_per_epoch: u64,
        epoch_blocks: u64,
        expiry_height: u64,
        allowed_recipients: Option<Vec<Address>>,
    },
    RevokeCapability {
        delegate_addr: Address,
    },
    DelegateSpend {
        master_addr: Address,
        recipient: Address,
        amount: u64,
    },
    StartUnvault {
        destination: Address,
        recovery_addr: Address,
        amount: u64,
        delay_blocks: u64,
    },
    FinalizeUnvault {
        unvault_id: [u8; 32],
    },
    ClawbackUnvault {
        unvault_id: [u8; 32],
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionPayload {
    pub chain_id: u64,
    pub signer: Address,
    pub fee: u64,
    pub nonce: u64,
    pub kind: TxKind,
}

impl TransactionPayload {
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        let mut w = HashWriter(&mut h);
        let _ = bincode_options(u64::MAX).serialize_into(&mut w, self);
        h.finalize().into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Witness {
    /// May be `None` once the signer's public key has been cached in `LedgerState.pubkey_registry`,
    /// cutting ML-DSA-65 transaction size by ~1,952 bytes (~37%).
    pub public_key: Option<PublicKeyEnvelope>,
    pub signature: SignatureEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTransaction {
    pub payload: TransactionPayload,
    pub witness: Witness,
}

impl SignedTransaction {
    pub fn encoded_size(&self) -> usize {
        bincode_options(u64::MAX)
            .serialized_size(self)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(usize::MAX)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub tx_root: [u8; 32],
    pub witness_root: [u8; 32],
    pub state_root: [u8; 32],
    pub timestamp: u64,
    pub target: [u8; 32],
    pub nonce: u64,
    pub miner: Address,
}

impl BlockHeader {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        bincode_options(u64::MAX)
            .serialize(self)
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub pow_hash: [u8; 32],
    pub transactions: Vec<SignedTransaction>,
}

impl Block {
    pub fn encoded_size(&self) -> usize {
        bincode_options(u64::MAX)
            .serialized_size(self)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(usize::MAX)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountState {
    pub balance: u64,
    pub nonce: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LedgerState {
    pub height: u64,
    pub last_block_hash: [u8; 32],
    pub last_timestamp: u64,
    pub cumulative_work: u128,
    pub accounts: BTreeMap<Address, AccountState>,
    pub capabilities: BTreeMap<(Address, Address), SpendingCapability>,
    pub pubkey_registry: BTreeMap<Address, PublicKeyEnvelope>,
    pub pending_unvaults: BTreeMap<[u8; 32], PendingUnvault>,
    pub total_minted: u64,
}

/// Lightweight copy-on-write transaction overlay for atomic execution and zero-clone mempool validation.
struct TxOverlay<'a> {
    base: &'a LedgerState,
    accounts: BTreeMap<Address, AccountState>,
    capabilities: BTreeMap<(Address, Address), Option<SpendingCapability>>,
    pubkey_registry: BTreeMap<Address, PublicKeyEnvelope>,
    pending_unvaults: BTreeMap<[u8; 32], Option<PendingUnvault>>,
}

impl<'a> TxOverlay<'a> {
    fn new(base: &'a LedgerState) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            capabilities: BTreeMap::new(),
            pubkey_registry: BTreeMap::new(),
            pending_unvaults: BTreeMap::new(),
        }
    }

    fn get_account(&self, addr: &Address) -> AccountState {
        if let Some(a) = self.accounts.get(addr) {
            return a.clone();
        }
        self.base.accounts.get(addr).cloned().unwrap_or_default()
    }

    fn set_account(&mut self, addr: Address, acct: AccountState) {
        self.accounts.insert(addr, acct);
    }

    fn get_capability(&self, key: &(Address, Address)) -> Option<SpendingCapability> {
        if let Some(entry) = self.capabilities.get(key) {
            return entry.clone();
        }
        self.base.capabilities.get(key).cloned()
    }

    fn set_capability(&mut self, key: (Address, Address), cap: Option<SpendingCapability>) {
        self.capabilities.insert(key, cap);
    }

    fn count_capabilities_for(&self, master: &Address) -> usize {
        let mut count = self
            .base
            .capabilities
            .iter()
            .filter(|((m, _), _)| m == master)
            .filter(|(k, _)| !self.capabilities.contains_key(*k))
            .count();
        count += self
            .capabilities
            .iter()
            .filter(|((m, _), v)| m == master && v.is_some())
            .count();
        count
    }

    fn get_pubkey(&self, addr: &Address) -> Option<PublicKeyEnvelope> {
        if let Some(pk) = self.pubkey_registry.get(addr) {
            return Some(pk.clone());
        }
        self.base.pubkey_registry.get(addr).cloned()
    }

    fn cache_pubkey(&mut self, addr: Address, pk: PublicKeyEnvelope) {
        if !self.base.pubkey_registry.contains_key(&addr)
            && !self.pubkey_registry.contains_key(&addr)
        {
            self.pubkey_registry.insert(addr, pk);
        }
    }

    fn get_unvault(&self, id: &[u8; 32]) -> Option<PendingUnvault> {
        if let Some(entry) = self.pending_unvaults.get(id) {
            return entry.clone();
        }
        self.base.pending_unvaults.get(id).cloned()
    }

    fn set_unvault(&mut self, id: [u8; 32], uv: Option<PendingUnvault>) {
        self.pending_unvaults.insert(id, uv);
    }

    fn count_unvaults_for(&self, owner: &Address) -> usize {
        let mut count = self
            .base
            .pending_unvaults
            .iter()
            .filter(|(id, uv)| uv.owner == *owner && !self.pending_unvaults.contains_key(*id))
            .count();
        count += self
            .pending_unvaults
            .values()
            .filter(|v| v.as_ref().is_some_and(|uv| uv.owner == *owner))
            .count();
        count
    }

    fn apply_tx_staged(
        &mut self,
        tx: &SignedTransaction,
        expected_chain_id: u64,
        miner: Option<Address>,
        exec_height: u64,
    ) -> Result<(), ProtocolError> {
        let tx_size = tx.encoded_size();
        if tx_size > MAX_TX_BYTES {
            return Err(ProtocolError::TxTooLarge);
        }
        if tx.payload.fee < MIN_TX_FEE_QUANTA {
            return Err(ProtocolError::MempoolRejected(
                "fee below minimum protocol fee",
            ));
        }
        if tx.payload.chain_id != expected_chain_id {
            return Err(ProtocolError::InvalidChainId);
        }

        let resolved_pk = match &tx.witness.public_key {
            Some(pk) => {
                if Address::from_public_key(pk) != tx.payload.signer {
                    return Err(ProtocolError::AddressMismatch);
                }
                pk.clone()
            }
            None => self
                .get_pubkey(&tx.payload.signer)
                .ok_or(ProtocolError::MissingPublicKey)?,
        };

        verify_signature(
            &resolved_pk,
            &tx.payload.signing_hash(),
            &tx.witness.signature,
        )
        .map_err(|_| ProtocolError::InvalidSignature)?;

        let mut signer_acct = self.get_account(&tx.payload.signer);
        if tx.payload.nonce != signer_acct.nonce {
            return Err(ProtocolError::InvalidNonce {
                expected: signer_acct.nonce,
                got: tx.payload.nonce,
            });
        }
        let next_nonce = signer_acct
            .nonce
            .checked_add(1)
            .ok_or(ProtocolError::Overflow)?;

        // Stage into a sub-overlay so a failure inside a multi-tx sequence leaves `self` untouched.
        let mut staging_accounts = self.accounts.clone();
        let mut staging_caps = self.capabilities.clone();
        let mut staging_pks = self.pubkey_registry.clone();
        let mut staging_unvaults = self.pending_unvaults.clone();

        let res = (|| -> Result<(), ProtocolError> {
            match &tx.payload.kind {
                TxKind::Transfer { recipient, amount } => {
                    if *amount == 0 {
                        return Err(ProtocolError::ZeroAmount);
                    }
                    let debit = amount
                        .checked_add(tx.payload.fee)
                        .ok_or(ProtocolError::Overflow)?;
                    if signer_acct.balance < debit {
                        return Err(ProtocolError::InsufficientBalance);
                    }
                    signer_acct.balance -= debit;
                    signer_acct.nonce = next_nonce;
                    self.set_account(tx.payload.signer, signer_acct);

                    let mut r = self.get_account(recipient);
                    r.balance = r
                        .balance
                        .checked_add(*amount)
                        .ok_or(ProtocolError::Overflow)?;
                    self.set_account(*recipient, r);
                }
                TxKind::CreateCapability {
                    delegate_addr,
                    max_per_tx,
                    max_per_epoch,
                    epoch_blocks,
                    expiry_height,
                    allowed_recipients,
                } => {
                    if *epoch_blocks == 0 {
                        return Err(ProtocolError::CapabilityViolation(
                            "epoch_blocks must be >= 1",
                        ));
                    }
                    if *max_per_tx == 0 || *max_per_epoch == 0 || *max_per_tx > *max_per_epoch {
                        return Err(ProtocolError::CapabilityViolation(
                            "capability limits must be > 0 with max_per_tx <= max_per_epoch",
                        ));
                    }
                    if *expiry_height <= exec_height {
                        return Err(ProtocolError::CapabilityViolation(
                            "expiry_height must be strictly greater than current block height",
                        ));
                    }
                    if let Some(wl) = allowed_recipients {
                        if wl.len() > MAX_ALLOWED_RECIPIENTS {
                            return Err(ProtocolError::CapabilityViolation(
                                "too many whitelisted recipients",
                            ));
                        }
                    }
                    let key = (tx.payload.signer, *delegate_addr);
                    if self.get_capability(&key).is_none()
                        && self.count_capabilities_for(&tx.payload.signer)
                            >= MAX_CAPABILITIES_PER_ACCOUNT
                    {
                        return Err(ProtocolError::CapabilityViolation(
                            "maximum active capabilities per account reached",
                        ));
                    }
                    if signer_acct.balance < tx.payload.fee {
                        return Err(ProtocolError::InsufficientBalance);
                    }
                    signer_acct.balance -= tx.payload.fee;
                    signer_acct.nonce = next_nonce;
                    self.set_account(tx.payload.signer, signer_acct);

                    let cap = SpendingCapability {
                        delegate_addr: *delegate_addr,
                        master_addr: tx.payload.signer,
                        max_per_tx: *max_per_tx,
                        max_per_epoch: *max_per_epoch,
                        epoch_blocks: *epoch_blocks,
                        expiry_height: *expiry_height,
                        allowed_recipients: allowed_recipients.clone(),
                        spent_this_epoch: 0,
                        last_epoch: exec_height / (*epoch_blocks).max(1),
                        revoked: false,
                    };
                    self.set_capability(key, Some(cap));
                }
                TxKind::RevokeCapability { delegate_addr } => {
                    if signer_acct.balance < tx.payload.fee {
                        return Err(ProtocolError::InsufficientBalance);
                    }
                    let key = (tx.payload.signer, *delegate_addr);
                    if self.get_capability(&key).is_none() {
                        return Err(ProtocolError::CapabilityViolation("unknown capability"));
                    }
                    signer_acct.balance -= tx.payload.fee;
                    signer_acct.nonce = next_nonce;
                    self.set_account(tx.payload.signer, signer_acct);
                    // Delete instead of tombstoning to prevent unbounded state bloat.
                    self.set_capability(key, None);
                }
                TxKind::DelegateSpend {
                    master_addr,
                    recipient,
                    amount,
                } => {
                    if *amount == 0 {
                        return Err(ProtocolError::CapabilityViolation(
                            "delegate spend amount must be > 0",
                        ));
                    }
                    if tx.payload.fee > MAX_DELEGATE_FEE_QUANTA {
                        return Err(ProtocolError::CapabilityViolation(
                            "delegate fee exceeds maximum allowed cap",
                        ));
                    }
                    let key = (*master_addr, tx.payload.signer);
                    let mut cap = self
                        .get_capability(&key)
                        .ok_or(ProtocolError::CapabilityViolation("unauthorized delegate"))?;
                    if cap.revoked {
                        return Err(ProtocolError::CapabilityViolation("capability revoked"));
                    }
                    if exec_height > cap.expiry_height {
                        return Err(ProtocolError::CapabilityViolation("capability expired"));
                    }
                    let debit = amount
                        .checked_add(tx.payload.fee)
                        .ok_or(ProtocolError::Overflow)?;
                    if debit > cap.max_per_tx {
                        return Err(ProtocolError::CapabilityViolation("exceeds per-tx limit"));
                    }
                    if let Some(wl) = &cap.allowed_recipients {
                        if !wl.contains(recipient) {
                            return Err(ProtocolError::CapabilityViolation(
                                "recipient not whitelisted",
                            ));
                        }
                    }
                    let ep = exec_height / cap.epoch_blocks.max(1);
                    let base_spent = if ep != cap.last_epoch {
                        0
                    } else {
                        cap.spent_this_epoch
                    };
                    let next_spent = base_spent
                        .checked_add(debit)
                        .ok_or(ProtocolError::Overflow)?;
                    if next_spent > cap.max_per_epoch {
                        return Err(ProtocolError::CapabilityViolation("exceeds epoch limit"));
                    }

                    let mut master_acct = self.get_account(master_addr);
                    if master_acct.balance < debit {
                        return Err(ProtocolError::InsufficientBalance);
                    }
                    master_acct.balance -= debit;
                    self.set_account(*master_addr, master_acct);

                    // Re-read signer in case signer == master_addr.
                    let mut sig_acct = self.get_account(&tx.payload.signer);
                    sig_acct.nonce = next_nonce;
                    self.set_account(tx.payload.signer, sig_acct);

                    let mut r = self.get_account(recipient);
                    r.balance = r
                        .balance
                        .checked_add(*amount)
                        .ok_or(ProtocolError::Overflow)?;
                    self.set_account(*recipient, r);

                    cap.last_epoch = ep;
                    cap.spent_this_epoch = next_spent;
                    self.set_capability(key, Some(cap));
                }
                TxKind::StartUnvault {
                    destination,
                    recovery_addr,
                    amount,
                    delay_blocks,
                } => {
                    if *amount < MIN_UNVAULT_AMOUNT {
                        return Err(ProtocolError::VaultViolation(
                            "unvault amount below minimum (0.1 KRSS)",
                        ));
                    }
                    if *delay_blocks < MIN_UNVAULT_DELAY_BLOCKS
                        || *delay_blocks > MAX_UNVAULT_DELAY_BLOCKS
                    {
                        return Err(ProtocolError::VaultViolation("delay_blocks out of bounds"));
                    }
                    if self.count_unvaults_for(&tx.payload.signer)
                        >= MAX_PENDING_UNVAULTS_PER_ACCOUNT
                    {
                        return Err(ProtocolError::VaultViolation(
                            "maximum pending unvaults per account reached",
                        ));
                    }
                    let debit = amount
                        .checked_add(tx.payload.fee)
                        .ok_or(ProtocolError::Overflow)?;
                    if signer_acct.balance < debit {
                        return Err(ProtocolError::InsufficientBalance);
                    }
                    let unvault_id = tx.payload.signing_hash();
                    let unlock_height = exec_height
                        .checked_add(*delay_blocks)
                        .ok_or(ProtocolError::Overflow)?;

                    signer_acct.balance -= debit;
                    signer_acct.nonce = next_nonce;
                    self.set_account(tx.payload.signer, signer_acct);

                    self.set_unvault(
                        unvault_id,
                        Some(PendingUnvault {
                            unvault_id,
                            owner: tx.payload.signer,
                            destination: *destination,
                            recovery_addr: *recovery_addr,
                            amount: *amount,
                            unlock_height,
                        }),
                    );
                }
                TxKind::FinalizeUnvault { unvault_id } => {
                    let pending = self
                        .get_unvault(unvault_id)
                        .ok_or(ProtocolError::VaultViolation("unknown unvault_id"))?;
                    if tx.payload.signer != pending.owner
                        && tx.payload.signer != pending.destination
                    {
                        return Err(ProtocolError::VaultViolation(
                            "only owner or destination may finalize unvault",
                        ));
                    }
                    if exec_height < pending.unlock_height {
                        return Err(ProtocolError::VaultViolation("unvault timelock active"));
                    }
                    let (fee_from_escrow, net_released) = if signer_acct.balance >= tx.payload.fee {
                        (false, pending.amount)
                    } else {
                        // Escrow-fee fallback restricted to destination and tightly capped
                        // so a compromised zero-balance owner cannot drain 100% to a miner.
                        if tx.payload.signer != pending.destination {
                            return Err(ProtocolError::InsufficientBalance);
                        }
                        if tx.payload.fee > MAX_ESCROW_FEE_QUANTA {
                            return Err(ProtocolError::VaultViolation(
                                "escrow-deducted fee exceeds cap",
                            ));
                        }
                        if pending.amount < tx.payload.fee {
                            return Err(ProtocolError::InsufficientBalance);
                        }
                        (true, pending.amount - tx.payload.fee)
                    };

                    if !fee_from_escrow {
                        signer_acct.balance -= tx.payload.fee;
                    }
                    signer_acct.nonce = next_nonce;
                    self.set_account(tx.payload.signer, signer_acct);

                    let mut dest = self.get_account(&pending.destination);
                    dest.balance = dest
                        .balance
                        .checked_add(net_released)
                        .ok_or(ProtocolError::Overflow)?;
                    self.set_account(pending.destination, dest);
                    self.set_unvault(*unvault_id, None);
                }
                TxKind::ClawbackUnvault { unvault_id } => {
                    let pending = self
                        .get_unvault(unvault_id)
                        .ok_or(ProtocolError::VaultViolation("unknown unvault_id"))?;
                    if tx.payload.signer != pending.recovery_addr {
                        return Err(ProtocolError::VaultViolation(
                            "only recovery_addr may claw back unvault",
                        ));
                    }
                    let (fee_from_escrow, net_recovered) = if signer_acct.balance >= tx.payload.fee
                    {
                        (false, pending.amount)
                    } else {
                        if tx.payload.fee > MAX_ESCROW_FEE_QUANTA {
                            return Err(ProtocolError::VaultViolation(
                                "escrow-deducted clawback fee exceeds cap",
                            ));
                        }
                        if pending.amount < tx.payload.fee {
                            return Err(ProtocolError::InsufficientBalance);
                        }
                        (true, pending.amount - tx.payload.fee)
                    };

                    if !fee_from_escrow {
                        signer_acct.balance -= tx.payload.fee;
                    }
                    signer_acct.nonce = next_nonce;
                    self.set_account(tx.payload.signer, signer_acct);

                    let mut rec = self.get_account(&pending.recovery_addr);
                    rec.balance = rec
                        .balance
                        .checked_add(net_recovered)
                        .ok_or(ProtocolError::Overflow)?;
                    self.set_account(pending.recovery_addr, rec);
                    self.set_unvault(*unvault_id, None);
                }
            }

            self.cache_pubkey(tx.payload.signer, resolved_pk);

            if let Some(miner_addr) = miner {
                let mut m = self.get_account(&miner_addr);
                m.balance = m
                    .balance
                    .checked_add(tx.payload.fee)
                    .ok_or(ProtocolError::Overflow)?;
                self.set_account(miner_addr, m);
            }
            Ok(())
        })();

        if res.is_err() {
            std::mem::swap(&mut self.accounts, &mut staging_accounts);
            std::mem::swap(&mut self.capabilities, &mut staging_caps);
            std::mem::swap(&mut self.pubkey_registry, &mut staging_pks);
            std::mem::swap(&mut self.pending_unvaults, &mut staging_unvaults);
        }
        res
    }

    fn into_changes(self) -> OverlayChanges {
        OverlayChanges {
            accounts: self.accounts,
            capabilities: self.capabilities,
            pubkey_registry: self.pubkey_registry,
            pending_unvaults: self.pending_unvaults,
        }
    }
}

struct OverlayChanges {
    accounts: BTreeMap<Address, AccountState>,
    capabilities: BTreeMap<(Address, Address), Option<SpendingCapability>>,
    pubkey_registry: BTreeMap<Address, PublicKeyEnvelope>,
    pending_unvaults: BTreeMap<[u8; 32], Option<PendingUnvault>>,
}

impl LedgerState {
    pub fn zero_premine_genesis() -> Self {
        Self::default()
    }

    /// Creates a zero-premine genesis state anchored to a verifiable external block hash
    /// (e.g., a future Bitcoin block hash announced ~7 days / +1,008 BTC blocks in advance).
    pub fn zero_premine_genesis_with_anchor(genesis_anchor: [u8; 32]) -> Self {
        Self {
            last_block_hash: genesis_anchor,
            ..Self::default()
        }
    }

    /// Streams canonical state directly into SHA3-256 with zero intermediate heap allocations.
    pub fn state_root(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"KORSIS-STATE-ROOT-V3");
        let mut w = HashWriter(&mut h);
        let opts = bincode_options(u64::MAX);

        let _ = opts.serialize_into(&mut w, &(self.accounts.len() as u64));
        for (addr, acct) in &self.accounts {
            let _ = opts.serialize_into(&mut w, addr);
            let _ = opts.serialize_into(&mut w, acct);
        }

        let _ = opts.serialize_into(&mut w, &(self.capabilities.len() as u64));
        for (k, cap) in &self.capabilities {
            let _ = opts.serialize_into(&mut w, k);
            let _ = opts.serialize_into(&mut w, cap);
        }

        let _ = opts.serialize_into(&mut w, &(self.pubkey_registry.len() as u64));
        for (addr, pk) in &self.pubkey_registry {
            let _ = opts.serialize_into(&mut w, addr);
            let _ = opts.serialize_into(&mut w, pk);
        }

        let _ = opts.serialize_into(&mut w, &(self.pending_unvaults.len() as u64));
        for (id, uv) in &self.pending_unvaults {
            let _ = opts.serialize_into(&mut w, id);
            let _ = opts.serialize_into(&mut w, uv);
        }

        let _ = opts.serialize_into(&mut w, &self.total_minted);
        h.finalize().into()
    }

    /// Atomically validates and applies a transaction. On any error, `self` is guaranteed unchanged.
    pub fn apply_transaction(
        &mut self,
        tx: &SignedTransaction,
        expected_chain_id: u64,
        miner: Option<Address>,
        exec_height: u64,
    ) -> Result<(), ProtocolError> {
        let mut overlay = TxOverlay::new(self);
        overlay.apply_tx_staged(tx, expected_chain_id, miner, exec_height)?;
        let changes = overlay.into_changes();
        for (addr, acct) in changes.accounts {
            self.accounts.insert(addr, acct);
        }
        for (k, cap) in changes.capabilities {
            match cap {
                Some(c) => {
                    self.capabilities.insert(k, c);
                }
                None => {
                    self.capabilities.remove(&k);
                }
            }
        }
        for (addr, pk) in changes.pubkey_registry {
            self.pubkey_registry.entry(addr).or_insert(pk);
        }
        for (id, uv) in changes.pending_unvaults {
            match uv {
                Some(u) => {
                    self.pending_unvaults.insert(id, u);
                }
                None => {
                    self.pending_unvaults.remove(&id);
                }
            }
        }
        Ok(())
    }

    pub fn credit_coinbase(&mut self, height: u64, miner: Address) -> Result<u64, ProtocolError> {
        let reward = block_reward(height);
        let new_minted = self
            .total_minted
            .checked_add(reward)
            .ok_or(ProtocolError::Overflow)?;
        if new_minted > MAX_SUPPLY_QUANTA {
            return Err(ProtocolError::HardCapExceeded);
        }
        let m_bal = self
            .accounts
            .get(&miner)
            .map(|a| a.balance)
            .unwrap_or(0)
            .checked_add(reward)
            .ok_or(ProtocolError::Overflow)?;
        self.total_minted = new_minted;
        self.accounts.entry(miner).or_default().balance = m_bal;
        Ok(reward)
    }

    /// Verifies exact conservation of supply: `sum(accounts) + sum(pending_unvaults) == total_minted`.
    pub fn is_supply_conserved(&self) -> bool {
        let acct_sum = self
            .accounts
            .values()
            .try_fold(0u128, |acc, a| acc.checked_add(a.balance as u128));
        let uv_sum = self
            .pending_unvaults
            .values()
            .try_fold(0u128, |acc, u| acc.checked_add(u.amount as u128));
        match (acct_sum, uv_sum) {
            (Some(a), Some(u)) => a.checked_add(u) == Some(self.total_minted as u128),
            _ => false,
        }
    }

    /// Applies an entire validated block in-place using a single copy-on-write overlay,
    /// returning a compact `BlockUndo` delta so reorgs never need per-block full-state clones.
    /// On any error (including `state_root` mismatch), `self` is left completely unchanged.
    pub fn apply_block_in_place(
        &mut self,
        block: &Block,
        expected_chain_id: u64,
        work_delta: u128,
    ) -> Result<BlockUndo, ProtocolError> {
        if block.header.height != self.height.saturating_add(1)
            || block.header.prev_hash != self.last_block_hash
        {
            return Err(ProtocolError::MempoolRejected("block does not extend tip"));
        }
        let mut overlay = TxOverlay::new(self);
        for tx in &block.transactions {
            overlay.apply_tx_staged(
                tx,
                expected_chain_id,
                Some(block.header.miner),
                block.header.height,
            )?;
        }
        let reward = block_reward(block.header.height);
        let new_minted = self
            .total_minted
            .checked_add(reward)
            .ok_or(ProtocolError::Overflow)?;
        if new_minted > MAX_SUPPLY_QUANTA {
            return Err(ProtocolError::HardCapExceeded);
        }
        let mut miner_acct = overlay.get_account(&block.header.miner);
        miner_acct.balance = miner_acct
            .balance
            .checked_add(reward)
            .ok_or(ProtocolError::Overflow)?;
        overlay.set_account(block.header.miner, miner_acct);

        let changes = overlay.into_changes();
        let mut undo = BlockUndo {
            prev_height: self.height,
            prev_last_block_hash: self.last_block_hash,
            prev_last_timestamp: self.last_timestamp,
            prev_cumulative_work: self.cumulative_work,
            prev_total_minted: self.total_minted,
            prev_accounts: Vec::with_capacity(changes.accounts.len()),
            prev_capabilities: Vec::with_capacity(changes.capabilities.len()),
            prev_pubkeys: Vec::with_capacity(changes.pubkey_registry.len()),
            prev_unvaults: Vec::with_capacity(changes.pending_unvaults.len()),
        };

        for (addr, acct) in changes.accounts {
            let prev = self.accounts.insert(addr, acct);
            undo.prev_accounts.push((addr, prev));
        }
        for (k, cap) in changes.capabilities {
            let prev = match cap {
                Some(c) => self.capabilities.insert(k, c),
                None => self.capabilities.remove(&k),
            };
            undo.prev_capabilities.push((k, prev));
        }
        for (addr, pk) in changes.pubkey_registry {
            if let std::collections::btree_map::Entry::Vacant(e) = self.pubkey_registry.entry(addr)
            {
                e.insert(pk);
                undo.prev_pubkeys.push((addr, None));
            }
        }
        for (id, uv) in changes.pending_unvaults {
            let prev = match uv {
                Some(u) => self.pending_unvaults.insert(id, u),
                None => self.pending_unvaults.remove(&id),
            };
            undo.prev_unvaults.push((id, prev));
        }
        self.height = block.header.height;
        self.last_block_hash = block.pow_hash;
        self.last_timestamp = block.header.timestamp;
        self.cumulative_work = self.cumulative_work.saturating_add(work_delta);
        self.total_minted = new_minted;

        if self.state_root() != block.header.state_root {
            self.revert_block(&undo);
            return Err(ProtocolError::MempoolRejected("state_root mismatch"));
        }
        Ok(undo)
    }

    /// Reverts a block applied via `apply_block_in_place` in O(touched keys) time and O(1) memory.
    pub fn revert_block(&mut self, undo: &BlockUndo) {
        self.height = undo.prev_height;
        self.last_block_hash = undo.prev_last_block_hash;
        self.last_timestamp = undo.prev_last_timestamp;
        self.cumulative_work = undo.prev_cumulative_work;
        self.total_minted = undo.prev_total_minted;
        for (addr, prev) in &undo.prev_accounts {
            match prev {
                Some(a) => {
                    self.accounts.insert(*addr, a.clone());
                }
                None => {
                    self.accounts.remove(addr);
                }
            }
        }
        for (k, prev) in &undo.prev_capabilities {
            match prev {
                Some(c) => {
                    self.capabilities.insert(*k, c.clone());
                }
                None => {
                    self.capabilities.remove(k);
                }
            }
        }
        for (addr, prev) in &undo.prev_pubkeys {
            match prev {
                Some(pk) => {
                    self.pubkey_registry.insert(*addr, pk.clone());
                }
                None => {
                    self.pubkey_registry.remove(addr);
                }
            }
        }
        for (id, prev) in &undo.prev_unvaults {
            match prev {
                Some(u) => {
                    self.pending_unvaults.insert(*id, u.clone());
                }
                None => {
                    self.pending_unvaults.remove(id);
                }
            }
        }
    }
}

/// Compact per-block reverse delta enabling O(1)-state-memory reorgs without full-state snapshots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockUndo {
    pub prev_height: u64,
    pub prev_last_block_hash: [u8; 32],
    pub prev_last_timestamp: u64,
    pub prev_cumulative_work: u128,
    pub prev_total_minted: u64,
    pub prev_accounts: Vec<(Address, Option<AccountState>)>,
    pub prev_capabilities: Vec<((Address, Address), Option<SpendingCapability>)>,
    pub prev_pubkeys: Vec<(Address, Option<PublicKeyEnvelope>)>,
    pub prev_unvaults: Vec<([u8; 32], Option<PendingUnvault>)>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct FeeRateKey {
    fee: u64,
    size: usize,
    tx_hash: [u8; 32],
}

impl Ord for FeeRateKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let lhs = (self.fee as u128) * (other.size.max(1) as u128);
        let rhs = (other.fee as u128) * (self.size.max(1) as u128);
        lhs.cmp(&rhs)
            .then_with(|| self.fee.cmp(&other.fee))
            .then_with(|| self.tx_hash.cmp(&other.tx_hash))
    }
}

impl PartialOrd for FeeRateKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Default)]
pub struct Mempool {
    txs: HashMap<[u8; 32], (SignedTransaction, usize)>,
    by_sender: BTreeMap<Address, BTreeMap<u64, [u8; 32]>>,
    fee_index: BTreeSet<FeeRateKey>,
}

impl Mempool {
    fn remove_by_hash(&mut self, hash: &[u8; 32]) {
        if let Some((tx, size)) = self.txs.remove(hash) {
            self.fee_index.remove(&FeeRateKey {
                fee: tx.payload.fee,
                size,
                tx_hash: *hash,
            });
            if let Some(nonces) = self.by_sender.get_mut(&tx.payload.signer) {
                if nonces.get(&tx.payload.nonce) == Some(hash) {
                    nonces.remove(&tx.payload.nonce);
                }
                if nonces.is_empty() {
                    self.by_sender.remove(&tx.payload.signer);
                }
            }
        }
    }

    fn remove_sender_from_nonce(&mut self, sender: &Address, from_nonce: u64) -> usize {
        let hashes: Vec<[u8; 32]> = self
            .by_sender
            .get(sender)
            .map(|m| m.range(from_nonce..).map(|(_, h)| *h).collect())
            .unwrap_or_default();
        let count = hashes.len();
        for h in hashes {
            self.remove_by_hash(&h);
        }
        count
    }

    pub fn insert_validated(
        &mut self,
        tx: SignedTransaction,
        state: &LedgerState,
        chain_id: u64,
    ) -> Result<[u8; 32], ProtocolError> {
        let size = tx.encoded_size();
        if size > MAX_TX_BYTES {
            return Err(ProtocolError::TxTooLarge);
        }
        if tx.payload.fee < MIN_TX_FEE_QUANTA {
            return Err(ProtocolError::MempoolRejected(
                "fee below minimum relay fee",
            ));
        }
        if (tx.payload.fee as u128) < (MIN_FEE_PER_BYTE as u128) * (size as u128) {
            return Err(ProtocolError::MempoolRejected(
                "fee rate below MIN_FEE_PER_BYTE",
            ));
        }
        let tx_hash = tx.payload.signing_hash();
        if self.txs.contains_key(&tx_hash) {
            return Err(ProtocolError::MempoolRejected("duplicate transaction"));
        }

        let sender = tx.payload.signer;
        let base_nonce = state.accounts.get(&sender).map(|a| a.nonce).unwrap_or(0);
        if tx.payload.nonce < base_nonce {
            return Err(ProtocolError::InvalidNonce {
                expected: base_nonce,
                got: tx.payload.nonce,
            });
        }
        if tx.payload.nonce >= base_nonce.saturating_add(MAX_MEMPOOL_TXS_PER_SENDER as u64) {
            return Err(ProtocolError::MempoolRejected(
                "too many queued nonces for sender",
            ));
        }

        let existing_same_nonce = self
            .by_sender
            .get(&sender)
            .and_then(|m| m.get(&tx.payload.nonce))
            .and_then(|h| self.txs.get(h).map(|(e, _)| (*h, e.payload.fee)));

        if let Some((_, existing_fee)) = existing_same_nonce {
            let min_bump = (existing_fee / 10).max(MIN_TX_FEE_QUANTA);
            let min_replacement = existing_fee.saturating_add(min_bump);
            if tx.payload.fee < min_replacement {
                return Err(ProtocolError::MempoolRejected(
                    "conflicting nonce in mempool: >=10% (or MIN_TX_FEE) higher fee required to replace",
                ));
            }
        }

        // Replay contiguous pending nonces [base_nonce .. tx.payload.nonce) on a lightweight overlay.
        let exec_height = state.height.saturating_add(1);
        let mut overlay = TxOverlay::new(state);
        for n in base_nonce..tx.payload.nonce {
            let pred_hash = self.by_sender.get(&sender).and_then(|m| m.get(&n)).ok_or(
                ProtocolError::InvalidNonce {
                    expected: n,
                    got: tx.payload.nonce,
                },
            )?;
            let (pred_tx, _) = self.txs.get(pred_hash).ok_or(ProtocolError::InvalidNonce {
                expected: n,
                got: tx.payload.nonce,
            })?;
            overlay.apply_tx_staged(pred_tx, chain_id, None, exec_height)?;
        }
        overlay.apply_tx_staged(&tx, chain_id, None, exec_height)?;

        let new_key = FeeRateKey {
            fee: tx.payload.fee,
            size,
            tx_hash,
        };

        if let Some((old_key, _)) = existing_same_nonce {
            self.remove_by_hash(&old_key);
        } else if self.txs.len() >= MAX_MEMPOOL_SIZE {
            // Dependency-aware eviction: never evict a prerequisite of the incoming candidate.
            let victim = self
                .fee_index
                .iter()
                .find(|entry| match self.txs.get(&entry.tx_hash) {
                    Some((vtx, _)) => {
                        !(vtx.payload.signer == sender && vtx.payload.nonce < tx.payload.nonce)
                    }
                    None => true,
                })
                .cloned();
            match victim {
                Some(ref low) if new_key > *low => {
                    let victim_info = self
                        .txs
                        .get(&low.tx_hash)
                        .map(|(vtx, _)| (vtx.payload.signer, vtx.payload.nonce));
                    if let Some((v_sender, v_nonce)) = victim_info {
                        self.remove_sender_from_nonce(&v_sender, v_nonce);
                    } else {
                        self.remove_by_hash(&low.tx_hash);
                    }
                }
                _ => {
                    return Err(ProtocolError::MempoolRejected(
                        "mempool full: fee rate too low for eviction",
                    ));
                }
            }
        }

        self.by_sender
            .entry(sender)
            .or_default()
            .insert(tx.payload.nonce, tx_hash);
        self.fee_index.insert(new_key);
        self.txs.insert(tx_hash, (tx, size));
        Ok(tx_hash)
    }

    /// Prunes all transactions invalidated by a new canonical state (mined nonces,
    /// conflicting unvault/capability actions, insufficient balances, or nonce gaps).
    pub fn prune_invalid(&mut self, state: &LedgerState, chain_id: u64) -> usize {
        let exec_height = state.height.saturating_add(1);
        let senders: Vec<Address> = self.by_sender.keys().copied().collect();
        let mut pruned = 0usize;

        for sender in senders {
            let base_nonce = state.accounts.get(&sender).map(|a| a.nonce).unwrap_or(0);
            let stale: Vec<[u8; 32]> = self
                .by_sender
                .get(&sender)
                .map(|m| m.range(..base_nonce).map(|(_, h)| *h).collect())
                .unwrap_or_default();
            for h in stale {
                self.remove_by_hash(&h);
                pruned += 1;
            }

            let remaining: Vec<(u64, [u8; 32])> = self
                .by_sender
                .get(&sender)
                .map(|m| m.iter().map(|(n, h)| (*n, *h)).collect())
                .unwrap_or_default();

            let mut overlay = TxOverlay::new(state);
            let mut expected = base_nonce;
            for (nonce, h) in remaining {
                if nonce != expected {
                    pruned += self.remove_sender_from_nonce(&sender, nonce);
                    break;
                }
                let valid = match self.txs.get(&h) {
                    Some((tx, _)) => overlay
                        .apply_tx_staged(tx, chain_id, None, exec_height)
                        .is_ok(),
                    None => false,
                };
                if !valid {
                    pruned += self.remove_sender_from_nonce(&sender, nonce);
                    break;
                }
                expected = expected.saturating_add(1);
            }
        }
        pruned
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// Returns transactions ordered by highest fee-per-byte (`u128` cross-multiplication),
    /// keeping per-sender nonces in ascending order so block packing can include queued sequences.
    pub fn snapshot_sorted(&self) -> Vec<SignedTransaction> {
        let mut list: Vec<(SignedTransaction, usize)> = self.txs.values().cloned().collect();
        list.sort_by(|(a, a_sz), (b, b_sz)| {
            let lhs = (b.payload.fee as u128) * ((*a_sz).max(1) as u128);
            let rhs = (a.payload.fee as u128) * ((*b_sz).max(1) as u128);
            lhs.cmp(&rhs)
                .then_with(|| b.payload.fee.cmp(&a.payload.fee))
                .then_with(|| a.payload.nonce.cmp(&b.payload.nonce))
        });
        // Ensure per-sender nonces appear in ascending order when packing.
        let mut by_sender_pos: HashMap<Address, Vec<(SignedTransaction, usize)>> = HashMap::new();
        let mut sender_order: Vec<Address> = Vec::new();
        for (tx, sz) in list {
            let s = tx.payload.signer;
            if !by_sender_pos.contains_key(&s) {
                sender_order.push(s);
            }
            by_sender_pos.entry(s).or_default().push((tx, sz));
        }
        let mut out = Vec::with_capacity(self.txs.len().min(MAX_TXS_PER_BLOCK));
        for s in sender_order {
            if let Some(mut v) = by_sender_pos.remove(&s) {
                v.sort_by_key(|(tx, _)| tx.payload.nonce);
                for (tx, _) in v {
                    out.push(tx);
                    if out.len() >= MAX_TXS_PER_BLOCK {
                        return out;
                    }
                }
            }
        }
        out
    }

    pub fn remove_included(&mut self, included: &[SignedTransaction]) {
        for tx in included {
            self.remove_by_hash(&tx.payload.signing_hash());
        }
    }

    pub fn clear(&mut self) {
        self.txs.clear();
        self.by_sender.clear();
        self.fee_index.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_cryptography::{Keypair, SlhDsaKeypair};

    #[test]
    fn test_mempool_fee_rate_queued_nonces_and_prune() {
        let alice = Keypair::generate_ml_dsa_65().unwrap();
        let bob = Keypair::generate_ml_dsa_65().unwrap();
        let mut state = LedgerState::zero_premine_genesis();
        state.credit_coinbase(1, alice.address()).unwrap();

        let p0 = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: alice.address(),
            fee: 10_000,
            nonce: 0,
            kind: TxKind::Transfer {
                recipient: bob.address(),
                amount: 50_000,
            },
        };
        let tx0 = SignedTransaction {
            witness: Witness {
                public_key: Some(alice.public_key_envelope()),
                signature: alice.sign(&p0.signing_hash()).unwrap(),
            },
            payload: p0,
        };
        let p1 = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: alice.address(),
            fee: 10_000,
            nonce: 1,
            kind: TxKind::Transfer {
                recipient: bob.address(),
                amount: 25_000,
            },
        };
        let tx1 = SignedTransaction {
            witness: Witness {
                public_key: None,
                signature: alice.sign(&p1.signing_hash()).unwrap(),
            },
            payload: p1,
        };

        assert_ne!(
            compute_tx_root(std::slice::from_ref(&tx0)),
            compute_tx_root(&[])
        );
        assert_ne!(
            compute_witness_root(std::slice::from_ref(&tx0)),
            compute_witness_root(&[])
        );

        let mut mp = Mempool::default();
        // Gapped nonce 1 before nonce 0 must fail.
        assert!(mp
            .insert_validated(tx1.clone(), &state, CHAIN_ID_DEVNET)
            .is_err());
        assert!(mp
            .insert_validated(tx0.clone(), &state, CHAIN_ID_DEVNET)
            .is_ok());
        // Queued nonce 1 while nonce 0 is pending must succeed.
        assert!(mp
            .insert_validated(tx1.clone(), &state, CHAIN_ID_DEVNET)
            .is_ok());
        assert_eq!(mp.len(), 2);

        // Apply tx0 on-chain and prune: tx0 pruned, tx1 remains valid.
        state
            .apply_transaction(&tx0, CHAIN_ID_DEVNET, Some(alice.address()), 1)
            .unwrap();
        assert_eq!(mp.prune_invalid(&state, CHAIN_ID_DEVNET), 1);
        assert_eq!(mp.len(), 1);
    }

    #[test]
    fn test_witness_root_commits_public_key_and_merkle_tree() {
        let alice = Keypair::generate_ml_dsa_65().unwrap();
        let bob = Keypair::generate_ml_dsa_65().unwrap();
        let p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: alice.address(),
            fee: 10_000,
            nonce: 0,
            kind: TxKind::Transfer {
                recipient: bob.address(),
                amount: 10_000,
            },
        };
        let sig = alice.sign(&p.signing_hash()).unwrap();
        let tx_with_pk = SignedTransaction {
            payload: p.clone(),
            witness: Witness {
                public_key: Some(alice.public_key_envelope()),
                signature: sig.clone(),
            },
        };
        let tx_without_pk = SignedTransaction {
            payload: p,
            witness: Witness {
                public_key: None,
                signature: sig,
            },
        };
        assert_ne!(
            compute_witness_root(&[tx_with_pk]),
            compute_witness_root(&[tx_without_pk])
        );
    }

    #[test]
    fn test_zero_amount_rejected_and_escrow_fee_drain_blocked() {
        let hot = Keypair::generate_ml_dsa_65().unwrap();
        let dest = Keypair::generate_ml_dsa_65().unwrap();
        let cold_slh = SlhDsaKeypair::generate().unwrap();
        let miner = Keypair::generate_ml_dsa_65().unwrap();
        let mut state = LedgerState::zero_premine_genesis();
        state.credit_coinbase(1, hot.address()).unwrap();

        // Zero-amount transfer rejected.
        let z_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: hot.address(),
            fee: MIN_TX_FEE_QUANTA,
            nonce: 0,
            kind: TxKind::Transfer {
                recipient: dest.address(),
                amount: 0,
            },
        };
        let z_tx = SignedTransaction {
            witness: Witness {
                public_key: Some(hot.public_key_envelope()),
                signature: hot.sign(&z_p.signing_hash()).unwrap(),
            },
            payload: z_p,
        };
        assert!(state
            .apply_transaction(&z_tx, CHAIN_ID_DEVNET, Some(miner.address()), 1)
            .is_err());

        // Start unvault of 1 KRSS, then drain hot's remaining balance to 0.
        let start_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: hot.address(),
            fee: MIN_TX_FEE_QUANTA,
            nonce: 0,
            kind: TxKind::StartUnvault {
                destination: dest.address(),
                recovery_addr: cold_slh.address(),
                amount: BASE_UNIT_QUANTA,
                delay_blocks: 10,
            },
        };
        let unvault_id = start_p.signing_hash();
        let start_tx = SignedTransaction {
            witness: Witness {
                public_key: Some(hot.public_key_envelope()),
                signature: hot.sign(&unvault_id).unwrap(),
            },
            payload: start_p,
        };
        state
            .apply_transaction(&start_tx, CHAIN_ID_DEVNET, Some(miner.address()), 10)
            .unwrap();

        let rem = state.accounts.get(&hot.address()).unwrap().balance;
        let drain_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: hot.address(),
            fee: MIN_TX_FEE_QUANTA,
            nonce: 1,
            kind: TxKind::Transfer {
                recipient: miner.address(),
                amount: rem - MIN_TX_FEE_QUANTA,
            },
        };
        let drain_tx = SignedTransaction {
            witness: Witness {
                public_key: None,
                signature: hot.sign(&drain_p.signing_hash()).unwrap(),
            },
            payload: drain_p,
        };
        state
            .apply_transaction(&drain_tx, CHAIN_ID_DEVNET, Some(miner.address()), 11)
            .unwrap();
        assert_eq!(state.accounts.get(&hot.address()).unwrap().balance, 0);

        // Zero-balance owner trying to finalize with fee = pending.amount MUST FAIL!
        let steal_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: hot.address(),
            fee: BASE_UNIT_QUANTA,
            nonce: 2,
            kind: TxKind::FinalizeUnvault { unvault_id },
        };
        let steal_tx = SignedTransaction {
            witness: Witness {
                public_key: None,
                signature: hot.sign(&steal_p.signing_hash()).unwrap(),
            },
            payload: steal_p,
        };
        let root_before = state.state_root();
        assert!(state
            .apply_transaction(&steal_tx, CHAIN_ID_DEVNET, Some(miner.address()), 25)
            .is_err());
        assert_eq!(state.state_root(), root_before);

        // Cold SLH-DSA recovery key clawing back with huge fee (> MAX_ESCROW_FEE_QUANTA) MUST FAIL!
        let bad_claw_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: cold_slh.address(),
            fee: MAX_ESCROW_FEE_QUANTA + 1,
            nonce: 0,
            kind: TxKind::ClawbackUnvault { unvault_id },
        };
        let bad_claw_tx = SignedTransaction {
            witness: Witness {
                public_key: Some(cold_slh.public_key_envelope()),
                signature: cold_slh.sign(&bad_claw_p.signing_hash()).unwrap(),
            },
            payload: bad_claw_p,
        };
        assert!(state
            .apply_transaction(&bad_claw_tx, CHAIN_ID_DEVNET, Some(miner.address()), 15)
            .is_err());

        // Legitimate capped zero-balance SLH-DSA clawback succeeds and conserves supply.
        let ok_claw_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: cold_slh.address(),
            fee: MIN_TX_FEE_QUANTA,
            nonce: 0,
            kind: TxKind::ClawbackUnvault { unvault_id },
        };
        let ok_claw_tx = SignedTransaction {
            witness: Witness {
                public_key: Some(cold_slh.public_key_envelope()),
                signature: cold_slh.sign(&ok_claw_p.signing_hash()).unwrap(),
            },
            payload: ok_claw_p,
        };
        state
            .apply_transaction(&ok_claw_tx, CHAIN_ID_DEVNET, Some(miner.address()), 15)
            .unwrap();
        assert!(state.is_supply_conserved());
    }

    #[test]
    fn test_spending_capability_delete_on_revoke_and_fee_cap() {
        let master = Keypair::generate_ml_dsa_65().unwrap();
        let delegate = Keypair::generate_ml_dsa_65().unwrap();
        let merchant = Keypair::generate_ml_dsa_65().unwrap();
        let miner = Keypair::generate_ml_dsa_65().unwrap();
        let mut state = LedgerState::zero_premine_genesis();
        state.credit_coinbase(1, master.address()).unwrap();

        let cap_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: master.address(),
            fee: MIN_TX_FEE_QUANTA,
            nonce: 0,
            kind: TxKind::CreateCapability {
                delegate_addr: delegate.address(),
                max_per_tx: 1_000_000,
                max_per_epoch: 2_000_000,
                epoch_blocks: 10,
                expiry_height: 50,
                allowed_recipients: Some(vec![merchant.address()]),
            },
        };
        let cap_tx = SignedTransaction {
            witness: Witness {
                public_key: Some(master.public_key_envelope()),
                signature: master.sign(&cap_p.signing_hash()).unwrap(),
            },
            payload: cap_p,
        };
        state
            .apply_transaction(&cap_tx, CHAIN_ID_DEVNET, Some(miner.address()), 1)
            .unwrap();

        // Delegate whitelist bypass via huge fee > MAX_DELEGATE_FEE_QUANTA MUST FAIL!
        let bypass_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: delegate.address(),
            fee: MAX_DELEGATE_FEE_QUANTA + 1,
            nonce: 0,
            kind: TxKind::DelegateSpend {
                master_addr: master.address(),
                recipient: merchant.address(),
                amount: 1,
            },
        };
        let bypass_tx = SignedTransaction {
            witness: Witness {
                public_key: Some(delegate.public_key_envelope()),
                signature: delegate.sign(&bypass_p.signing_hash()).unwrap(),
            },
            payload: bypass_p,
        };
        assert!(state
            .apply_transaction(&bypass_tx, CHAIN_ID_DEVNET, Some(miner.address()), 2)
            .is_err());

        // RevokeCapability removes the entry completely (zero tombstones).
        let rev_p = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: master.address(),
            fee: MIN_TX_FEE_QUANTA,
            nonce: 1,
            kind: TxKind::RevokeCapability {
                delegate_addr: delegate.address(),
            },
        };
        let rev_tx = SignedTransaction {
            witness: Witness {
                public_key: None,
                signature: master.sign(&rev_p.signing_hash()).unwrap(),
            },
            payload: rev_p,
        };
        state
            .apply_transaction(&rev_tx, CHAIN_ID_DEVNET, Some(miner.address()), 3)
            .unwrap();
        assert!(state.capabilities.is_empty());
        assert!(state.is_supply_conserved());
    }

    #[test]
    fn test_emission_math_and_era_64_guard() {
        assert_eq!(block_reward(0), 0);
        assert_eq!(block_reward(1), INITIAL_BLOCK_REWARD);
        assert_eq!(block_reward(64 * HALVING_INTERVAL + 1), 0);
        assert_eq!(block_reward(u64::MAX), 0);
        assert_eq!(expected_cumulative_minted(0), 0);
        assert_eq!(expected_cumulative_minted(1), INITIAL_BLOCK_REWARD);
        assert_eq!(
            expected_cumulative_minted(HALVING_INTERVAL + 1),
            HALVING_INTERVAL * INITIAL_BLOCK_REWARD + (INITIAL_BLOCK_REWARD >> 1)
        );
        assert_eq!(expected_cumulative_minted(u64::MAX), 2_099_999_972_700_000);
    }

    #[test]
    fn test_invalid_create_capability_limits_and_expiry_rejected() {
        let master = Keypair::generate_ml_dsa_65().unwrap();
        let delegate = Keypair::generate_ml_dsa_65().unwrap();
        let miner = Keypair::generate_ml_dsa_65().unwrap();
        let mut state = LedgerState::zero_premine_genesis();
        state.credit_coinbase(1, master.address()).unwrap();

        let bad_cases = [
            (0u64, 1_000_000u64, 100u64),
            (1_000_000, 0, 100),
            (2_000_000, 1_000_000, 100),
            (1_000_000, 2_000_000, 10),
            (1_000_000, 2_000_000, 5),
        ];
        for (max_per_tx, max_per_epoch, expiry_height) in bad_cases {
            let p = TransactionPayload {
                chain_id: CHAIN_ID_DEVNET,
                signer: master.address(),
                fee: MIN_TX_FEE_QUANTA,
                nonce: 0,
                kind: TxKind::CreateCapability {
                    delegate_addr: delegate.address(),
                    max_per_tx,
                    max_per_epoch,
                    epoch_blocks: 10,
                    expiry_height,
                    allowed_recipients: None,
                },
            };
            let tx = SignedTransaction {
                witness: Witness {
                    public_key: Some(master.public_key_envelope()),
                    signature: master.sign(&p.signing_hash()).unwrap(),
                },
                payload: p,
            };
            assert!(state
                .apply_transaction(&tx, CHAIN_ID_DEVNET, Some(miner.address()), 10)
                .is_err());
        }
    }

    #[test]
    fn test_mempool_eviction_preserves_own_nonce_prerequisite() {
        let alice = Keypair::generate_ml_dsa_65().unwrap();
        let bob = Keypair::generate_ml_dsa_65().unwrap();
        let mut state = LedgerState::zero_premine_genesis();
        state.credit_coinbase(1, alice.address()).unwrap();

        let mut mp = Mempool::default();
        let p0 = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: alice.address(),
            fee: 10_000,
            nonce: 0,
            kind: TxKind::Transfer {
                recipient: bob.address(),
                amount: 10_000,
            },
        };
        let tx0 = SignedTransaction {
            witness: Witness {
                public_key: Some(alice.public_key_envelope()),
                signature: alice.sign(&p0.signing_hash()).unwrap(),
            },
            payload: p0,
        };
        let h0 = mp
            .insert_validated(tx0.clone(), &state, CHAIN_ID_DEVNET)
            .unwrap();

        for i in 1..MAX_MEMPOOL_SIZE {
            let mut fake_sender = [0u8; 32];
            fake_sender[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let mut fake_hash = [0u8; 32];
            fake_hash[..8].copy_from_slice(&(i as u64).to_le_bytes());
            fake_hash[8] = 0xEE;
            let mut filler = tx0.clone();
            filler.payload.signer = Address(fake_sender);
            filler.payload.fee = 500_000;
            filler.payload.nonce = 0;
            let sz = 100;
            mp.by_sender
                .entry(Address(fake_sender))
                .or_default()
                .insert(0, fake_hash);
            mp.fee_index.insert(FeeRateKey {
                fee: 500_000,
                size: sz,
                tx_hash: fake_hash,
            });
            mp.txs.insert(fake_hash, (filler, sz));
        }
        assert_eq!(mp.len(), MAX_MEMPOOL_SIZE);

        let p1 = TransactionPayload {
            chain_id: CHAIN_ID_DEVNET,
            signer: alice.address(),
            fee: 50_000,
            nonce: 1,
            kind: TxKind::Transfer {
                recipient: bob.address(),
                amount: 10_000,
            },
        };
        let tx1 = SignedTransaction {
            witness: Witness {
                public_key: None,
                signature: alice.sign(&p1.signing_hash()).unwrap(),
            },
            payload: p1,
        };
        assert!(mp.insert_validated(tx1, &state, CHAIN_ID_DEVNET).is_err());
        assert!(mp.txs.contains_key(&h0));
        assert_eq!(mp.len(), MAX_MEMPOOL_SIZE);
    }
}
