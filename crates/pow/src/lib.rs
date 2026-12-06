#![forbid(unsafe_code)]

use argon2::{Algorithm, Argon2, Block as Argon2Block, Params, Version};
use korsis_protocol::BlockHeader;
use sha3::{Digest, Sha3_256};
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use thiserror::Error;

pub const TARGET_BLOCK_TIME_MAINNET: u64 = 60;
pub const TARGET_BLOCK_TIME_DEVNET: u64 = 10;

/// ASERT-2D halflife: 4 hours on mainnet (240 blocks), 10 minutes on devnet (60 blocks).
pub const ASERT_HALFLIFE_MAINNET: i64 = 14_400;
pub const ASERT_HALFLIFE_DEVNET: i64 = 600;

pub const POW_LIMIT_MAINNET: [u8; 32] = [
    0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

pub const POW_LIMIT_DEVNET: [u8; 32] = [
    0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

#[derive(Debug, Error)]
pub enum PowError {
    #[error("invalid Argon2id PoW parameters: {0}")]
    Argon2Params(String),
    #[error("Argon2id PoW hashing failed: {0}")]
    Argon2Hash(String),
}

#[derive(Debug, Clone, Copy)]
pub struct PowConfig {
    pub memory_kib: u32,
    pub iterations: u32,
    pub target_block_secs: u64,
    pub asert_halflife_secs: i64,
}

impl PowConfig {
    pub fn mainnet() -> Self {
        Self {
            memory_kib: 16_384,
            iterations: 1,
            target_block_secs: TARGET_BLOCK_TIME_MAINNET,
            asert_halflife_secs: ASERT_HALFLIFE_MAINNET,
        }
    }

    pub fn devnet() -> Self {
        Self {
            memory_kib: 256,
            iterations: 1,
            target_block_secs: TARGET_BLOCK_TIME_DEVNET,
            asert_halflife_secs: ASERT_HALFLIFE_DEVNET,
        }
    }
}

/// Calibrated initial launch target.
/// Mainnet (`0x0000_7FFF...`, ~131,072 hashes/block) prevents instant genesis flooding;
/// Devnet (`0x0FFF...`, ~16 hashes/block) solves in milliseconds for local testing.
pub const fn initial_target(devnet: bool) -> [u8; 32] {
    if devnet {
        POW_LIMIT_DEVNET
    } else {
        [
            0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF,
        ]
    }
}

pub const fn pow_limit(devnet: bool) -> [u8; 32] {
    if devnet {
        POW_LIMIT_DEVNET
    } else {
        POW_LIMIT_MAINNET
    }
}

/// Re-export canonical panic-free work metric from `korsis-protocol`.
pub use korsis_protocol::block_work;

/// Immutable ASERT-2D anchor parameters (anchored to Block #1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsertAnchor {
    pub height: u64,
    pub parent_timestamp: i64,
    pub target: [u8; 32],
}

impl AsertAnchor {
    /// Constructs an anchor from Block #1 so Block #2 (`parent_height = 1, parent_timestamp = b1.ts`)
    /// evaluates `time_delta - T * (0 + 1) == 0` when Block #2 arrives on schedule.
    pub const fn from_block_one(
        block_one_timestamp: u64,
        block_one_target: [u8; 32],
        target_block_secs: u64,
    ) -> Self {
        Self {
            height: 1,
            parent_timestamp: (block_one_timestamp as i64).saturating_sub(target_block_secs as i64),
            target: block_one_target,
        }
    }
}

/// Pure-integer ASERT-2D difficulty adjustment (`aserti3-2d` cubic fixed-point approximation).
///
/// Computes:
/// `next_target = clamp(anchor.target * 2^((time_delta - T * (height_delta + 1)) / halflife), 1, pow_limit)`
///
/// Immune to sawtooth timestamp attacks and Poisson truncation bias, with zero floating-point math.
pub fn retarget_asert(
    anchor: &AsertAnchor,
    parent_height: u64,
    parent_timestamp: u64,
    target_block_secs: u64,
    halflife_secs: i64,
    limit: [u8; 32],
) -> [u8; 32] {
    if halflife_secs <= 0 || target_block_secs == 0 {
        return clamp_target_u256(u256_from_be(&anchor.target), u256_from_be(&limit));
    }

    let anchor_u256 = u256_from_be(&anchor.target);
    let limit_u256 = u256_from_be(&limit);
    if u256_is_zero(&limit_u256) {
        return [0u8; 32];
    }
    if u256_is_zero(&anchor_u256) {
        return u256_to_be(&[1, 0, 0, 0]);
    }

    let time_delta: i128 = (parent_timestamp as i128) - (anchor.parent_timestamp as i128);
    let height_delta: i128 = (parent_height as i128) - (anchor.height as i128);
    let Some(ideal_time) = (target_block_secs as i128).checked_mul(height_delta + 1) else {
        return if height_delta + 1 >= 0 {
            u256_to_be(&[1, 0, 0, 0])
        } else {
            limit
        };
    };
    let Some(time_diff) = time_delta.checked_sub(ideal_time) else {
        return if ideal_time > 0 {
            u256_to_be(&[1, 0, 0, 0])
        } else {
            limit
        };
    };

    let Some(scaled_diff) = time_diff.checked_mul(65_536) else {
        return if time_diff > 0 {
            limit
        } else {
            u256_to_be(&[1, 0, 0, 0])
        };
    };
    let exponent: i128 = scaled_diff / (halflife_secs as i128);
    let shifts: i128 = exponent >> 16;
    let frac: u128 = (exponent - (shifts << 16)) as u128;

    const POLY_A: u128 = 195_766_423_245_049;
    const POLY_B: u128 = 971_821_376;
    const POLY_C: u128 = 5_127;

    let factor: u64 = (65_536u128
        + ((POLY_A * frac + POLY_B * frac * frac + POLY_C * frac * frac * frac + (1u128 << 47))
            >> 48)) as u64;

    let prod: [u64; 5] = u256_mul_u64(&anchor_u256, factor);
    let net_shift: i128 = shifts - 16;

    let result = if net_shift < 0 {
        let rshift: u128 = (-net_shift) as u128;
        if rshift >= 320 {
            return u256_to_be(&[1, 0, 0, 0]);
        }
        let shifted = u320_shr(&prod, rshift as u32);
        if shifted[4] != 0 {
            return limit;
        }
        [shifted[0], shifted[1], shifted[2], shifted[3]]
    } else {
        let lshift: u128 = net_shift as u128;
        let msb = u320_msb_index(&prod);
        if (msb as u128) + lshift >= 256 {
            return limit;
        }
        let shifted = u320_shl(&prod, lshift as u32);
        if shifted[4] != 0 {
            return limit;
        }
        [shifted[0], shifted[1], shifted[2], shifted[3]]
    };

    clamp_target_u256(result, limit_u256)
}

thread_local! {
    /// Per-thread reusable Argon2id memory buffer (eliminates 16 MiB heap churn per hash).
    static ARGON2_SCRATCH: RefCell<Vec<Argon2Block>> = const { RefCell::new(Vec::new()) };
}

pub fn korsis_pow_hash(header: &BlockHeader, cfg: PowConfig) -> Result<[u8; 32], PowError> {
    let input = header.canonical_bytes();
    let mut salt = [0u8; 16];
    salt[..8].copy_from_slice(&header.prev_hash[..8]);
    salt[8..16].copy_from_slice(&header.height.to_le_bytes());

    let params = Params::new(cfg.memory_kib, cfg.iterations, 1, Some(32))
        .map_err(|e| PowError::Argon2Params(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let required_blocks = argon2.params().block_count();
    let mut kdf_out = [0u8; 32];

    ARGON2_SCRATCH.with(|cell| {
        let mut mem = cell.borrow_mut();
        if mem.len() < required_blocks {
            mem.resize(required_blocks, Argon2Block::new());
        }
        argon2
            .hash_password_into_with_memory(
                &input,
                &salt,
                &mut kdf_out,
                &mut mem[..required_blocks],
            )
            .map_err(|e| PowError::Argon2Hash(e.to_string()))
    })?;

    let mut h = Sha3_256::new();
    h.update(kdf_out);
    h.update(header.nonce.to_le_bytes());
    Ok(h.finalize().into())
}

pub fn hash_meets_target(pow_hash: &[u8; 32], target: &[u8; 32]) -> bool {
    pow_hash <= target
}

pub fn mine_header_multithreaded(
    template: BlockHeader,
    cfg: PowConfig,
    threads: usize,
    stop_flag: Arc<AtomicBool>,
    hashes_done: Arc<AtomicU64>,
) -> Option<(BlockHeader, [u8; 32])> {
    let num_threads = threads.clamp(1, 256);

    #[cfg(target_arch = "wasm32")]
    {
        let _ = num_threads;
        let mut hdr = template;
        let mut nonce: u64 = rand::random();
        while !stop_flag.load(Ordering::Relaxed) {
            hdr.nonce = nonce;
            let Ok(h) = korsis_pow_hash(&hdr, cfg) else {
                return None;
            };
            hashes_done.fetch_add(1, Ordering::Relaxed);
            if hash_meets_target(&h, &hdr.target) {
                return Some((hdr, h));
            }
            nonce = nonce.wrapping_add(1);
        }
        return None;
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let base_nonce: u64 = rand::random();
        let found = Arc::new(AtomicBool::new(false));
        let winner: Arc<OnceLock<(BlockHeader, [u8; 32])>> = Arc::new(OnceLock::new());

        std::thread::scope(|s| {
            for tid in 0..num_threads {
                let mut hdr = template.clone();
                let stop = stop_flag.clone();
                let found_c = found.clone();
                let hashes_c = hashes_done.clone();
                let win_c = winner.clone();
                s.spawn(move || {
                    let mut nonce = base_nonce.wrapping_add(tid as u64);
                    let step = num_threads as u64;
                    while !stop.load(Ordering::Relaxed) && !found_c.load(Ordering::Relaxed) {
                        hdr.nonce = nonce;
                        let Ok(h) = korsis_pow_hash(&hdr, cfg) else {
                            break;
                        };
                        hashes_c.fetch_add(1, Ordering::Relaxed);
                        if hash_meets_target(&h, &hdr.target) {
                            let _ = win_c.set((hdr, h));
                            found_c.store(true, Ordering::Release);
                            break;
                        }
                        nonce = nonce.wrapping_add(step);
                    }
                });
            }
        });

        winner.get().cloned()
    }
}

#[inline]
fn u256_from_be(bytes: &[u8; 32]) -> [u64; 4] {
    std::array::from_fn(|i| {
        let offset = (3 - i) * 8;
        u64::from_be_bytes(std::array::from_fn(|j| bytes[offset + j]))
    })
}

#[inline]
fn u256_to_be(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let be = limbs[3 - i].to_be_bytes();
        out[i * 8..(i + 1) * 8].copy_from_slice(&be);
    }
    out
}

#[inline]
fn u256_is_zero(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

#[inline]
fn u256_cmp(a: &[u64; 4], b: &[u64; 4]) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

#[inline]
fn clamp_target_u256(val: [u64; 4], limit: [u64; 4]) -> [u8; 32] {
    if u256_is_zero(&val) {
        return u256_to_be(&[1, 0, 0, 0]);
    }
    if u256_cmp(&val, &limit) == std::cmp::Ordering::Greater {
        return u256_to_be(&limit);
    }
    u256_to_be(&val)
}

#[inline]
fn u256_mul_u64(a: &[u64; 4], b: u64) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut carry: u128 = 0;
    let b128 = b as u128;
    for i in 0..4 {
        let prod = (a[i] as u128) * b128 + carry;
        out[i] = prod as u64;
        carry = prod >> 64;
    }
    out[4] = carry as u64;
    out
}

#[inline]
fn u320_msb_index(a: &[u64; 5]) -> u32 {
    for i in (0..5).rev() {
        if a[i] != 0 {
            return (i as u32) * 64 + (63 - a[i].leading_zeros());
        }
    }
    0
}

#[inline]
fn u320_shr(a: &[u64; 5], shift: u32) -> [u64; 5] {
    let mut out = [0u64; 5];
    if shift >= 320 {
        return out;
    }
    let word_shift = (shift / 64) as usize;
    let bit_shift = shift % 64;
    for i in 0..(5 - word_shift) {
        let lo = a[i + word_shift] >> bit_shift;
        let hi = if bit_shift > 0 && i + word_shift + 1 < 5 {
            a[i + word_shift + 1] << (64 - bit_shift)
        } else {
            0
        };
        out[i] = lo | hi;
    }
    out
}

#[inline]
fn u320_shl(a: &[u64; 5], shift: u32) -> [u64; 5] {
    let mut out = [0u64; 5];
    if shift >= 320 {
        return out;
    }
    let word_shift = (shift / 64) as usize;
    let bit_shift = shift % 64;
    for i in (word_shift..5).rev() {
        let hi = a[i - word_shift] << bit_shift;
        let lo = if bit_shift > 0 && i > word_shift {
            a[i - word_shift - 1] >> (64 - bit_shift)
        } else {
            0
        };
        out[i] = hi | lo;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_cryptography::Address;

    fn target_to_f64(t: &[u8; 32]) -> f64 {
        let limbs = u256_from_be(t);
        (limbs[3] as f64) * 2f64.powi(192)
            + (limbs[2] as f64) * 2f64.powi(128)
            + (limbs[1] as f64) * 2f64.powi(64)
            + (limbs[0] as f64)
    }

    #[test]
    fn test_work_monotonicity_and_mining() {
        let easy = initial_target(true);
        let hard = initial_target(false);
        assert!(block_work(&hard) > block_work(&easy));
        let cfg = PowConfig {
            memory_kib: 64,
            iterations: 1,
            target_block_secs: 10,
            asert_halflife_secs: ASERT_HALFLIFE_DEVNET,
        };
        let hdr = BlockHeader {
            height: 1,
            prev_hash: [0u8; 32],
            tx_root: [0u8; 32],
            witness_root: [0u8; 32],
            state_root: [0u8; 32],
            timestamp: 1_764_800_000,
            target: easy,
            nonce: 0,
            miner: Address([1u8; 32]),
        };
        let (solved, hash) = mine_header_multithreaded(
            hdr,
            cfg,
            2,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        )
        .unwrap();
        assert!(hash_meets_target(&hash, &solved.target));
    }

    #[test]
    fn test_asert_identity_doubling_halving_and_clamps() {
        let b1_ts: u64 = 1_764_800_000;
        let mut base = [0u8; 32];
        base[2] = 0x10;
        let anchor = AsertAnchor::from_block_one(b1_ts, base, TARGET_BLOCK_TIME_MAINNET);

        let t_ideal = retarget_asert(
            &anchor,
            1,
            b1_ts,
            TARGET_BLOCK_TIME_MAINNET,
            ASERT_HALFLIFE_MAINNET,
            POW_LIMIT_MAINNET,
        );
        assert_eq!(t_ideal, base);

        let t_double = retarget_asert(
            &anchor,
            1,
            b1_ts + ASERT_HALFLIFE_MAINNET as u64,
            TARGET_BLOCK_TIME_MAINNET,
            ASERT_HALFLIFE_MAINNET,
            POW_LIMIT_MAINNET,
        );
        let mut expected_double = [0u8; 32];
        expected_double[2] = 0x20;
        assert_eq!(t_double, expected_double);

        let t_half = retarget_asert(
            &anchor,
            1,
            b1_ts - ASERT_HALFLIFE_MAINNET as u64,
            TARGET_BLOCK_TIME_MAINNET,
            ASERT_HALFLIFE_MAINNET,
            POW_LIMIT_MAINNET,
        );
        let mut expected_half = [0u8; 32];
        expected_half[2] = 0x08;
        assert_eq!(t_half, expected_half);

        let t_max = retarget_asert(
            &anchor,
            10,
            u64::MAX,
            TARGET_BLOCK_TIME_MAINNET,
            ASERT_HALFLIFE_MAINNET,
            POW_LIMIT_MAINNET,
        );
        assert_eq!(t_max, POW_LIMIT_MAINNET);
    }

    #[test]
    fn test_asert_resists_16_up_1_down_sawtooth_attack() {
        let b1_ts: u64 = 1_764_800_000;
        let anchor_target = initial_target(false);
        let anchor = AsertAnchor::from_block_one(b1_ts, anchor_target, TARGET_BLOCK_TIME_MAINNET);

        let mut cur_ts = b1_ts;
        let mut height: u64 = 1;

        for _cycle in 0..50 {
            for _up in 0..16 {
                height += 1;
                cur_ts += 90;
                let _ = retarget_asert(
                    &anchor,
                    height,
                    cur_ts,
                    TARGET_BLOCK_TIME_MAINNET,
                    ASERT_HALFLIFE_MAINNET,
                    POW_LIMIT_MAINNET,
                );
            }
            height += 1;
            // Snap back so net 17-block cycle equals 17 * 60 = 1020s
            cur_ts = cur_ts - 16 * 90 + 17 * 60;
            let cycle_end = retarget_asert(
                &anchor,
                height,
                cur_ts,
                TARGET_BLOCK_TIME_MAINNET,
                ASERT_HALFLIFE_MAINNET,
                POW_LIMIT_MAINNET,
            );
            assert_eq!(cycle_end, anchor_target);
        }
    }

    #[test]
    fn test_asert_honest_poisson_average_60s() {
        let b1_ts: u64 = 1_764_800_000;
        let anchor_target = initial_target(false);
        let anchor = AsertAnchor::from_block_one(b1_ts, anchor_target, TARGET_BLOCK_TIME_MAINNET);
        let anchor_f = target_to_f64(&anchor_target);

        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u01 = || -> f64 {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            let x = rng.wrapping_mul(0x2545_F491_4F6C_DD1D);
            ((x >> 11) as f64 + 0.5) / ((1u64 << 53) as f64)
        };

        let mut target = anchor_target;
        let mut cur_ts = b1_ts;
        let blocks = 1_000u64;
        for h in 2..=(blocks + 1) {
            let mean_dt = (TARGET_BLOCK_TIME_MAINNET as f64) * (anchor_f / target_to_f64(&target));
            let dt = ((-next_u01().ln()) * mean_dt).round().max(1.0) as u64;
            cur_ts += dt;
            target = retarget_asert(
                &anchor,
                h,
                cur_ts,
                TARGET_BLOCK_TIME_MAINNET,
                ASERT_HALFLIFE_MAINNET,
                POW_LIMIT_MAINNET,
            );
        }
        let avg = (cur_ts - b1_ts) as f64 / (blocks as f64);
        assert!(
            (avg - 60.0).abs() < 2.5,
            "expected ~60s average block time, got {avg:.2}s"
        );
    }

    #[test]
    fn test_asert_extreme_u64_max_inputs_clamp_without_overflow() {
        let anchor = AsertAnchor::from_block_one(
            1_764_800_000,
            initial_target(false),
            TARGET_BLOCK_TIME_MAINNET,
        );
        let t1 = retarget_asert(&anchor, u64::MAX, 0, u64::MAX, 1, POW_LIMIT_MAINNET);
        assert_eq!(t1, u256_to_be(&[1, 0, 0, 0]));
        let t2 = retarget_asert(&anchor, 1, u64::MAX, 1, 1, POW_LIMIT_MAINNET);
        assert_eq!(t2, POW_LIMIT_MAINNET);
        let t3 = retarget_asert(
            &anchor,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            i64::MAX,
            POW_LIMIT_MAINNET,
        );
        assert_eq!(t3, u256_to_be(&[1, 0, 0, 0]));
    }
}
