#![no_main]
use korsis_pow::{block_work, pow_limit, retarget_asert, AsertAnchor, ASERT_HALFLIFE_MAINNET};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 56 {
        return;
    }
    let mut target = [0u8; 32];
    target.copy_from_slice(&data[0..32]);
    let parent_h = u64::from_le_bytes(data[32..40].try_into().unwrap());
    let parent_ts = u64::from_le_bytes(data[40..48].try_into().unwrap());
    let target_secs = u64::from_le_bytes(data[48..56].try_into().unwrap()).max(1);
    let anchor = AsertAnchor::from_block_one(1_764_800_000, target, target_secs);
    let next = retarget_asert(
        &anchor,
        parent_h,
        parent_ts,
        target_secs,
        ASERT_HALFLIFE_MAINNET,
        pow_limit(false),
    );
    let _ = block_work(&next);
});
