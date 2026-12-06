#![no_main]
use bincode::Options;
use korsis_cryptography::Address;
use korsis_protocol::{bincode_options, LedgerState, SignedTransaction, CHAIN_ID_DEVNET, MAX_TX_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = bincode_options(MAX_TX_BYTES as u64).deserialize::<SignedTransaction>(data) {
        let mut state = LedgerState::zero_premine_genesis();
        let _ = state.apply_transaction(&tx, CHAIN_ID_DEVNET, Some(Address::default()), 1);
    }
});
