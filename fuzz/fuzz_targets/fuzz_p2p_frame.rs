#![no_main]
use bincode::Options;
use korsis_networking::{p2p_bincode_options, P2pMessage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = p2p_bincode_options().deserialize::<P2pMessage>(data);
});
