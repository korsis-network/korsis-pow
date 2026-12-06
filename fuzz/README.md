# Korsis (`KRSS`) Continuous Fuzzing Suite

Standalone `cargo-fuzz` harness (kept outside the main workspace so `cargo build --release --locked --workspace` requires zero extra dependencies).

## Targets
- `fuzz_p2p_frame`: Bounded `bincode` deserialization of untrusted `P2pMessage` frames.
- `fuzz_tx_validation`: Adversarial `SignedTransaction` deserialization and `LedgerState::apply_transaction`.
- `fuzz_pow_daa`: Per-block damped difficulty retarget (`retarget_per_block`) and `block_work` overflow/underflow checks.

## Run Locally (Nightly Rust + `cargo-fuzz`)
```bash
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run fuzz_p2p_frame -- -max_total_time=600
cargo +nightly fuzz run fuzz_tx_validation -- -max_total_time=600
cargo +nightly fuzz run fuzz_pow_daa -- -max_total_time=600
```
