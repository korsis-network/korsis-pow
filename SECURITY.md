# Security Policy

Report security vulnerabilities privately via **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability` in this repository).

All releases include reproducible `--locked` Rust builds, automated cryptographic round-trip/domain-separation/tamper-rejection tests against pinned NIST FIPS 203/204/205 crates, adversarial consensus/reorg/vault tests across all workspace crates, standalone `cargo-fuzz` harnesses in `fuzz/`, and verified file checksums in `SHA256SUMS.txt`. (Formal NIST ACVP/KAT vector suite integration is tracked separately.)
