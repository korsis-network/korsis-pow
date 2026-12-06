use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::Argon2;
use clap::{Parser, Subcommand, ValueEnum};
use fips204::ml_dsa_65;
use korsis_cryptography::{
    Address, Keypair, PublicKeyEnvelope, SignatureEnvelope, SlhDsaKeypair, SLH_DSA_PK_LEN,
    SLH_DSA_SK_LEN,
};
use korsis_protocol::{
    SignedTransaction, TransactionPayload, TxKind, Witness, BASE_UNIT_QUANTA, CHAIN_ID_DEVNET,
    CHAIN_ID_MAINNET, MIN_TX_FEE_QUANTA,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, ErrorKind, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const MAX_KEYSTORE_BYTES: u64 = 1024 * 1024;
const MAX_PASSWORD_BYTES: usize = 4096;

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum NetworkArg {
    Mainnet,
    Devnet,
}

impl NetworkArg {
    const fn chain_id(self) -> u64 {
        match self {
            Self::Mainnet => CHAIN_ID_MAINNET,
            Self::Devnet => CHAIN_ID_DEVNET,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Devnet => "devnet",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum AlgorithmArg {
    #[value(name = "ml-dsa-65", alias = "mldsa65")]
    MlDsa65,
    #[value(name = "slh-dsa-128s", alias = "slh")]
    SlhDsa128s,
}

#[derive(Parser)]
#[command(
    name = "korsis-wallet",
    about = "Korsis (KRSS) Post-Quantum CLI Wallet (ML-DSA-65 + SLH-DSA-128s + Vaults)"
)]
struct Cli {
    /// Target network (defaults to mainnet)
    #[arg(long, value_enum, global = true)]
    network: Option<NetworkArg>,

    /// Shorthand for --network devnet
    #[arg(long, global = true, conflicts_with = "network")]
    devnet: bool,

    /// Explicit chain ID override
    #[arg(long, global = true)]
    chain_id: Option<u64>,

    #[command(subcommand)]
    command: Commands,
}

impl Cli {
    fn resolve_network(&self) -> (NetworkArg, u64) {
        let net = if self.devnet {
            NetworkArg::Devnet
        } else {
            self.network.unwrap_or(NetworkArg::Mainnet)
        };
        let cid = self.chain_id.unwrap_or_else(|| net.chain_id());
        (net, cid)
    }
}

#[derive(Subcommand)]
enum Commands {
    Keygen {
        #[arg(long)]
        out: PathBuf,
        #[arg(
            long,
            value_enum,
            default_value_t = AlgorithmArg::MlDsa65,
            help = "Signature algorithm: ml-dsa-65 (default) or slh-dsa-128s (cold vault recovery)"
        )]
        algorithm: AlgorithmArg,
        #[arg(
            long,
            help = "Keystore password (omit to prompt interactively or use KORSIS_WALLET_PASSWORD)"
        )]
        password: Option<String>,
        #[arg(
            long,
            help = "Generate ML-DSA-65 from a 256-bit deterministic recovery seed and print it once"
        )]
        show_seed: bool,
        #[arg(long, help = "Overwrite an existing keystore file at --out")]
        force: bool,
    },
    Recover {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, help = "64-character hex 256-bit recovery seed")]
        seed: String,
        #[arg(long, default_value_t = 0)]
        account_index: u32,
        #[arg(long)]
        password: Option<String>,
        #[arg(long, help = "Overwrite an existing keystore file at --out")]
        force: bool,
    },
    Address {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        raw: bool,
        #[arg(
            long,
            help = "Unlock keystore to cryptographically authenticate address before printing"
        )]
        verify: bool,
        #[arg(long)]
        password: Option<String>,
    },
    VerifyAddress {
        #[arg(long)]
        address: String,
    },
    PayUri {
        #[arg(long)]
        address: String,
        #[arg(long)]
        amount_krss: Option<String>,
        #[arg(long)]
        label: Option<String>,
    },
    Balance {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    Send {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long, help = "Exact decimal KRSS amount, e.g. 1.5 or 0.00010000")]
        amount_krss: String,
        #[arg(long, default_value_t = 10_000)]
        fee_quanta: u64,
        #[arg(
            long,
            help = "Omit public key (uses on-chain pubkey cache after first tx)"
        )]
        omit_pubkey: bool,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    GrantAllowance {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        delegate: String,
        #[arg(long)]
        max_per_tx_krss: String,
        #[arg(long)]
        max_per_epoch_krss: String,
        #[arg(long, default_value_t = 1440)]
        epoch_blocks: u64,
        #[arg(long)]
        expiry_height: u64,
        #[arg(long)]
        whitelist: Vec<String>,
        #[arg(long, default_value_t = 10_000)]
        fee_quanta: u64,
        #[arg(long)]
        omit_pubkey: bool,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    RevokeAllowance {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        delegate: String,
        #[arg(long, default_value_t = 10_000)]
        fee_quanta: u64,
        #[arg(long)]
        omit_pubkey: bool,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    DelegateSpend {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        master: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_krss: String,
        #[arg(long, default_value_t = 10_000)]
        fee_quanta: u64,
        #[arg(long)]
        omit_pubkey: bool,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    StartUnvault {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        destination: String,
        #[arg(long)]
        recovery: String,
        #[arg(long)]
        amount_krss: String,
        #[arg(long, default_value_t = 1440)]
        delay_blocks: u64,
        #[arg(long, default_value_t = 10_000)]
        fee_quanta: u64,
        #[arg(long)]
        omit_pubkey: bool,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    FinalizeUnvault {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        unvault_id: String,
        #[arg(long, default_value_t = 10_000)]
        fee_quanta: u64,
        #[arg(long)]
        omit_pubkey: bool,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    ClawbackUnvault {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        unvault_id: String,
        #[arg(long, default_value_t = 10_000)]
        fee_quanta: u64,
        #[arg(long)]
        omit_pubkey: bool,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    SignTransfer {
        #[arg(long)]
        keystore: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long, help = "Exact decimal KRSS amount, e.g. 1.5")]
        amount_krss: String,
        #[arg(long, default_value_t = 10_000)]
        fee_quanta: u64,
        #[arg(long)]
        nonce: u64,
        #[arg(long)]
        omit_pubkey: bool,
        #[arg(long)]
        out: PathBuf,
        #[arg(
            long,
            help = "Overwrite an existing transaction output file (never overwrites --keystore)"
        )]
        force: bool,
    },
}

enum WalletKeypair {
    MlDsa65(Box<Keypair>),
    SlhDsa128s(SlhDsaKeypair),
}

impl WalletKeypair {
    fn algorithm_label(&self) -> &'static str {
        match self {
            Self::MlDsa65(_) => "ML-DSA-65 (NIST FIPS 204)",
            Self::SlhDsa128s(_) => "SLH-DSA-SHA2-128s (NIST FIPS 205)",
        }
    }

    fn address(&self) -> Address {
        match self {
            Self::MlDsa65(kp) => kp.address(),
            Self::SlhDsa128s(kp) => kp.address(),
        }
    }

    fn public_key_envelope(&self) -> PublicKeyEnvelope {
        match self {
            Self::MlDsa65(kp) => kp.public_key_envelope(),
            Self::SlhDsa128s(kp) => kp.public_key_envelope(),
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<SignatureEnvelope, String> {
        match self {
            Self::MlDsa65(kp) => kp
                .sign(msg)
                .map_err(|e| format!("ML-DSA-65 signing failed: {e}")),
            Self::SlhDsa128s(kp) => kp
                .sign(msg)
                .map_err(|e| format!("SLH-DSA-128s signing failed: {e}")),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct EncryptedKeystore {
    version: u8,
    algorithm: String,
    address: String,
    kdf: String,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

fn parse_krss_to_quanta(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() || s == "." {
        return Err("amount must be a positive decimal".into());
    }
    let (whole_str, frac_str) = match s.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err("invalid decimal format".into());
            }
            (w, f)
        }
        None => (s, ""),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("amount must contain only ASCII digits and at most one decimal point".into());
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<u64>()
            .map_err(|_| "invalid whole KRSS digits".to_string())?
    };
    let frac: u64 = if !frac_str.is_empty() {
        if frac_str.len() > 8 {
            return Err("maximum precision is 8 decimal places (1 Quanta = 1e-8 KRSS)".into());
        }
        let padded = format!("{:0<8}", frac_str);
        padded
            .parse::<u64>()
            .map_err(|_| "invalid fractional KRSS digits".to_string())?
    } else {
        0
    };
    let total = whole
        .checked_mul(BASE_UNIT_QUANTA)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| "KRSS amount overflow".to_string())?;
    if total == 0 {
        return Err("amount must be greater than 0 KRSS".into());
    }
    Ok(total)
}

fn parse_hex_32(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.len() != 64 {
        return Err("identifier must be exactly 32 bytes (64 hex chars)".into());
    }
    let mut arr = [0u8; 32];
    hex::decode_to_slice(clean, &mut arr).map_err(|e| format!("invalid 64-char hex id: {e}"))?;
    Ok(arr)
}

fn percent_encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(unix)]
struct EchoGuard {
    fd: libc::c_int,
    original: libc::termios,
}

#[cfg(unix)]
impl EchoGuard {
    fn disable_echo(fd: libc::c_int) -> io::Result<Self> {
        let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let original = unsafe { termios.assume_init() };
        let mut no_echo = original;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, original })
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

#[cfg(windows)]
mod win_echo {
    type Handle = *mut core::ffi::c_void;
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> Handle;
        fn GetConsoleMode(hConsoleHandle: Handle, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: Handle, dwMode: u32) -> i32;
    }

    pub struct EchoGuard {
        handle: Handle,
        orig_mode: u32,
        active: bool,
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.active {
                unsafe { SetConsoleMode(self.handle, self.orig_mode) };
            }
        }
    }

    pub fn disable_echo() -> std::io::Result<EchoGuard> {
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            if handle.is_null() || (handle as isize) == INVALID_HANDLE_VALUE {
                return Ok(EchoGuard {
                    handle,
                    orig_mode: 0,
                    active: false,
                });
            }
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &mut mode) == 0 {
                return Ok(EchoGuard {
                    handle,
                    orig_mode: 0,
                    active: false,
                });
            }
            if SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(EchoGuard {
                handle,
                orig_mode: mode,
                active: true,
            })
        }
    }
}

fn read_password_prompt(prompt: &str) -> Result<Zeroizing<String>, String> {
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    if is_tty {
        eprint!("{prompt}");
        io::stderr()
            .flush()
            .map_err(|e| format!("stderr flush failed: {e}"))?;
    }

    #[cfg(unix)]
    let _guard = if is_tty {
        use std::os::unix::io::AsRawFd;
        Some(
            EchoGuard::disable_echo(stdin.as_raw_fd())
                .map_err(|e| format!("failed to disable terminal echo: {e}"))?,
        )
    } else {
        None
    };

    #[cfg(windows)]
    let _guard = if is_tty {
        Some(win_echo::disable_echo().map_err(|e| format!("failed to disable console echo: {e}"))?)
    } else {
        None
    };

    let mut raw = Zeroizing::new(Vec::new());
    stdin
        .lock()
        .take((MAX_PASSWORD_BYTES as u64) + 1)
        .read_until(b'\n', &mut raw)
        .map_err(|e| format!("failed to read password: {e}"))?;
    if is_tty {
        eprintln!();
    }
    if raw.len() > MAX_PASSWORD_BYTES {
        return Err(format!("password exceeds {MAX_PASSWORD_BYTES}-byte limit"));
    }
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        raw.pop();
    }
    let s = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| "password must be valid UTF-8".to_string())?;
    Ok(Zeroizing::new(s))
}

fn resolve_password(
    cli_password: Option<String>,
    confirm: bool,
) -> Result<Zeroizing<String>, String> {
    if let Some(p) = cli_password {
        eprintln!(
            "warning: passing --password on the command line exposes it in shell history and process listings; omit --password to prompt interactively or use KORSIS_WALLET_PASSWORD"
        );
        let pw = Zeroizing::new(p);
        if confirm && pw.is_empty() {
            return Err("keystore password must not be empty".into());
        }
        return Ok(pw);
    }

    if let Ok(env_pw) = std::env::var("KORSIS_WALLET_PASSWORD") {
        if !env_pw.is_empty() {
            return Ok(Zeroizing::new(env_pw));
        }
    }

    let first = read_password_prompt("Enter keystore password: ")?;
    if confirm {
        if first.is_empty() {
            return Err("keystore password must not be empty".into());
        }
        if io::stdin().is_terminal() {
            let second = read_password_prompt("Confirm keystore password: ")?;
            if *first != *second {
                return Err("passwords do not match".into());
            }
        }
    }
    Ok(first)
}

fn encrypt_keystore(kp: &WalletKeypair, password: &str) -> Result<EncryptedKeystore, &'static str> {
    let addr = kp.address().to_krss_string();
    let mut pt = Zeroizing::new(Vec::new());
    match kp {
        WalletKeypair::MlDsa65(k) => {
            let (pk, raw_sk) = k.export_raw_bytes();
            let sk = Zeroizing::new(raw_sk);
            pt.extend_from_slice(&pk);
            pt.extend_from_slice(&*sk);
        }
        WalletKeypair::SlhDsa128s(k) => {
            let (pk, raw_sk) = k.export_raw_bytes();
            let sk = Zeroizing::new(raw_sk);
            pt.extend_from_slice(&pk);
            pt.extend_from_slice(&*sk);
        }
    }

    let (mut salt, mut nonce_bytes) = ([0u8; 16], [0u8; 12]);
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, &mut *key)
        .map_err(|_| "argon2id key derivation failed")?;
    let alg_label = kp.algorithm_label().to_string();
    let aad = format!("korsis-ks|2|{}|{}|Argon2id", alg_label, addr);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| "invalid aes-256-gcm key")?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: pt.as_ref(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "aes-256-gcm encryption failed")?;

    Ok(EncryptedKeystore {
        version: 2,
        algorithm: alg_label,
        address: addr,
        kdf: "Argon2id".into(),
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ct),
    })
}

fn decrypt_keystore(ks: &EncryptedKeystore, password: &str) -> Result<WalletKeypair, &'static str> {
    let salt = hex::decode(&ks.salt_hex).map_err(|_| "invalid keystore salt")?;
    let nonce_bytes = hex::decode(&ks.nonce_hex).map_err(|_| "invalid keystore nonce")?;
    if nonce_bytes.len() != 12 {
        return Err("invalid keystore nonce length");
    }
    let ct = hex::decode(&ks.ciphertext_hex).map_err(|_| "invalid keystore ciphertext")?;

    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, &mut *key)
        .map_err(|_| "argon2id key derivation failed")?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| "invalid aes-256-gcm key")?;
    let aad = format!(
        "korsis-ks|{}|{}|{}|{}",
        ks.version, ks.algorithm, ks.address, ks.kdf
    );
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ct.as_ref(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "wrong password or tampered keystore")?,
    );

    let kp = if ks.algorithm == "SLH-DSA-SHA2-128s (NIST FIPS 205)" {
        if pt.len() != SLH_DSA_PK_LEN + SLH_DSA_SK_LEN {
            return Err("unexpected SLH-DSA keypair length");
        }
        let pk: [u8; SLH_DSA_PK_LEN] = pt[..SLH_DSA_PK_LEN]
            .try_into()
            .map_err(|_| "invalid SLH-DSA pk")?;
        let sk = Zeroizing::new(
            <[u8; SLH_DSA_SK_LEN]>::try_from(&pt[SLH_DSA_PK_LEN..])
                .map_err(|_| "invalid SLH-DSA sk")?,
        );
        WalletKeypair::SlhDsa128s(
            SlhDsaKeypair::from_raw_bytes(pk, *sk).map_err(|_| "invalid SLH-DSA keypair")?,
        )
    } else if ks.algorithm == "ML-DSA-65 (NIST FIPS 204)" {
        if pt.len() != ml_dsa_65::PK_LEN + ml_dsa_65::SK_LEN {
            return Err("unexpected ML-DSA-65 keypair length");
        }
        let pk: [u8; ml_dsa_65::PK_LEN] = pt[..ml_dsa_65::PK_LEN]
            .try_into()
            .map_err(|_| "invalid ML-DSA-65 pk")?;
        let sk = Zeroizing::new(
            <[u8; ml_dsa_65::SK_LEN]>::try_from(&pt[ml_dsa_65::PK_LEN..])
                .map_err(|_| "invalid ML-DSA-65 sk")?,
        );
        WalletKeypair::MlDsa65(Box::new(
            Keypair::from_raw_bytes(pk, *sk).map_err(|_| "invalid ML-DSA-65 keypair")?,
        ))
    } else {
        return Err("unsupported keystore algorithm");
    };
    if kp.address().to_krss_string() != ks.address {
        return Err("keystore address mismatch");
    }
    Ok(kp)
}

fn write_keystore_secure(path: &Path, ks: &EncryptedKeystore, force: bool) -> Result<(), String> {
    let serialized = serde_json::to_string_pretty(ks)
        .map_err(|e| format!("failed to serialize keystore: {e}"))?;
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == ErrorKind::AlreadyExists {
            format!(
                "keystore already exists at '{}' (pass --force to overwrite)",
                path.display()
            )
        } else {
            format!("failed to open '{}' for writing: {e}", path.display())
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "failed to set 0600 permissions on '{}': {e}",
                    path.display()
                )
            })?;
    }
    file.write_all(serialized.as_bytes())
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync '{}': {e}", path.display()))?;
    Ok(())
}

#[cfg(windows)]
mod win_file_id {
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            hFile: *mut core::ffi::c_void,
            lpFileInformation: *mut ByHandleFileInformation,
        ) -> i32;
    }

    pub fn file_id(path: &Path) -> Option<(u32, u32, u32)> {
        let f = File::open(path).ok()?;
        let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
        let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), info.as_mut_ptr()) };
        if ok == 0 {
            return None;
        }
        let info = unsafe { info.assume_init() };
        Some((
            info.volume_serial_number,
            info.file_index_high,
            info.file_index_low,
        ))
    }
}

fn same_file_identity(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    #[cfg(windows)]
    {
        if let (Some(ia), Some(ib)) = (win_file_id::file_id(a), win_file_id::file_id(b)) {
            if ia == ib {
                return true;
            }
        }
    }
    false
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Atomically publishes signed transaction JSON without ever truncating an existing file in-place.
/// Rejects any identity collision with `keystore` (including symlinks and Unix/Windows hard links).
fn write_signed_tx_secure(
    keystore: &Path,
    out: &Path,
    json: &str,
    force: bool,
) -> Result<(), String> {
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut rand_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let tmp_path = parent.join(format!(".korsis-tx-{}.tmp", hex::encode(rand_bytes)));
    write_signed_tx_with_tmp_path(keystore, out, &tmp_path, json, force)
}

fn write_signed_tx_with_tmp_path(
    keystore: &Path,
    out: &Path,
    tmp_path: &Path,
    json: &str,
    force: bool,
) -> Result<(), String> {
    if same_file_identity(keystore, out) {
        return Err(format!(
            "refusing to overwrite input keystore '{}' with signed transaction output '{}'; choose a separate --out path",
            keystore.display(),
            out.display()
        ));
    }
    let mut tmp_opts = OpenOptions::new();
    tmp_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        tmp_opts.mode(0o600);
    }
    let mut tmp_file = tmp_opts
        .open(tmp_path)
        .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;
    // Activate cleanup guard ONLY after exclusive `create_new` succeeds so a pre-existing
    // file at `tmp_path` is never deleted on collision.
    let mut guard = TempFileGuard::new(tmp_path.to_path_buf());
    tmp_file
        .write_all(json.as_bytes())
        .map_err(|e| format!("failed to write temp file '{}': {e}", tmp_path.display()))?;
    tmp_file
        .sync_all()
        .map_err(|e| format!("failed to sync temp file '{}': {e}", tmp_path.display()))?;
    drop(tmp_file);

    // Re-check keystore identity immediately prior to atomic publication.
    if same_file_identity(keystore, out) {
        return Err(format!(
            "refusing to overwrite input keystore '{}' with signed transaction output '{}'; choose a separate --out path",
            keystore.display(),
            out.display()
        ));
    }

    if force {
        // Atomic rename replaces the directory entry without truncating any existing inode.
        fs::rename(tmp_path, out)
            .map_err(|e| format!("failed to publish '{}': {e}", out.display()))?;
        guard.disarm();
    } else {
        // Atomic no-clobber link fails with AlreadyExists if `out` already exists or raced.
        fs::hard_link(tmp_path, out).map_err(|e| {
            if e.kind() == ErrorKind::AlreadyExists {
                format!(
                    "output file already exists at '{}' (pass --force to overwrite a non-keystore file)",
                    out.display()
                )
            } else {
                format!("failed to publish '{}': {e}", out.display())
            }
        })?;
        // TempFileGuard removes `tmp_path` on drop while `out` remains published.
    }
    Ok(())
}

fn read_keystore_file(path: &Path) -> Result<EncryptedKeystore, String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open keystore '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_KEYSTORE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read keystore '{}': {e}", path.display()))?;
    if buf.len() as u64 > MAX_KEYSTORE_BYTES {
        return Err(format!(
            "keystore '{}' exceeds {} byte limit",
            path.display(),
            MAX_KEYSTORE_BYTES
        ));
    }
    serde_json::from_slice(&buf)
        .map_err(|e| format!("invalid keystore JSON in '{}': {e}", path.display()))
}

fn parse_addr(raw: &str, label: &str) -> Result<Address, String> {
    Address::from_krss_string(raw).map_err(|_| format!("invalid {label} address '{raw}'"))
}

fn format_ureq_error(context: &str, err: ureq::Error) -> String {
    match err {
        ureq::Error::Status(code, resp) => {
            let raw = resp
                .into_string()
                .unwrap_or_else(|_| "<unreadable response body>".into());
            let detail = serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .or_else(|| v.get("message"))
                        .and_then(|m| m.as_str())
                        .map(str::to_owned)
                })
                .unwrap_or(raw);
            format!("{context} (HTTP {code}): {detail}")
        }
        ureq::Error::Transport(t) => format!("{context}: {t}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn broadcast_signed_tx(
    keystore: &Path,
    password: Option<String>,
    rpc: &str,
    network: NetworkArg,
    chain_id: u64,
    fee_quanta: u64,
    omit_pubkey: bool,
    kind: TxKind,
) -> Result<(), String> {
    if fee_quanta < MIN_TX_FEE_QUANTA {
        return Err(format!(
            "fee {fee_quanta} quanta is below minimum required fee ({MIN_TX_FEE_QUANTA} quanta)"
        ));
    }
    eprintln!("Network: {} (chain_id=0x{:08x})", network.label(), chain_id);
    let pw = resolve_password(password, false)?;
    let ks = read_keystore_file(keystore)?;
    let kp = decrypt_keystore(&ks, &pw).map_err(|e| format!("decrypt keystore failed: {e}"))?;
    let derived_addr = kp.address().to_krss_string();

    let base = rpc.trim_end_matches('/');
    let bal_resp: serde_json::Value = ureq::get(&format!("{base}/api/v1/balance/{derived_addr}"))
        .call()
        .map_err(|e| format_ureq_error(&format!("RPC balance request failed at {base}"), e))?
        .into_json()
        .map_err(|e| format!("invalid JSON from RPC balance endpoint: {e}"))?;
    let nonce = bal_resp["nonce"]
        .as_u64()
        .ok_or_else(|| "invalid RPC balance response: missing numeric nonce".to_string())?;
    if omit_pubkey && nonce == 0 {
        return Err(
            "--omit-pubkey cannot be used when nonce == 0 (first transaction must publish public key)"
                .into(),
        );
    }

    let payload = TransactionPayload {
        chain_id,
        signer: kp.address(),
        fee: fee_quanta,
        nonce,
        kind,
    };
    let tx_id = hex::encode(payload.signing_hash());
    let sig = kp.sign(&payload.signing_hash())?;
    let signed = SignedTransaction {
        payload,
        witness: Witness {
            public_key: if omit_pubkey {
                None
            } else {
                Some(kp.public_key_envelope())
            },
            signature: sig,
        },
    };
    let body = serde_json::to_value(&signed)
        .map_err(|e| format!("failed to serialize transaction: {e}"))?;
    let post_resp: serde_json::Value = ureq::post(&format!("{base}/api/v1/tx"))
        .send_json(body)
        .map_err(|e| format_ureq_error("node rejected transaction", e))?
        .into_json()
        .map_err(|e| format!("invalid JSON from RPC tx endpoint: {e}"))?;
    let pretty = serde_json::to_string_pretty(&post_resp)
        .map_err(|e| format!("failed to format RPC response: {e}"))?;
    println!("Tx / Unvault ID: {tx_id}");
    println!("Broadcast result: {pretty}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let (network, chain_id) = cli.resolve_network();
    match cli.command {
        Commands::Keygen {
            out,
            algorithm,
            password,
            show_seed,
            force,
        } => {
            let pw = resolve_password(password, true)?;
            let kp = match algorithm {
                AlgorithmArg::SlhDsa128s => WalletKeypair::SlhDsa128s(
                    SlhDsaKeypair::generate().map_err(|e| format!("SLH-DSA keygen failed: {e}"))?,
                ),
                AlgorithmArg::MlDsa65 => {
                    if show_seed {
                        let mut master = Zeroizing::new([0u8; 32]);
                        rand::thread_rng().fill_bytes(&mut *master);
                        let child = Zeroizing::new(Keypair::derive_account_seed(&master, 0));
                        let seed_hex = Zeroizing::new(hex::encode(*master));
                        println!(
                            "RECOVERY SEED (write down offline; shown once): {}",
                            *seed_hex
                        );
                        WalletKeypair::MlDsa65(Box::new(Keypair::from_seed(&child)))
                    } else {
                        WalletKeypair::MlDsa65(Box::new(
                            Keypair::generate_ml_dsa_65()
                                .map_err(|e| format!("ML-DSA-65 keygen failed: {e}"))?,
                        ))
                    }
                }
            };
            let ks = encrypt_keystore(&kp, &pw).map_err(|e| format!("encrypt keystore: {e}"))?;
            write_keystore_secure(&out, &ks, force)?;
            println!(
                "Created encrypted {} wallet:\n  Address : {}\n  Keystore: {}",
                ks.algorithm,
                ks.address,
                out.display()
            );
        }
        Commands::Recover {
            out,
            seed,
            account_index,
            password,
            force,
        } => {
            let pw = resolve_password(password, true)?;
            let master = Zeroizing::new(parse_hex_32(&seed)?);
            let child = Zeroizing::new(Keypair::derive_account_seed(&master, account_index));
            let kp = WalletKeypair::MlDsa65(Box::new(Keypair::from_seed(&child)));
            let ks = encrypt_keystore(&kp, &pw).map_err(|e| format!("encrypt keystore: {e}"))?;
            write_keystore_secure(&out, &ks, force)?;
            println!(
                "Recovered deterministic ML-DSA-65 wallet (account #{}):\n  Address : {}\n  Keystore: {}",
                account_index,
                ks.address,
                out.display()
            );
        }
        Commands::Address {
            keystore,
            raw,
            verify,
            password,
        } => {
            let ks = read_keystore_file(&keystore)?;
            let addr = if verify {
                let pw = resolve_password(password, false)?;
                let kp = decrypt_keystore(&ks, &pw)
                    .map_err(|e| format!("keystore authentication failed: {e}"))?;
                kp.address().to_krss_string()
            } else {
                ks.address.clone()
            };
            if raw {
                if !verify {
                    eprintln!(
                        "warning: printing unverified keystore metadata address; pass --verify to authenticate keystore"
                    );
                }
                println!("{addr}");
            } else if verify {
                println!("Address ({}, verified): {addr}", ks.algorithm);
            } else {
                println!(
                    "Address ({}, unverified metadata; pass --verify to authenticate): {addr}",
                    ks.algorithm
                );
            }
        }
        Commands::VerifyAddress { address } => {
            parse_addr(&address, "Korsis")?;
            println!("VALID Korsis address: {address}");
        }
        Commands::PayUri {
            address,
            amount_krss,
            label,
        } => {
            parse_addr(&address, "krss1_")?;
            let mut uri = format!("krss:{address}");
            let mut params = Vec::new();
            if let Some(amt) = amount_krss {
                parse_krss_to_quanta(&amt)?;
                params.push(format!("amount={}", amt.trim()));
            }
            if let Some(lbl) = label {
                params.push(format!("label={}", percent_encode_uri_component(&lbl)));
            }
            if !params.is_empty() {
                uri.push('?');
                uri.push_str(&params.join("&"));
            }
            println!("{uri}");
        }
        Commands::Balance { keystore, rpc } => {
            let ks = read_keystore_file(&keystore)?;
            let base = rpc.trim_end_matches('/');
            let url = format!("{base}/api/v1/balance/{}", ks.address);
            let resp: serde_json::Value = ureq::get(&url)
                .call()
                .map_err(|e| {
                    format_ureq_error(&format!("RPC balance request failed at {base}"), e)
                })?
                .into_json()
                .map_err(|e| format!("invalid JSON from RPC balance endpoint: {e}"))?;
            println!("Address: {}", ks.address);
            println!(
                "Balance: {} KRSS (nonce: {})",
                resp["balance_krss"], resp["nonce"]
            );
        }
        Commands::Send {
            keystore,
            password,
            to,
            amount_krss,
            fee_quanta,
            omit_pubkey,
            rpc,
        } => {
            let recipient = parse_addr(&to, "recipient")?;
            let amount = parse_krss_to_quanta(&amount_krss)?;
            broadcast_signed_tx(
                &keystore,
                password,
                &rpc,
                network,
                chain_id,
                fee_quanta,
                omit_pubkey,
                TxKind::Transfer { recipient, amount },
            )?;
        }
        Commands::GrantAllowance {
            keystore,
            password,
            delegate,
            max_per_tx_krss,
            max_per_epoch_krss,
            epoch_blocks,
            expiry_height,
            whitelist,
            fee_quanta,
            omit_pubkey,
            rpc,
        } => {
            let delegate_addr = parse_addr(&delegate, "delegate")?;
            let max_per_tx = parse_krss_to_quanta(&max_per_tx_krss)?;
            let max_per_epoch = parse_krss_to_quanta(&max_per_epoch_krss)?;
            let allowed_recipients = if whitelist.is_empty() {
                None
            } else {
                let mut addrs = Vec::with_capacity(whitelist.len());
                for s in &whitelist {
                    addrs.push(parse_addr(s, "whitelist")?);
                }
                Some(addrs)
            };
            broadcast_signed_tx(
                &keystore,
                password,
                &rpc,
                network,
                chain_id,
                fee_quanta,
                omit_pubkey,
                TxKind::CreateCapability {
                    delegate_addr,
                    max_per_tx,
                    max_per_epoch,
                    epoch_blocks,
                    expiry_height,
                    allowed_recipients,
                },
            )?;
        }
        Commands::RevokeAllowance {
            keystore,
            password,
            delegate,
            fee_quanta,
            omit_pubkey,
            rpc,
        } => {
            let delegate_addr = parse_addr(&delegate, "delegate")?;
            broadcast_signed_tx(
                &keystore,
                password,
                &rpc,
                network,
                chain_id,
                fee_quanta,
                omit_pubkey,
                TxKind::RevokeCapability { delegate_addr },
            )?;
        }
        Commands::DelegateSpend {
            keystore,
            password,
            master,
            to,
            amount_krss,
            fee_quanta,
            omit_pubkey,
            rpc,
        } => {
            let master_addr = parse_addr(&master, "master")?;
            let recipient = parse_addr(&to, "recipient")?;
            let amount = parse_krss_to_quanta(&amount_krss)?;
            broadcast_signed_tx(
                &keystore,
                password,
                &rpc,
                network,
                chain_id,
                fee_quanta,
                omit_pubkey,
                TxKind::DelegateSpend {
                    master_addr,
                    recipient,
                    amount,
                },
            )?;
        }
        Commands::StartUnvault {
            keystore,
            password,
            destination,
            recovery,
            amount_krss,
            delay_blocks,
            fee_quanta,
            omit_pubkey,
            rpc,
        } => {
            let destination = parse_addr(&destination, "destination")?;
            let recovery_addr = parse_addr(&recovery, "recovery")?;
            let amount = parse_krss_to_quanta(&amount_krss)?;
            broadcast_signed_tx(
                &keystore,
                password,
                &rpc,
                network,
                chain_id,
                fee_quanta,
                omit_pubkey,
                TxKind::StartUnvault {
                    destination,
                    recovery_addr,
                    amount,
                    delay_blocks,
                },
            )?;
        }
        Commands::FinalizeUnvault {
            keystore,
            password,
            unvault_id,
            fee_quanta,
            omit_pubkey,
            rpc,
        } => {
            broadcast_signed_tx(
                &keystore,
                password,
                &rpc,
                network,
                chain_id,
                fee_quanta,
                omit_pubkey,
                TxKind::FinalizeUnvault {
                    unvault_id: parse_hex_32(&unvault_id)?,
                },
            )?;
        }
        Commands::ClawbackUnvault {
            keystore,
            password,
            unvault_id,
            fee_quanta,
            omit_pubkey,
            rpc,
        } => {
            broadcast_signed_tx(
                &keystore,
                password,
                &rpc,
                network,
                chain_id,
                fee_quanta,
                omit_pubkey,
                TxKind::ClawbackUnvault {
                    unvault_id: parse_hex_32(&unvault_id)?,
                },
            )?;
        }
        Commands::SignTransfer {
            keystore,
            password,
            to,
            amount_krss,
            fee_quanta,
            nonce,
            omit_pubkey,
            out,
            force,
        } => {
            if omit_pubkey && nonce == 0 {
                return Err(
                    "--omit-pubkey cannot be used when nonce == 0 (first transaction must publish public key)"
                        .into(),
                );
            }
            if same_file_identity(&keystore, &out) {
                return Err(format!(
                    "refusing to overwrite input keystore '{}' with signed transaction output '{}'; choose a separate --out path",
                    keystore.display(),
                    out.display()
                ));
            }
            eprintln!("Network: {} (chain_id=0x{:08x})", network.label(), chain_id);
            let pw = resolve_password(password, false)?;
            let ks = read_keystore_file(&keystore)?;
            let kp =
                decrypt_keystore(&ks, &pw).map_err(|e| format!("decrypt keystore failed: {e}"))?;
            let recipient = parse_addr(&to, "recipient")?;
            let amount = parse_krss_to_quanta(&amount_krss)?;
            let payload = TransactionPayload {
                chain_id,
                signer: kp.address(),
                fee: fee_quanta,
                nonce,
                kind: TxKind::Transfer { recipient, amount },
            };
            let sig = kp.sign(&payload.signing_hash())?;
            let signed = SignedTransaction {
                payload,
                witness: Witness {
                    public_key: if omit_pubkey {
                        None
                    } else {
                        Some(kp.public_key_envelope())
                    },
                    signature: sig,
                },
            };
            let json = serde_json::to_string_pretty(&signed)
                .map_err(|e| format!("failed to serialize signed tx: {e}"))?;
            write_signed_tx_secure(&keystore, &out, &json, force)?;
            println!("Offline-signed KRSS transaction saved to {}", out.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use korsis_cryptography::verify_signature;

    #[test]
    fn test_exact_decimal_krss_parsing_and_zero_rejection() {
        assert_eq!(parse_krss_to_quanta("1").unwrap(), BASE_UNIT_QUANTA);
        assert_eq!(parse_krss_to_quanta("1.5").unwrap(), 150_000_000);
        assert_eq!(parse_krss_to_quanta("0.00000001").unwrap(), 1);
        assert!(parse_krss_to_quanta("0").is_err());
        assert!(parse_krss_to_quanta("0.00000000").is_err());
        assert!(parse_krss_to_quanta("-1.0").is_err());
        assert!(parse_krss_to_quanta("0.000000001").is_err());
    }

    #[test]
    fn test_percent_encode_uri_component() {
        assert_eq!(
            percent_encode_uri_component("Coffee & Tea = 10%"),
            "Coffee%20%26%20Tea%20%3D%2010%25"
        );
    }

    #[test]
    fn test_keystore_encrypt_decrypt_roundtrip_ml_and_slh() {
        let ml = WalletKeypair::MlDsa65(Box::new(Keypair::generate_ml_dsa_65().unwrap()));
        let ks_ml = encrypt_keystore(&ml, "strong-pq-passphrase").unwrap();
        let restored_ml = decrypt_keystore(&ks_ml, "strong-pq-passphrase").unwrap();
        assert_eq!(restored_ml.address(), ml.address());
        let sig = restored_ml.sign(b"korsis-ml-roundtrip").unwrap();
        assert!(verify_signature(&ml.public_key_envelope(), b"korsis-ml-roundtrip", &sig).is_ok());
        assert!(decrypt_keystore(&ks_ml, "wrong-password").is_err());

        let slh = WalletKeypair::SlhDsa128s(SlhDsaKeypair::generate().unwrap());
        let ks_slh = encrypt_keystore(&slh, "cold-vault-pass").unwrap();
        let restored_slh = decrypt_keystore(&ks_slh, "cold-vault-pass").unwrap();
        assert_eq!(restored_slh.address(), slh.address());
        let slh_sig = restored_slh.sign(b"korsis-slh-roundtrip").unwrap();
        assert!(verify_signature(
            &slh.public_key_envelope(),
            b"korsis-slh-roundtrip",
            &slh_sig
        )
        .is_ok());
    }

    #[test]
    fn test_keystore_overwrite_protection_and_force() {
        let kp = WalletKeypair::MlDsa65(Box::new(Keypair::generate_ml_dsa_65().unwrap()));
        let ks = encrypt_keystore(&kp, "perm-check-pass").unwrap();
        let path = std::env::temp_dir().join(format!(
            "korsis-wallet-overwrite-test-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        write_keystore_secure(&path, &ks, false).unwrap();
        // Second write without --force MUST fail to protect keys!
        assert!(write_keystore_secure(&path, &ks, false).is_err());
        // With --force it succeeds.
        write_keystore_secure(&path, &ks, true).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_sign_transfer_refuses_keystore_overwrite_and_no_clobber() {
        let kp = WalletKeypair::MlDsa65(Box::new(Keypair::generate_ml_dsa_65().unwrap()));
        let ks = encrypt_keystore(&kp, "protect-ks-pass").unwrap();
        let dir = std::env::temp_dir().join(format!("korsis-wallet-h5-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("wallet.json");
        write_keystore_secure(&ks_path, &ks, false).unwrap();
        let orig_bytes = fs::read(&ks_path).unwrap();

        // Direct identical path rejected with or without --force.
        assert!(write_signed_tx_secure(&ks_path, &ks_path, "{\"tx\":1}", false).is_err());
        assert!(write_signed_tx_secure(&ks_path, &ks_path, "{\"tx\":1}", true).is_err());
        assert_eq!(fs::read(&ks_path).unwrap(), orig_bytes);

        // Relative-like alias (dir/./wallet.json) rejected.
        let rel_alias = dir.join(".").join("wallet.json");
        assert!(write_signed_tx_secure(&ks_path, &rel_alias, "{\"tx\":1}", true).is_err());
        assert_eq!(fs::read(&ks_path).unwrap(), orig_bytes);

        // Hard-link alias rejected on Unix and Windows.
        let hlink_path = dir.join("wallet_hardlink.json");
        fs::hard_link(&ks_path, &hlink_path).unwrap();
        assert!(write_signed_tx_secure(&ks_path, &hlink_path, "{\"tx\":1}", true).is_err());
        assert_eq!(fs::read(&ks_path).unwrap(), orig_bytes);

        // Symlink alias rejected.
        #[cfg(unix)]
        {
            let link_path = dir.join("wallet_alias.json");
            std::os::unix::fs::symlink(&ks_path, &link_path).unwrap();
            assert!(write_signed_tx_secure(&ks_path, &link_path, "{\"tx\":1}", true).is_err());
            assert_eq!(fs::read(&ks_path).unwrap(), orig_bytes);
        }

        // Separate output path succeeds once, rejects second write without --force, replaces atomically with --force.
        let out_path = dir.join("signed_tx.json");
        write_signed_tx_secure(&ks_path, &out_path, "{\"tx\":1}", false).unwrap();
        assert!(write_signed_tx_secure(&ks_path, &out_path, "{\"tx\":2}", false).is_err());
        assert_eq!(fs::read_to_string(&out_path).unwrap(), "{\"tx\":1}");
        write_signed_tx_secure(&ks_path, &out_path, "{\"tx\":2}", true).unwrap();
        assert_eq!(fs::read_to_string(&out_path).unwrap(), "{\"tx\":2}");

        // Verify no stray .korsis-tx-*.tmp files remain.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".korsis-tx-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files leaked: {:?}", leftovers);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_temp_file_collision_leaves_existing_file_untouched() {
        let dir = std::env::temp_dir().join(format!("korsis-wallet-t-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("wallet.json");
        let out_path = dir.join("signed_tx.json");
        let pre_existing_tmp = dir.join(".korsis-tx-collision.tmp");
        fs::write(&ks_path, b"keystore").unwrap();
        fs::write(&pre_existing_tmp, b"precious-existing-data").unwrap();

        let res = write_signed_tx_with_tmp_path(
            &ks_path,
            &out_path,
            &pre_existing_tmp,
            "{\"tx\":9}",
            false,
        );
        assert!(res.is_err());
        assert!(
            pre_existing_tmp.exists(),
            "pre-existing file was deleted on temp collision"
        );
        assert_eq!(
            fs::read(&pre_existing_tmp).unwrap(),
            b"precious-existing-data"
        );
        assert!(!out_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
