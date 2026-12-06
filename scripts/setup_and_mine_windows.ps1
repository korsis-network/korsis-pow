param(
    [int]$Threads = [Environment]::ProcessorCount,
    [string]$Peer = ""
)
$ErrorActionPreference = "Stop"

if ($Threads -lt 1) {
    throw "Threads must be >= 1"
}

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "Rust/cargo not found. Install from https://rustup.rs and reopen PowerShell."
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot
try {
    cargo test --locked --workspace
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    cargo build --release --locked --workspace
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $HomeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
    $DataDir = Join-Path $HomeDir ".korsis-pow"
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    $Keystore = Join-Path $DataDir "miner.keystore.json"

    if (-not (Test-Path $Keystore)) {
        .\target\release\korsis-wallet.exe keygen --out $Keystore --show-seed
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    $RawAddr = .\target\release\korsis-wallet.exe address --keystore $Keystore --verify --raw
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $MinerAddr = ($RawAddr -join "`n").Trim()
    if ($MinerAddr -notmatch '^krss1_[0-9a-f]{64}$') {
        throw "Failed to read valid krss1_ miner address from $Keystore"
    }

    Write-Host "=== [LOCAL DEVNET] Mining KRSS to $MinerAddr ($Threads threads) | RPC http://127.0.0.1:8545 ===" -ForegroundColor Yellow
    $NodeArgs = @(
        "--devnet",
        "--data-dir", $DataDir,
        "--rpc-addr", "127.0.0.1:8545",
        "--p2p-addr", "0.0.0.0:30333",
        "--mine",
        "--miner-address", $MinerAddr,
        "--threads", "$Threads"
    )
    if (-not [string]::IsNullOrWhiteSpace($Peer)) {
        $NodeArgs += @("--peers", $Peer)
    }

    & .\target\release\korsis-node.exe @NodeArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
