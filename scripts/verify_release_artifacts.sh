#!/usr/bin/env bash
set -euo pipefail

# Strict release artifact & package manifest verifier
#
# Validates:
#   - Presence of all expected archives and external .sha256 files (in --dir mode)
#     with zero unexpected extra archives
#   - External archive SHA-256 digest match
#   - Pre-extraction tar archive safety:
#       * No absolute paths, no '..' or '.' segments, no empty segments ('//'), no backslashes,
#         no NUL/control bytes, and strict single './' prefix stripping (never lstrip("./"))
#       * No duplicate member paths
#       * Only regular files and directories (rejects symlinks, hardlinks, FIFOs, devices)
#       * Single expected top-level directory with flat package layout (no nested subdirs)
#   - Strict internal PACKAGE_SHA256SUMS.txt completeness & exact distribution layout:
#       * Manifest exists and does not list itself
#       * No duplicate manifest entries
#       * Every listed file exists and matches its SHA-256 digest
#       * Every regular file in the archive (excluding PACKAGE_SHA256SUMS.txt) is listed
#         exactly once (rejects any unlisted extra file)
#       * Native distributions match the exact required file set (no missing or extra files)
#       * WASM distribution contains package.json, .wasm, and .js under flat pkg/

usage() {
  cat <<EOF
Usage:
  $0 --dir <RELEASE_ASSETS_DIR>
  $0 --archive <ARCHIVE_TAR_GZ> --kind <native-macos|native-linux|native-windows|wasm>
EOF
}

MODE=""
ASSETS_DIR=""
SINGLE_ARCHIVE=""
SINGLE_KIND=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 ]] || { echo "Error: --dir requires a path." >&2; exit 1; }
      MODE="dir"
      ASSETS_DIR="$2"
      shift 2
      ;;
    --archive)
      [[ $# -ge 2 ]] || { echo "Error: --archive requires a path." >&2; exit 1; }
      MODE="single"
      SINGLE_ARCHIVE="$2"
      shift 2
      ;;
    --kind)
      [[ $# -ge 2 ]] || { echo "Error: --kind requires a value." >&2; exit 1; }
      SINGLE_KIND="$2"
      shift 2
      ;;
    *)
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$MODE" ]]; then
  usage >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required for strict pre-extraction tar verification." >&2
  exit 1
fi

python3 - "$MODE" "$ASSETS_DIR" "$SINGLE_ARCHIVE" "$SINGLE_KIND" <<'PYEOF'
import hashlib
import os
import re
import sys
import tarfile

mode, assets_dir, single_archive, single_kind = sys.argv[1:5]

EXPECTED_DISTRIBUTIONS = {
    "korsis-macos-apple-silicon.tar.gz": {
        "kind": "native-macos",
        "top_dir": "korsis-macos-apple-silicon",
        "exact_files": {"korsis-node", "korsis-wallet", "README.md", "LICENSE", "MAINNET_LAUNCH.md"},
    },
    "korsis-linux-x86_64.tar.gz": {
        "kind": "native-linux",
        "top_dir": "korsis-linux-x86_64",
        "exact_files": {"korsis-node", "korsis-wallet", "README.md", "LICENSE", "MAINNET_LAUNCH.md"},
    },
    "korsis-windows-x86_64.tar.gz": {
        "kind": "native-windows",
        "top_dir": "korsis-windows-x86_64",
        "exact_files": {"korsis-node.exe", "korsis-wallet.exe", "README.md", "LICENSE", "MAINNET_LAUNCH.md"},
    },
    "korsis-wasm-wallet.tar.gz": {
        "kind": "wasm",
        "top_dir": "pkg",
        "exact_files": None,  # verified strictly below (package.json + .wasm + .js, flat pkg/ layout)
    },
}

KIND_SPEC = {v["kind"]: v for v in EXPECTED_DISTRIBUTIONS.values()}
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
WASM_ALLOWED_EXTS = (".wasm", ".js", ".d.ts", ".json", ".md")


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_safe_member_parts(raw_name: str, is_dir: bool, archive_path: str):
    """Strictly validates a tar member path without ever using lstrip('./')."""
    if not raw_name or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_name):
        fail(f"unsafe empty or control-character path in {archive_path}: {raw_name!r}")
    if raw_name.startswith("/") or "\\" in raw_name:
        fail(f"unsafe absolute or backslash path in {archive_path}: '{raw_name}'")

    # Allow at most a single literal './' prefix (standard GNU/BSD tar output for relative dirs).
    if raw_name in (".", "./"):
        if not is_dir:
            fail(f"non-directory member named '{raw_name}' in {archive_path}")
        return None
    if raw_name.startswith("./"):
        cleaned = raw_name[2:]
    else:
        cleaned = raw_name

    # Strip at most one trailing '/' for directory entries.
    if is_dir and cleaned.endswith("/"):
        cleaned = cleaned[:-1]

    if not cleaned or cleaned.startswith("/") or cleaned.endswith("/"):
        fail(f"unsafe leading/trailing slash path in {archive_path}: '{raw_name}'")

    parts = cleaned.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            fail(f"unsafe path segment '{seg}' in {archive_path}: '{raw_name}'")
    return parts


def verify_external_sha256(archive_path: str) -> None:
    sha_path = archive_path + ".sha256"
    if not os.path.isfile(sha_path):
        fail(f"missing external checksum file: {sha_path}")
    with open(sha_path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    if len(lines) != 1:
        fail(f"external checksum file {sha_path} must contain exactly 1 entry (found {len(lines)})")
    parts = re.split(r"\s+", lines[0], maxsplit=1)
    if len(parts) != 2:
        fail(f"malformed external checksum line in {sha_path}")
    expected_digest, recorded_name = parts[0].lower(), parts[1].lstrip("*")
    if not HEX64_RE.match(expected_digest):
        fail(f"invalid SHA-256 digest in {sha_path}: {expected_digest}")
    expected_name = os.path.basename(archive_path)
    if os.path.basename(recorded_name) != expected_name or recorded_name != expected_name:
        fail(f"external checksum filename mismatch in {sha_path}: got '{recorded_name}', expected '{expected_name}'")
    actual_digest = sha256_file(archive_path)
    if actual_digest != expected_digest:
        fail(f"external SHA-256 mismatch for {archive_path}: expected {expected_digest}, got {actual_digest}")


def verify_archive(archive_path: str, spec: dict) -> None:
    if not os.path.isfile(archive_path):
        fail(f"missing release archive: {archive_path}")
    verify_external_sha256(archive_path)

    expected_top = spec["top_dir"]
    seen_paths = set()
    regular_files = {}  # filename_under_top -> bytes

    try:
        tf = tarfile.open(archive_path, mode="r:gz")
    except Exception as exc:
        fail(f"unable to open tar.gz archive {archive_path}: {exc}")

    with tf:
        members = tf.getmembers()
        if not members:
            fail(f"archive {archive_path} is empty")
        for m in members:
            parts = parse_safe_member_parts(m.name, m.isdir(), archive_path)
            if parts is None:
                continue
            norm = "/".join(parts)
            if norm in seen_paths:
                fail(f"duplicate archive member path in {archive_path}: '{norm}'")
            seen_paths.add(norm)

            if m.isdir():
                if parts != [expected_top]:
                    fail(
                        f"unexpected directory '{norm}' in {archive_path} "
                        f"(expected flat top-level directory '{expected_top}' only)"
                    )
                continue

            if not m.isfile():
                fail(f"unsupported non-regular archive entry type for '{m.name}' in {archive_path}")

            # Enforce flat layout directly inside expected_top/.
            if len(parts) != 2 or parts[0] != expected_top:
                fail(
                    f"archive member '{m.name}' violates flat top-level layout "
                    f"'{expected_top}/<file>' in {archive_path}"
                )

            rel = parts[1]
            extracted = tf.extractfile(m)
            if extracted is None:
                fail(f"could not read regular file '{m.name}' from {archive_path}")
            regular_files[rel] = extracted.read()

    if "PACKAGE_SHA256SUMS.txt" not in regular_files:
        fail(f"missing internal PACKAGE_SHA256SUMS.txt in {archive_path}")

    manifest_raw = regular_files["PACKAGE_SHA256SUMS.txt"].decode("utf-8", errors="strict")
    manifest_entries = {}
    for idx, line in enumerate(manifest_raw.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            fail(f"blank line in PACKAGE_SHA256SUMS.txt at line {idx} in {archive_path}")
        parts = re.split(r"\s+", stripped, maxsplit=1)
        if len(parts) != 2:
            fail(f"malformed manifest line {idx} in {archive_path}")
        digest, rel_path = parts[0].lower(), parts[1].lstrip("*")
        if not HEX64_RE.match(digest):
            fail(f"invalid SHA-256 digest at line {idx} of PACKAGE_SHA256SUMS.txt in {archive_path}")
        if "/" in rel_path or "\\" in rel_path or rel_path in ("", ".", ".."):
            fail(f"unsafe or nested manifest path '{rel_path}' at line {idx} in {archive_path}")
        if rel_path == "PACKAGE_SHA256SUMS.txt":
            fail(f"PACKAGE_SHA256SUMS.txt must not list itself in {archive_path}")
        if rel_path in manifest_entries:
            fail(f"duplicate manifest entry '{rel_path}' in {archive_path}")
        manifest_entries[rel_path] = digest

    packaged_non_manifest = set(regular_files.keys()) - {"PACKAGE_SHA256SUMS.txt"}
    manifest_set = set(manifest_entries.keys())

    missing_files = sorted(manifest_set - packaged_non_manifest)
    if missing_files:
        fail(f"manifest lists missing file(s) in {archive_path}: {missing_files}")

    unlisted_files = sorted(packaged_non_manifest - manifest_set)
    if unlisted_files:
        fail(f"archive contains unlisted extra file(s) in {archive_path}: {unlisted_files}")

    for rel_path, expected_digest in sorted(manifest_entries.items()):
        actual_digest = sha256_bytes(regular_files[rel_path])
        if actual_digest != expected_digest:
            fail(f"checksum mismatch for '{rel_path}' in {archive_path}: expected {expected_digest}, got {actual_digest}")

    # Enforce exact distribution layout for native and WASM packages.
    if spec["exact_files"] is not None:
        if packaged_non_manifest != spec["exact_files"]:
            missing_req = sorted(spec["exact_files"] - packaged_non_manifest)
            extra_req = sorted(packaged_non_manifest - spec["exact_files"])
            fail(
                f"distribution {archive_path} does not match exact native layout "
                f"(missing={missing_req}, unexpected={extra_req})"
            )
    else:
        if "package.json" not in packaged_non_manifest:
            fail(f"WASM distribution {archive_path} is missing required package.json metadata")
        has_wasm = any(f.endswith(".wasm") for f in packaged_non_manifest)
        has_js = any(f.endswith(".js") for f in packaged_non_manifest)
        if not (has_wasm and has_js):
            fail(f"WASM distribution {archive_path} must contain both .wasm and .js artifacts")
        bad_wasm_files = sorted(
            f for f in packaged_non_manifest
            if not f.endswith(WASM_ALLOWED_EXTS) and f != ".gitignore"
        )
        if bad_wasm_files:
            fail(f"WASM distribution {archive_path} contains unexpected file(s): {bad_wasm_files}")

    print(f"OK: {os.path.basename(archive_path)} ({len(packaged_non_manifest)} files verified, exact layout & manifest complete)")


if mode == "dir":
    if not os.path.isdir(assets_dir):
        fail(f"release assets directory does not exist: {assets_dir}")
    actual_files = set(os.listdir(assets_dir))
    expected_files = set()
    for name in EXPECTED_DISTRIBUTIONS:
        expected_files.add(name)
        expected_files.add(name + ".sha256")
    missing_assets = sorted(expected_files - actual_files)
    if missing_assets:
        fail(f"missing required release asset(s): {missing_assets}")
    unexpected_assets = sorted(actual_files - expected_files)
    if unexpected_assets:
        fail(f"unexpected extra release asset(s): {unexpected_assets}")
    for name, spec in sorted(EXPECTED_DISTRIBUTIONS.items()):
        verify_archive(os.path.join(assets_dir, name), spec)
    print(f"PASS: all {len(EXPECTED_DISTRIBUTIONS)} release archives and manifests verified.")
elif mode == "single":
    if single_kind not in KIND_SPEC:
        fail(f"invalid --kind '{single_kind}' (expected one of {sorted(KIND_SPEC.keys())})")
    verify_archive(single_archive, KIND_SPEC[single_kind])
    print("PASS: single release archive verified.")
else:
    fail(f"unknown mode '{mode}'")
PYEOF
