#!/usr/bin/env bash
set -euo pipefail

# Deterministic regression suite for scripts/verify_release_artifacts.sh
# Covers all 15 positive and negative package verification scenarios.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERIFIER="$ROOT_DIR/scripts/verify_release_artifacts.sh"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/korsis-verify-pkg-test.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

python3 - "$TMP_DIR" "$VERIFIER" <<'PYEOF'
import hashlib
import io
import os
import subprocess
import sys
import tarfile

tmp_dir, verifier = sys.argv[1:3]

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def write_archive(archive_path: str, members: list, write_sha: bool = True, custom_sha_line: str = None) -> None:
    with tarfile.open(archive_path, "w:gz") as tf:
        for entry in members:
            kind = entry[0]
            if kind == "file":
                _, name, data = entry
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                _, name, target = entry
                info = tarfile.TarInfo(name=name)
                info.type = tarfile.SYMTYPE
                info.linkname = target
                tf.addfile(info)
            elif kind == "dir":
                _, name = entry
                info = tarfile.TarInfo(name=name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tf.addfile(info)
    if write_sha:
        with open(archive_path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        line = custom_sha_line if custom_sha_line is not None else f"{digest}  {os.path.basename(archive_path)}\n"
        with open(archive_path + ".sha256", "w", encoding="utf-8") as f:
            f.write(line)

def make_valid_files(top_dir: str, file_map: dict, include_manifest: bool = True, extra_manifest_lines: list = None, omit_from_manifest: set = None):
    omit = omit_from_manifest or set()
    members = [("dir", top_dir)]
    manifest_lines = []
    for rel, data in sorted(file_map.items()):
        members.append(("file", f"{top_dir}/{rel}", data))
        if rel not in omit:
            manifest_lines.append(f"{sha256_bytes(data)}  {rel}")
    if extra_manifest_lines:
        manifest_lines.extend(extra_manifest_lines)
    if include_manifest:
        members.append(("file", f"{top_dir}/PACKAGE_SHA256SUMS.txt", ("\n".join(manifest_lines) + "\n").encode()))
    return members

def run_verifier(*args):
    return subprocess.run(["bash", verifier, *args], capture_output=True, text=True)

def build_full_valid_dir(d: str):
    os.makedirs(d, exist_ok=True)
    native_common = {
        "README.md": b"readme\n",
        "LICENSE": b"apache-2.0\n",
        "MAINNET_LAUNCH.md": b"launch\n",
    }
    for name, top, ext in [
        ("korsis-macos-apple-silicon.tar.gz", "korsis-macos-apple-silicon", ""),
        ("korsis-linux-x86_64.tar.gz", "korsis-linux-x86_64", ""),
        ("korsis-windows-x86_64.tar.gz", "korsis-windows-x86_64", ".exe"),
    ]:
        fmap = dict(native_common)
        fmap[f"korsis-node{ext}"] = b"node-bin"
        fmap[f"korsis-wallet{ext}"] = b"wallet-bin"
        write_archive(os.path.join(d, name), make_valid_files(top, fmap))
    wasm_map = {
        "korsis_wasm_wallet_bg.wasm": b"\x00asm\x01\x00\x00\x00",
        "korsis_wasm_wallet.js": b"export function init() {}\n",
        "package.json": b'{"name":"korsis-wasm-wallet"}\n',
    }
    write_archive(os.path.join(d, "korsis-wasm-wallet.tar.gz"), make_valid_files("pkg", wasm_map))

passed = 0

# 1. Valid complete 4-archive release directory
d1 = os.path.join(tmp_dir, "valid_all")
build_full_valid_dir(d1)
r = run_verifier("--dir", d1)
assert r.returncode == 0, f"[1] expected PASS, got: {r.stderr}"
passed += 1

# 2. Modified file inside archive
fmap_native = {
    "korsis-node": b"node-bin",
    "korsis-wallet": b"wallet-bin",
    "README.md": b"readme\n",
    "LICENSE": b"apache-2.0\n",
    "MAINNET_LAUNCH.md": b"launch\n",
}
p2 = os.path.join(tmp_dir, "korsis-linux-x86_64.tar.gz")
m2 = make_valid_files("korsis-linux-x86_64", fmap_native)
m2 = [("file", n, b"TAMPERED" if n.endswith("korsis-node") else d) if k == "file" else (k, n) for (k, n, *rest) in m2 for d in (rest or [None])]
write_archive(p2, m2)
assert run_verifier("--archive", p2, "--kind", "native-linux").returncode != 0, "[2] modified file must FAIL"
passed += 1

# 3. Missing listed file
p3 = os.path.join(tmp_dir, "missing_file.tar.gz")
m3 = make_valid_files("korsis-linux-x86_64", fmap_native, extra_manifest_lines=[f"{'a'*64}  ghost.txt"])
write_archive(p3, m3)
assert run_verifier("--archive", p3, "--kind", "native-linux").returncode != 0, "[3] missing listed file must FAIL"
passed += 1

# 4. Unlisted additional file
p4 = os.path.join(tmp_dir, "unlisted_file.tar.gz")
fmap4 = dict(fmap_native)
fmap4["sneaky.txt"] = b"unlisted"
m4 = make_valid_files("korsis-linux-x86_64", fmap4, omit_from_manifest={"sneaky.txt"})
write_archive(p4, m4)
assert run_verifier("--archive", p4, "--kind", "native-linux").returncode != 0, "[4] unlisted additional file must FAIL"
passed += 1

# 5. Duplicate checksum entry in manifest
p5 = os.path.join(tmp_dir, "dup_manifest.tar.gz")
m5 = make_valid_files("korsis-linux-x86_64", fmap_native, extra_manifest_lines=[f"{sha256_bytes(fmap_native['README.md'])}  README.md"])
write_archive(p5, m5)
assert run_verifier("--archive", p5, "--kind", "native-linux").returncode != 0, "[5] duplicate checksum entry must FAIL"
passed += 1

# 6. Duplicate archive member
p6 = os.path.join(tmp_dir, "dup_member.tar.gz")
m6 = make_valid_files("korsis-linux-x86_64", fmap_native)
m6.append(("file", "korsis-linux-x86_64/README.md", b"readme\n"))
write_archive(p6, m6)
assert run_verifier("--archive", p6, "--kind", "native-linux").returncode != 0, "[6] duplicate archive member must FAIL"
passed += 1

# 7. Missing internal manifest
p7 = os.path.join(tmp_dir, "no_manifest.tar.gz")
m7 = make_valid_files("korsis-linux-x86_64", fmap_native, include_manifest=False)
write_archive(p7, m7)
assert run_verifier("--archive", p7, "--kind", "native-linux").returncode != 0, "[7] missing manifest must FAIL"
passed += 1

# 8. Invalid external .sha256 checksum
p8 = os.path.join(tmp_dir, "bad_ext_sha.tar.gz")
write_archive(p8, make_valid_files("korsis-linux-x86_64", fmap_native), custom_sha_line=f"{'0'*64}  bad_ext_sha.tar.gz\n")
assert run_verifier("--archive", p8, "--kind", "native-linux").returncode != 0, "[8] invalid external checksum must FAIL"
passed += 1

# 9. Unsafe archive paths (traversal '..', './../evil', './/etc/passwd', absolute '/tmp/abs.txt')
for tag, bad_path in [
    ("9a", "korsis-linux-x86_64/../evil.txt"),
    ("9b", "/tmp/abs.txt"),
    ("9c", "./../korsis-linux-x86_64/README.md"),
    ("9d", ".//etc/passwd"),
    ("9e", "././korsis-linux-x86_64/README.md"),
]:
    p9 = os.path.join(tmp_dir, f"unsafe_{tag}.tar.gz")
    m9 = make_valid_files("korsis-linux-x86_64", fmap_native)
    m9.append(("file", bad_path, b"x"))
    write_archive(p9, m9)
    assert run_verifier("--archive", p9, "--kind", "native-linux").returncode != 0, f"[{tag}] unsafe path '{bad_path}' must FAIL"
passed += 1

# 10. Unexpected archive entry type (symlink)
p10 = os.path.join(tmp_dir, "symlink.tar.gz")
m10 = make_valid_files("korsis-linux-x86_64", fmap_native)
m10.append(("symlink", "korsis-linux-x86_64/link", "/etc/passwd"))
write_archive(p10, m10)
assert run_verifier("--archive", p10, "--kind", "native-linux").returncode != 0, "[10] symlink entry must FAIL"
passed += 1

# 11. Incorrect distribution structure (wrong top-level dir, extra/missing dir assets)
p11 = os.path.join(tmp_dir, "wrong_top.tar.gz")
write_archive(p11, make_valid_files("wrong-dir-name", fmap_native))
assert run_verifier("--archive", p11, "--kind", "native-linux").returncode != 0, "[11a] wrong top-level dir must FAIL"

d11b = os.path.join(tmp_dir, "extra_asset_dir")
build_full_valid_dir(d11b)
with open(os.path.join(d11b, "unexpected.tar.gz"), "wb") as f:
    f.write(b"junk")
assert run_verifier("--dir", d11b).returncode != 0, "[11b] unexpected extra asset must FAIL"

d11c = os.path.join(tmp_dir, "missing_asset_dir")
build_full_valid_dir(d11c)
os.remove(os.path.join(d11c, "korsis-wasm-wallet.tar.gz.sha256"))
assert run_verifier("--dir", d11c).returncode != 0, "[11c] missing checksum file must FAIL"
passed += 1

# 12. Extra file in native package even if listed in PACKAGE_SHA256SUMS.txt MUST fail
p12 = os.path.join(tmp_dir, "extra_listed_native.tar.gz")
fmap12 = dict(fmap_native)
fmap12["extra_unexpected.txt"] = b"not part of documented native layout"
write_archive(p12, make_valid_files("korsis-linux-x86_64", fmap12))
assert run_verifier("--archive", p12, "--kind", "native-linux").returncode != 0, "[12] extra listed file in native layout must FAIL"
passed += 1

# 13. Nested subdirectory inside distribution MUST fail
p13 = os.path.join(tmp_dir, "nested_subdir.tar.gz")
m13 = make_valid_files("korsis-linux-x86_64", fmap_native)
m13.append(("dir", "korsis-linux-x86_64/sub"))
write_archive(p13, m13)
assert run_verifier("--archive", p13, "--kind", "native-linux").returncode != 0, "[13] nested subdir must FAIL"
passed += 1

# 14. WASM distribution missing package.json MUST fail
p14 = os.path.join(tmp_dir, "wasm_no_pkgjson.tar.gz")
wasm_no_meta = {
    "korsis_wasm_wallet_bg.wasm": b"\x00asm\x01\x00\x00\x00",
    "korsis_wasm_wallet.js": b"export function init() {}\n",
}
write_archive(p14, make_valid_files("pkg", wasm_no_meta))
assert run_verifier("--archive", p14, "--kind", "wasm").returncode != 0, "[14] WASM missing package.json must FAIL"
passed += 1

# 15. Valid single './' relative prefix in archive MUST still pass
p15 = os.path.join(tmp_dir, "valid_dotslash.tar.gz")
m15 = [("dir", "."), ("dir", "./korsis-linux-x86_64")]
manifest_lines_15 = []
for rel, data in sorted(fmap_native.items()):
    m15.append(("file", f"./korsis-linux-x86_64/{rel}", data))
    manifest_lines_15.append(f"{sha256_bytes(data)}  {rel}")
m15.append(("file", "./korsis-linux-x86_64/PACKAGE_SHA256SUMS.txt", ("\n".join(manifest_lines_15) + "\n").encode()))
write_archive(p15, m15)
r15 = run_verifier("--archive", p15, "--kind", "native-linux")
assert r15.returncode == 0, f"[15] valid single './' prefix must PASS, got: {r15.stderr}"
passed += 1

print(f"PASS: all {passed}/15 release artifact verification regression tests passed.")
PYEOF
