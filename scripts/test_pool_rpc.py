#!/usr/bin/env python3
"""Smoke-test Korsis external pool RPC endpoints against a running local node."""
import argparse, json, struct, urllib.error, urllib.request

def get_json(url: str):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

def post_json(url: str, payload: dict):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--rpc", default="http://127.0.0.1:8545")
    p.add_argument("--miner", default="krss1_" + "11" * 32)
    args = p.parse_args()
    base = args.rpc.rstrip("/")

    st_bad, _ = get_json(f"{base}/api/v1/block-template/not_a_valid_addr")
    assert st_bad == 400, f"Expected 400 for invalid addr, got {st_bad}"
    print("[PASS] GET /api/v1/block-template rejected invalid miner address (400)")

    st, tpl = get_json(f"{base}/api/v1/block-template/{args.miner}")
    assert st == 200 and "header_bincode_hex" in tpl and "pow_params" in tpl, f"Unexpected template: {st} {tpl}"
    raw = bytes.fromhex(tpl["header_bincode_hex"])
    ts_off = tpl["timestamp_offset"]
    nonce_off = tpl["nonce_offset"]
    assert struct.unpack_from("<Q", raw, ts_off)[0] == tpl["header"]["timestamp"], "timestamp_offset mismatch"
    assert struct.unpack_from("<Q", raw, nonce_off)[0] == tpl["header"]["nonce"], "nonce_offset mismatch"
    salt = bytes.fromhex(tpl["pow_params"]["salt_hex"])
    assert len(salt) == 16 and salt[:8] == bytes(tpl["header"]["prev_hash"][:8]), "salt_hex mismatch"
    print(
        f"[PASS] GET /api/v1/block-template -> height={tpl['header']['height']}, "
        f"header_len={len(raw)}B, ts_off={ts_off}, nonce_off={nonce_off}, "
        f"target={tpl['pow_params']['target_hex'][:16]}..."
    )

    bad_block = {"header": tpl["header"], "pow_hash": [255] * 32, "transactions": tpl["transactions"]}
    code, res = post_json(f"{base}/api/v1/submit-block", bad_block)
    assert code == 400 and res.get("accepted") is False and res.get("code") == "invalid_pow", f"Unexpected: {code} {res}"
    print(f"[PASS] POST /api/v1/submit-block rejected invalid PoW ({code}, code={res.get('code')})")

if __name__ == "__main__":
    main()
