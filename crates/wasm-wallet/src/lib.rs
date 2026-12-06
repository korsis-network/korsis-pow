use fips204::ml_dsa_65;
use korsis_cryptography::{Address, Keypair, SlhDsaKeypair, SLH_DSA_PK_LEN, SLH_DSA_SK_LEN};
use korsis_protocol::{
    SignedTransaction, TransactionPayload, TxKind, Witness, BASE_UNIT_QUANTA, MIN_TX_FEE_QUANTA,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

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
            return Err("maximum precision is 8 decimal places".into());
        }
        format!("{:0<8}", frac_str)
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

/// Generate a deterministic NIST FIPS 204 ML-DSA-65 wallet from a 64-hex-char 256-bit seed.
#[wasm_bindgen]
pub fn derive_mldsa65_from_seed(seed_hex: &str, account_index: u32) -> Result<String, JsValue> {
    let raw = Zeroizing::new(
        hex::decode(seed_hex.trim()).map_err(|e| JsValue::from_str(&e.to_string()))?,
    );
    if raw.len() != 32 {
        return Err(JsValue::from_str("seed must be 32 bytes (64 hex chars)"));
    }
    let mut master = Zeroizing::new([0u8; 32]);
    master.copy_from_slice(&raw);
    let child = Zeroizing::new(Keypair::derive_account_seed(&master, account_index));
    let kp = Keypair::from_seed(&child);
    let (pk, raw_sk) = kp.export_raw_bytes();
    let sk = Zeroizing::new(raw_sk);
    Ok(serde_json::json!({
        "algorithm": "ML-DSA-65 (NIST FIPS 204)",
        "address": kp.address().to_krss_string(),
        "pk_hex": hex::encode(pk),
        "sk_hex": hex::encode(*sk)
    })
    .to_string())
}

/// Generate a fresh NIST FIPS 205 SLH-DSA-SHA2-128s cold-vault recovery keypair.
#[wasm_bindgen]
pub fn generate_slh_dsa_128s() -> Result<String, JsValue> {
    let kp = SlhDsaKeypair::generate().map_err(|e| JsValue::from_str(&e.to_string()))?;
    let (pk, raw_sk) = kp.export_raw_bytes();
    let sk = Zeroizing::new(raw_sk);
    Ok(serde_json::json!({
        "algorithm": "SLH-DSA-SHA2-128s (NIST FIPS 205)",
        "address": kp.address().to_krss_string(),
        "pk_hex": hex::encode(pk),
        "sk_hex": hex::encode(*sk)
    })
    .to_string())
}

/// Validate a Korsis krss1_ address.
#[wasm_bindgen]
pub fn verify_krss_address(address: &str) -> bool {
    Address::from_krss_string(address.trim()).is_ok()
}

/// Sign a KRSS transfer locally inside WebAssembly.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn sign_transfer_mldsa65(
    pk_hex: &str,
    sk_hex: &str,
    to_address: &str,
    amount_krss: &str,
    fee_quanta: u64,
    nonce: u64,
    chain_id: u64,
    omit_pubkey: bool,
) -> Result<String, JsValue> {
    if fee_quanta < MIN_TX_FEE_QUANTA {
        return Err(JsValue::from_str(&format!(
            "fee {fee_quanta} quanta is below minimum required fee ({MIN_TX_FEE_QUANTA} quanta)"
        )));
    }
    if omit_pubkey && nonce == 0 {
        return Err(JsValue::from_str(
            "omit_pubkey cannot be true when nonce == 0",
        ));
    }
    let pk_vec = hex::decode(pk_hex.trim()).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let sk_vec = Zeroizing::new(
        hex::decode(sk_hex.trim()).map_err(|e| JsValue::from_str(&e.to_string()))?,
    );
    let pk: [u8; ml_dsa_65::PK_LEN] = pk_vec
        .try_into()
        .map_err(|_| JsValue::from_str("invalid ML-DSA-65 pk length"))?;
    if sk_vec.len() != ml_dsa_65::SK_LEN {
        return Err(JsValue::from_str("invalid ML-DSA-65 sk length"));
    }
    let mut sk = Zeroizing::new([0u8; ml_dsa_65::SK_LEN]);
    sk.copy_from_slice(&sk_vec);

    let kp = Keypair::from_raw_bytes(pk, *sk).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let recipient = Address::from_krss_string(to_address.trim())
        .map_err(|_| JsValue::from_str("invalid recipient krss1_ address"))?;
    let amount = parse_krss_to_quanta(amount_krss).map_err(|e| JsValue::from_str(&e))?;

    let payload = TransactionPayload {
        chain_id,
        signer: kp.address(),
        fee: fee_quanta,
        nonce,
        kind: TxKind::Transfer { recipient, amount },
    };
    let sig = kp
        .sign(&payload.signing_hash())
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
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
    serde_json::to_string(&signed).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Sign an emergency zero-balance SLH-DSA-128s ClawbackUnvault transaction inside WebAssembly.
#[wasm_bindgen]
pub fn sign_clawback_slh_dsa(
    pk_hex: &str,
    sk_hex: &str,
    unvault_id_hex: &str,
    fee_quanta: u64,
    nonce: u64,
    chain_id: u64,
) -> Result<String, JsValue> {
    if fee_quanta < MIN_TX_FEE_QUANTA {
        return Err(JsValue::from_str(&format!(
            "fee {fee_quanta} quanta is below minimum required fee ({MIN_TX_FEE_QUANTA} quanta)"
        )));
    }
    let pk_vec = hex::decode(pk_hex.trim()).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let sk_vec = Zeroizing::new(
        hex::decode(sk_hex.trim()).map_err(|e| JsValue::from_str(&e.to_string()))?,
    );
    let pk: [u8; SLH_DSA_PK_LEN] = pk_vec
        .try_into()
        .map_err(|_| JsValue::from_str("invalid SLH-DSA pk length"))?;
    if sk_vec.len() != SLH_DSA_SK_LEN {
        return Err(JsValue::from_str("invalid SLH-DSA sk length"));
    }
    let mut sk = Zeroizing::new([0u8; SLH_DSA_SK_LEN]);
    sk.copy_from_slice(&sk_vec);

    let kp =
        SlhDsaKeypair::from_raw_bytes(pk, *sk).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let clean_id = unvault_id_hex.trim();
    let clean_id = clean_id
        .strip_prefix("0x")
        .or_else(|| clean_id.strip_prefix("0X"))
        .unwrap_or(clean_id);
    if clean_id.len() != 64 {
        return Err(JsValue::from_str("unvault_id must be 64 hex chars"));
    }
    let mut unvault_id = [0u8; 32];
    hex::decode_to_slice(clean_id, &mut unvault_id)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    let payload = TransactionPayload {
        chain_id,
        signer: kp.address(),
        fee: fee_quanta,
        nonce,
        kind: TxKind::ClawbackUnvault { unvault_id },
    };
    let sig = kp
        .sign(&payload.signing_hash())
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let signed = SignedTransaction {
        payload,
        witness: Witness {
            public_key: Some(kp.public_key_envelope()),
            signature: sig,
        },
    };
    serde_json::to_string(&signed).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_parse_krss_rejects_zero() {
        assert_eq!(parse_krss_to_quanta("1.25").unwrap(), 125_000_000);
        assert!(parse_krss_to_quanta("0").is_err());
        assert!(parse_krss_to_quanta("0.00000000").is_err());
    }
}
