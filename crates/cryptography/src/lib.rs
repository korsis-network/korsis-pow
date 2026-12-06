use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{
    SerDes as Fips205SerDes, Signer as Fips205Signer, Verifier as Fips205Verifier,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;

pub const DOMAIN_CTX_TX: &[u8] = b"KORSIS-POW-TX-V1";
pub const DOMAIN_CTX_P2P_SERVER: &[u8] = b"KORSIS-P2P-SRV-SIG-V1";
pub const DOMAIN_CTX_P2P_CLIENT: &[u8] = b"KORSIS-P2P-CLI-SIG-V1";
const DOMAIN_CTX_KEYCHECK: &[u8] = b"KORSIS-KEYCHECK-V1";
const KEYPAIR_CONSISTENCY_PROBE: &[u8] = b"KORSIS-KEYPAIR-CONSISTENCY-CHECK-V1";
const MAX_FIPS_CTX_LEN: usize = 255;

pub const SLH_DSA_PK_LEN: usize = slh_dsa_sha2_128s::PK_LEN;
pub const SLH_DSA_SK_LEN: usize = slh_dsa_sha2_128s::SK_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AlgorithmId {
    MlDsa65 = 0x01,
    SlhDsaSha2_128s = 0x02,
}

impl AlgorithmId {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Result<Self, CryptoError> {
        match v {
            0x01 => Ok(Self::MlDsa65),
            0x02 => Ok(Self::SlhDsaSha2_128s),
            _ => Err(CryptoError::UnsupportedAlgorithm),
        }
    }
}

impl Serialize for AlgorithmId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.to_u8())
    }
}

impl<'de> Deserialize<'de> for AlgorithmId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AlgorithmIdVisitor;
        impl serde::de::Visitor<'_> for AlgorithmIdVisitor {
            type Value = AlgorithmId;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 1-byte AlgorithmId (0x01 = ML-DSA-65, 0x02 = SLH-DSA-SHA2-128s)")
            }

            fn visit_u8<E: serde::de::Error>(self, v: u8) -> Result<Self::Value, E> {
                AlgorithmId::from_u8(v)
                    .map_err(|_| E::invalid_value(serde::de::Unexpected::Unsigned(v as u64), &self))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u8::try_from(v)
                    .ok()
                    .and_then(|b| AlgorithmId::from_u8(b).ok())
                    .ok_or_else(|| E::invalid_value(serde::de::Unexpected::Unsigned(v), &self))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "MlDsa65" => Ok(AlgorithmId::MlDsa65),
                    "SlhDsaSha2_128s" => Ok(AlgorithmId::SlhDsaSha2_128s),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Str(v), &self)),
                }
            }
        }
        deserializer.deserialize_u8(AlgorithmIdVisitor)
    }
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key generation failed")]
    KeyGenFailed,
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid signature encoding")]
    InvalidSignature,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("signing failed")]
    SigningFailed,
    #[error("algorithm not activated")]
    UnsupportedAlgorithm,
    #[error("invalid signing context length (max 255 bytes)")]
    InvalidContextLength,
    #[error("public key does not match secret key")]
    MismatchedKeypair,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub struct Address(pub [u8; 32]);

impl Address {
    pub fn from_public_key(pk: &PublicKeyEnvelope) -> Self {
        let mut h = Sha3_256::new();
        h.update([pk.algorithm.to_u8()]);
        h.update(&pk.bytes);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        Address(arr)
    }

    pub fn to_krss_string(&self) -> String {
        format!("krss1_{}", hex::encode(self.0))
    }

    pub fn from_krss_string(s: &str) -> Result<Self, CryptoError> {
        let stripped = s
            .strip_prefix("krss1_")
            .ok_or(CryptoError::InvalidPublicKey)?;
        // O(1) length and strict lowercase ASCII hex check BEFORE any allocation.
        if stripped.len() != 64
            || !stripped
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(CryptoError::InvalidPublicKey);
        }
        let mut arr = [0u8; 32];
        hex::decode_to_slice(stripped, &mut arr).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Address(arr))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyEnvelope {
    pub algorithm: AlgorithmId,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEnvelope {
    pub algorithm: AlgorithmId,
    pub bytes: Vec<u8>,
}

pub struct Keypair {
    pk: ml_dsa_65::PublicKey,
    sk: ml_dsa_65::PrivateKey,
}

impl Keypair {
    pub fn generate_ml_dsa_65() -> Result<Self, CryptoError> {
        let (pk, sk) = ml_dsa_65::try_keygen().map_err(|_| CryptoError::KeyGenFailed)?;
        Ok(Self { pk, sk })
    }

    /// Deterministically derive a FIPS 204 ML-DSA-65 keypair from a 32-byte master seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self { pk, sk }
    }

    /// Derive a domain-separated child seed for account index `index`.
    pub fn derive_account_seed(master_seed: &[u8; 32], index: u32) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"KORSIS-HD-MLDSA65-V1");
        h.update(master_seed);
        h.update(index.to_le_bytes());
        h.finalize().into()
    }

    pub fn from_raw_bytes(
        pk_bytes: [u8; ml_dsa_65::PK_LEN],
        sk_bytes: [u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, CryptoError> {
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes)
            .map_err(|_| CryptoError::SigningFailed)?;
        let kp = Self { pk, sk };
        let probe_sig = kp.sign_with_context(KEYPAIR_CONSISTENCY_PROBE, DOMAIN_CTX_KEYCHECK)?;
        verify_signature_with_context(
            &kp.public_key_envelope(),
            KEYPAIR_CONSISTENCY_PROBE,
            &probe_sig,
            DOMAIN_CTX_KEYCHECK,
        )
        .map_err(|_| CryptoError::MismatchedKeypair)?;
        Ok(kp)
    }

    pub fn export_raw_bytes(&self) -> ([u8; ml_dsa_65::PK_LEN], [u8; ml_dsa_65::SK_LEN]) {
        (self.pk.clone().into_bytes(), self.sk.clone().into_bytes())
    }

    pub fn public_key_envelope(&self) -> PublicKeyEnvelope {
        PublicKeyEnvelope {
            algorithm: AlgorithmId::MlDsa65,
            bytes: self.pk.clone().into_bytes().to_vec(),
        }
    }

    pub fn address(&self) -> Address {
        Address::from_public_key(&self.public_key_envelope())
    }

    pub fn sign(&self, message: &[u8]) -> Result<SignatureEnvelope, CryptoError> {
        self.sign_with_context(message, DOMAIN_CTX_TX)
    }

    pub fn sign_with_context(
        &self,
        message: &[u8],
        ctx: &[u8],
    ) -> Result<SignatureEnvelope, CryptoError> {
        if ctx.len() > MAX_FIPS_CTX_LEN {
            return Err(CryptoError::InvalidContextLength);
        }
        let sig = self
            .sk
            .try_sign(message, ctx)
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(SignatureEnvelope {
            algorithm: AlgorithmId::MlDsa65,
            bytes: sig.to_vec(),
        })
    }
}

/// Hash-based post-quantum fallback keypair (NIST FIPS 205 SLH-DSA-SHA2-128s).
pub struct SlhDsaKeypair {
    pk: slh_dsa_sha2_128s::PublicKey,
    sk: slh_dsa_sha2_128s::PrivateKey,
}

impl SlhDsaKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let (pk, sk) = slh_dsa_sha2_128s::try_keygen().map_err(|_| CryptoError::KeyGenFailed)?;
        Ok(Self { pk, sk })
    }

    pub fn from_raw_bytes(
        pk_bytes: [u8; slh_dsa_sha2_128s::PK_LEN],
        sk_bytes: [u8; slh_dsa_sha2_128s::SK_LEN],
    ) -> Result<Self, CryptoError> {
        if sk_bytes[32..64] != pk_bytes[..32] {
            return Err(CryptoError::MismatchedKeypair);
        }
        let pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_bytes)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(sk_bytes)
            .map_err(|_| CryptoError::SigningFailed)?;
        let kp = Self { pk, sk };
        let probe_sig = kp.sign_with_context(KEYPAIR_CONSISTENCY_PROBE, DOMAIN_CTX_KEYCHECK)?;
        verify_signature_with_context(
            &kp.public_key_envelope(),
            KEYPAIR_CONSISTENCY_PROBE,
            &probe_sig,
            DOMAIN_CTX_KEYCHECK,
        )
        .map_err(|_| CryptoError::MismatchedKeypair)?;
        Ok(kp)
    }

    pub fn export_raw_bytes(
        &self,
    ) -> (
        [u8; slh_dsa_sha2_128s::PK_LEN],
        [u8; slh_dsa_sha2_128s::SK_LEN],
    ) {
        (self.pk.clone().into_bytes(), self.sk.clone().into_bytes())
    }

    pub fn public_key_envelope(&self) -> PublicKeyEnvelope {
        PublicKeyEnvelope {
            algorithm: AlgorithmId::SlhDsaSha2_128s,
            bytes: self.pk.clone().into_bytes().to_vec(),
        }
    }

    pub fn address(&self) -> Address {
        Address::from_public_key(&self.public_key_envelope())
    }

    pub fn sign(&self, message: &[u8]) -> Result<SignatureEnvelope, CryptoError> {
        self.sign_with_context(message, DOMAIN_CTX_TX)
    }

    pub fn sign_with_context(
        &self,
        message: &[u8],
        ctx: &[u8],
    ) -> Result<SignatureEnvelope, CryptoError> {
        if ctx.len() > MAX_FIPS_CTX_LEN {
            return Err(CryptoError::InvalidContextLength);
        }
        let sig = self
            .sk
            .try_sign(message, ctx, true)
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(SignatureEnvelope {
            algorithm: AlgorithmId::SlhDsaSha2_128s,
            bytes: sig.to_vec(),
        })
    }
}

pub fn verify_signature(
    pk_env: &PublicKeyEnvelope,
    message: &[u8],
    sig_env: &SignatureEnvelope,
) -> Result<(), CryptoError> {
    verify_signature_with_context(pk_env, message, sig_env, DOMAIN_CTX_TX)
}

pub fn verify_signature_with_context(
    pk_env: &PublicKeyEnvelope,
    message: &[u8],
    sig_env: &SignatureEnvelope,
    ctx: &[u8],
) -> Result<(), CryptoError> {
    if ctx.len() > MAX_FIPS_CTX_LEN {
        return Err(CryptoError::InvalidContextLength);
    }
    if pk_env.algorithm != sig_env.algorithm {
        return Err(CryptoError::VerificationFailed);
    }
    match pk_env.algorithm {
        AlgorithmId::MlDsa65 => {
            if pk_env.bytes.len() != ml_dsa_65::PK_LEN {
                return Err(CryptoError::InvalidPublicKey);
            }
            if sig_env.bytes.len() != ml_dsa_65::SIG_LEN {
                return Err(CryptoError::InvalidSignature);
            }
            let pk_bytes: [u8; ml_dsa_65::PK_LEN] = pk_env
                .bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            let sig_bytes: [u8; ml_dsa_65::SIG_LEN] = sig_env
                .bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidSignature)?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            if pk.verify(message, &sig_bytes, ctx) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        AlgorithmId::SlhDsaSha2_128s => {
            if pk_env.bytes.len() != slh_dsa_sha2_128s::PK_LEN {
                return Err(CryptoError::InvalidPublicKey);
            }
            if sig_env.bytes.len() != slh_dsa_sha2_128s::SIG_LEN {
                return Err(CryptoError::InvalidSignature);
            }
            let pk_bytes: [u8; slh_dsa_sha2_128s::PK_LEN] = pk_env
                .bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            let sig_bytes: [u8; slh_dsa_sha2_128s::SIG_LEN] =
                sig_env
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidSignature)?;
            let pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_bytes)
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            if pk.verify(message, &sig_bytes, ctx) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fips204_mldsa65() {
        let kp = Keypair::generate_ml_dsa_65().unwrap();
        let sig = kp.sign(b"korsis-pow").unwrap();
        assert!(verify_signature(&kp.public_key_envelope(), b"korsis-pow", &sig).is_ok());
        assert!(verify_signature(&kp.public_key_envelope(), b"bad", &sig).is_err());
    }

    #[test]
    fn test_context_domain_separation() {
        let kp = Keypair::generate_ml_dsa_65().unwrap();
        let srv_sig = kp
            .sign_with_context(b"handshake", DOMAIN_CTX_P2P_SERVER)
            .unwrap();
        assert!(verify_signature_with_context(
            &kp.public_key_envelope(),
            b"handshake",
            &srv_sig,
            DOMAIN_CTX_P2P_SERVER
        )
        .is_ok());
        assert!(verify_signature(&kp.public_key_envelope(), b"handshake", &srv_sig).is_err());
        assert!(verify_signature_with_context(
            &kp.public_key_envelope(),
            b"handshake",
            &srv_sig,
            DOMAIN_CTX_P2P_CLIENT
        )
        .is_err());
        assert!(kp.sign_with_context(b"x", &[0u8; 256]).is_err());
    }

    #[test]
    fn test_address_strict_lowercase_hex() {
        let kp = Keypair::generate_ml_dsa_65().unwrap();
        let addr_str = kp.address().to_krss_string();
        assert_eq!(Address::from_krss_string(&addr_str).unwrap(), kp.address());
        let upper = format!("krss1_{}", addr_str[6..].to_uppercase());
        assert!(Address::from_krss_string(&upper).is_err());
        assert!(Address::from_krss_string("krss1_abcd").is_err());
        let huge = format!("krss1_{}", "a".repeat(10_000));
        assert!(Address::from_krss_string(&huge).is_err());
    }

    #[test]
    fn test_from_raw_bytes_rejects_mismatched_keypair() {
        let kp1 = Keypair::generate_ml_dsa_65().unwrap();
        let kp2 = Keypair::generate_ml_dsa_65().unwrap();
        let (pk1, _sk1) = kp1.export_raw_bytes();
        let (_pk2, sk2) = kp2.export_raw_bytes();
        assert!(Keypair::from_raw_bytes(pk1, sk2).is_err());

        let s1 = SlhDsaKeypair::generate().unwrap();
        let s2 = SlhDsaKeypair::generate().unwrap();
        let (spk1, _) = s1.export_raw_bytes();
        let (_, ssk2) = s2.export_raw_bytes();
        assert!(SlhDsaKeypair::from_raw_bytes(spk1, ssk2).is_err());
    }

    #[test]
    fn test_deterministic_seed_derivation() {
        let master = [0x42u8; 32];
        let s0 = Keypair::derive_account_seed(&master, 0);
        let s1 = Keypair::derive_account_seed(&master, 1);
        assert_ne!(s0, s1);
        let kp_a = Keypair::from_seed(&s0);
        let kp_b = Keypair::from_seed(&s0);
        assert_eq!(kp_a.address(), kp_b.address());
        let sig = kp_a.sign(b"hd-test").unwrap();
        assert!(verify_signature(&kp_b.public_key_envelope(), b"hd-test", &sig).is_ok());
    }

    #[test]
    fn test_fips205_slh_dsa_sha2_128s() {
        let kp = SlhDsaKeypair::generate().unwrap();
        let (pk_raw, sk_raw) = kp.export_raw_bytes();
        let restored = SlhDsaKeypair::from_raw_bytes(pk_raw, sk_raw).unwrap();
        assert_eq!(kp.address(), restored.address());
        let sig = restored.sign(b"korsis-slh-dsa").unwrap();
        assert!(verify_signature(&kp.public_key_envelope(), b"korsis-slh-dsa", &sig).is_ok());
        assert!(verify_signature(&kp.public_key_envelope(), b"tampered", &sig).is_err());
    }

    #[test]
    fn test_canonical_encoding_and_cross_alg_rejection() {
        let ml = Keypair::generate_ml_dsa_65().unwrap();
        let slh = SlhDsaKeypair::generate().unwrap();
        let msg = b"korsis-canonical-check";

        let ml_sig = ml.sign(msg).unwrap();
        let slh_sig = slh.sign(msg).unwrap();

        assert!(verify_signature(&ml.public_key_envelope(), msg, &slh_sig).is_err());
        assert!(verify_signature(&slh.public_key_envelope(), msg, &ml_sig).is_err());

        let mut padded_pk = ml.public_key_envelope();
        padded_pk.bytes.push(0x00);
        assert!(verify_signature(&padded_pk, msg, &ml_sig).is_err());

        let mut truncated_sig = ml_sig.clone();
        truncated_sig.bytes.pop();
        assert!(verify_signature(&ml.public_key_envelope(), msg, &truncated_sig).is_err());

        let mut flipped_sig = ml_sig;
        flipped_sig.bytes[0] ^= 0x01;
        assert!(verify_signature(&ml.public_key_envelope(), msg, &flipped_sig).is_err());
    }
}
