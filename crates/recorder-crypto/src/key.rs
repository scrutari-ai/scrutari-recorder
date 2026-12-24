use std::fmt;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use recorder_core::hash::Sha256;
use recorder_core::hex::lower_hex;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::digest::AwsLcSha256;

const KEY_ID_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigAlg {
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
    #[serde(rename = "ed25519")]
    Ed25519,
}

impl SigAlg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87",
            Self::Ed25519 => "ed25519",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("key generation failed")]
    Generate,
    #[error("private key could not be encoded")]
    Encode,
    #[error("private key is not valid PKCS#8 for {0}")]
    Decode(&'static str),
    #[error("signing failed")]
    Sign,
}

enum KeyPairKind {
    MlDsa87(PqdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

pub struct AnchorKey {
    pair: KeyPairKind,
}

impl AnchorKey {
    pub fn generate(sig_alg: SigAlg) -> Result<Self, KeyError> {
        let pair = match sig_alg {
            SigAlg::MlDsa87 => KeyPairKind::MlDsa87(
                PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| KeyError::Generate)?,
            ),
            SigAlg::Ed25519 => {
                KeyPairKind::Ed25519(Ed25519KeyPair::generate().map_err(|_| KeyError::Generate)?)
            }
        };
        Ok(Self { pair })
    }

    pub fn from_pkcs8(sig_alg: SigAlg, der: &[u8]) -> Result<Self, KeyError> {
        let rejected = |_| KeyError::Decode(sig_alg.as_str());
        let pair = match sig_alg {
            SigAlg::MlDsa87 => KeyPairKind::MlDsa87(
                PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, der).map_err(rejected)?,
            ),
            SigAlg::Ed25519 => {
                KeyPairKind::Ed25519(Ed25519KeyPair::from_pkcs8(der).map_err(rejected)?)
            }
        };
        Ok(Self { pair })
    }

    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let der = match &self.pair {
            KeyPairKind::MlDsa87(pair) => pair
                .to_pkcs8v1()
                .map_err(|_| KeyError::Encode)?
                .as_ref()
                .to_vec(),
            KeyPairKind::Ed25519(pair) => pair
                .to_pkcs8v1()
                .map_err(|_| KeyError::Encode)?
                .as_ref()
                .to_vec(),
        };
        Ok(Zeroizing::new(der))
    }

    pub const fn sig_alg(&self) -> SigAlg {
        match self.pair {
            KeyPairKind::MlDsa87(_) => SigAlg::MlDsa87,
            KeyPairKind::Ed25519(_) => SigAlg::Ed25519,
        }
    }

    pub fn public_key(&self) -> Vec<u8> {
        match &self.pair {
            KeyPairKind::MlDsa87(pair) => pair.public_key().as_ref().to_vec(),
            KeyPairKind::Ed25519(pair) => pair.public_key().as_ref().to_vec(),
        }
    }

    pub fn key_id(&self) -> String {
        key_id_for_public_key(&self.public_key())
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        match &self.pair {
            KeyPairKind::MlDsa87(pair) => {
                let mut signature = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
                let written = pair
                    .sign(message, &mut signature)
                    .map_err(|_| KeyError::Sign)?;
                signature.truncate(written);
                Ok(signature)
            }
            KeyPairKind::Ed25519(pair) => Ok(pair.sign(message).as_ref().to_vec()),
        }
    }
}

impl fmt::Debug for AnchorKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnchorKey")
            .field("sig_alg", &self.sig_alg().as_str())
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

pub fn key_id_for_public_key(public_key: &[u8]) -> String {
    let digest = AwsLcSha256.sha256(public_key);
    lower_hex(digest.get(..KEY_ID_BYTES).unwrap_or(&digest))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ED25519, ML_DSA_87, UnparsedPublicKey};

    use super::{AnchorKey, KeyError, SigAlg, key_id_for_public_key};

    const MESSAGE: [u8; 32] = [7u8; 32];

    fn verifies(key: &AnchorKey, signature: &[u8]) -> bool {
        let public_key = key.public_key();
        match key.sig_alg() {
            SigAlg::MlDsa87 => UnparsedPublicKey::new(&ML_DSA_87, &public_key)
                .verify(&MESSAGE, signature)
                .is_ok(),
            SigAlg::Ed25519 => UnparsedPublicKey::new(&ED25519, &public_key)
                .verify(&MESSAGE, signature)
                .is_ok(),
        }
    }

    #[test]
    fn generated_keys_sign_and_verify() {
        for (sig_alg, public_len, signature_len) in
            [(SigAlg::MlDsa87, 2_592, 4_627), (SigAlg::Ed25519, 32, 64)]
        {
            let key = AnchorKey::generate(sig_alg).unwrap();
            let signature = key.sign(&MESSAGE).unwrap();
            assert_eq!(key.sig_alg(), sig_alg);
            assert_eq!(key.public_key().len(), public_len);
            assert_eq!(signature.len(), signature_len);
            assert!(verifies(&key, &signature));
            let mut altered = signature;
            altered[10] ^= 1;
            assert!(!verifies(&key, &altered));
        }
    }

    #[test]
    fn a_key_survives_a_pkcs8_round_trip() {
        for sig_alg in [SigAlg::MlDsa87, SigAlg::Ed25519] {
            let key = AnchorKey::generate(sig_alg).unwrap();
            let restored = AnchorKey::from_pkcs8(sig_alg, &key.to_pkcs8().unwrap()).unwrap();
            assert_eq!(restored.public_key(), key.public_key());
            assert_eq!(restored.key_id(), key.key_id());
            assert!(verifies(&key, &restored.sign(&MESSAGE).unwrap()));
        }
    }

    #[test]
    fn a_key_is_refused_under_the_wrong_algorithm() {
        let ed25519 = AnchorKey::generate(SigAlg::Ed25519)
            .unwrap()
            .to_pkcs8()
            .unwrap();
        assert_eq!(
            AnchorKey::from_pkcs8(SigAlg::MlDsa87, &ed25519).unwrap_err(),
            KeyError::Decode("ML-DSA-87")
        );
        assert_eq!(
            AnchorKey::from_pkcs8(SigAlg::Ed25519, b"not a key").unwrap_err(),
            KeyError::Decode("ed25519")
        );
    }

    #[test]
    fn the_key_id_is_the_first_eight_bytes_of_the_public_key_hash() {
        assert_eq!(key_id_for_public_key(b"abc"), "ba7816bf8f01cfea");
        let key = AnchorKey::generate(SigAlg::Ed25519).unwrap();
        assert_eq!(key.key_id().len(), 16);
        assert_eq!(key.key_id(), key_id_for_public_key(&key.public_key()));
    }

    #[test]
    fn the_debug_form_shows_no_key_material() {
        let key = AnchorKey::generate(SigAlg::Ed25519).unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains("ed25519"));
        assert!(shown.contains(&key.key_id()));
        assert!(shown.len() < 100);
    }

    #[test]
    fn algorithm_names_match_the_pack_format() {
        assert_eq!(
            serde_json::to_string(&SigAlg::MlDsa87).unwrap(),
            r#""ML-DSA-87""#
        );
        assert_eq!(
            serde_json::from_str::<SigAlg>(r#""ed25519""#).unwrap(),
            SigAlg::Ed25519
        );
        assert_eq!(SigAlg::MlDsa87.as_str(), "ML-DSA-87");
    }
}
