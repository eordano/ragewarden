use bip39::Mnemonic;
use hkdf::Hkdf;
use rand_core::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::hybrid_pq::HybridPqIdentity;
use crate::{ArmoredAgeRecipient, ArmoredAgeSecret, Identity};

const RECOVERY_HYBRID_PQ_HKDF_INFO: &[u8] = b"ragewarden-recovery-mlkem1024x25519-v2";

/// Default purpose name for the primary slot-0 recovery identity.
pub const DEFAULT_RECOVERY_PURPOSE: &str = "recovery";

/// Current schema version for [`PublicKeyBundle`].
pub const PUBLIC_KEY_BUNDLE_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("mnemonic: {0}")]
    Mnemonic(String),

    #[error("identity: {0}")]
    Identity(String),

    #[error("invalid key-tree purpose: {0}")]
    InvalidPurpose(String),
}

pub struct GeneratedRecovery {
    pub mnemonic: Mnemonic,

    pub armored_pubkey: ArmoredAgeRecipient,

    pub armored_secret: ArmoredAgeSecret,
}

pub fn generate() -> Result<GeneratedRecovery, RecoveryError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(entropy.as_mut());
    let mnemonic =
        Mnemonic::from_entropy(&*entropy).map_err(|e| RecoveryError::Mnemonic(e.to_string()))?;
    let identity = derive_hybrid_identity(&mnemonic);
    let armored_pubkey = identity.armored_pubkey();
    let armored_secret = identity.to_armored_secret();
    Ok(GeneratedRecovery {
        mnemonic,
        armored_pubkey,
        armored_secret,
    })
}

pub fn from_mnemonic(mnemonic: &Mnemonic) -> Result<HybridPqIdentity, RecoveryError> {
    Ok(derive_hybrid_identity(mnemonic))
}

pub fn from_phrase(phrase: &str) -> Result<HybridPqIdentity, RecoveryError> {
    let mnemonic = parse_phrase(phrase)?;
    Ok(derive_hybrid_identity(&mnemonic))
}

/// The `mlkem1024x25519-sha512` identity for a recovery phrase.
pub fn identities_from_mnemonic(
    mnemonic: &Mnemonic,
) -> Result<Vec<Box<dyn Identity>>, RecoveryError> {
    let pq = derive_hybrid_identity(mnemonic);
    Ok(vec![Box::new(pq)])
}

pub fn identities_from_phrase(phrase: &str) -> Result<Vec<Box<dyn Identity>>, RecoveryError> {
    let mnemonic = parse_phrase(phrase)?;
    identities_from_mnemonic(&mnemonic)
}

/// Hardened HKDF-SHA512 child key derivation for a BIP-39 root phrase.
///
/// - `purpose` must be non-empty, at most 32 bytes, and restricted to ASCII
///   `[a-z0-9_-]`.
/// - `(DEFAULT_RECOVERY_PURPOSE, 0)` returns the exact same identity as
///   [`from_mnemonic`] (slot 0 compatibility).
/// - Every other `(purpose, index)` derives an independent 32-byte seed under
///   domain separator `ragewarden-pq-tree-v2:{purpose}:{index}`.
pub fn derive_child(
    mnemonic: &Mnemonic,
    purpose: &str,
    index: u32,
) -> Result<HybridPqIdentity, RecoveryError> {
    validate_purpose(purpose)?;
    if purpose == DEFAULT_RECOVERY_PURPOSE && index == 0 {
        return Ok(derive_hybrid_identity(mnemonic));
    }
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let hk = Hkdf::<Sha512>::new(None, &*seed);
    let mut master = Zeroizing::new([0u8; 32]);
    let info = format!("ragewarden-pq-tree-v2:{purpose}:{index}");
    hk.expand(info.as_bytes(), master.as_mut())
        .expect("32 bytes is well within HKDF-SHA512 expand bounds");
    Ok(HybridPqIdentity::from_seed(*master))
}

pub fn derive_child_from_phrase(
    phrase: &str,
    purpose: &str,
    index: u32,
) -> Result<HybridPqIdentity, RecoveryError> {
    let mnemonic = parse_phrase(phrase)?;
    derive_child(&mnemonic, purpose, index)
}

/// Public-only export of a derived PQ child key. Never carries seed bytes,
/// secret keys, or mnemonic words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyExport {
    pub armored_pubkey: ArmoredAgeRecipient,
    pub purpose: String,
    pub index: u32,
    pub label: String,
    pub fingerprint: String,
    pub short_sas: String,
}

/// Public-only export bundle containing multiple derived child public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyBundle {
    pub version: u32,
    pub keys: Vec<PublicKeyExport>,
}

/// Derive a child identity from `mnemonic` and return ONLY its public key and
/// verification metadata.
pub fn export_public_key(
    mnemonic: &Mnemonic,
    purpose: &str,
    index: u32,
    label: impl Into<String>,
) -> Result<PublicKeyExport, RecoveryError> {
    let identity = derive_child(mnemonic, purpose, index)?;
    let armored_pubkey = identity.armored_pubkey();
    let fingerprint = pubkey_fingerprint(armored_pubkey.as_str());
    let sas_id = format!("{purpose}:{index}");
    let short_sas = crate::pairing::short_sas_for(&sas_id, &fingerprint);
    Ok(PublicKeyExport {
        armored_pubkey,
        purpose: purpose.to_string(),
        index,
        label: label.into(),
        fingerprint,
        short_sas,
    })
}

pub fn export_public_key_from_phrase(
    phrase: &str,
    purpose: &str,
    index: u32,
    label: impl Into<String>,
) -> Result<PublicKeyExport, RecoveryError> {
    let mnemonic = parse_phrase(phrase)?;
    export_public_key(&mnemonic, purpose, index, label)
}

/// Export a public-only bundle for a list of `(purpose, index, label)` specs.
pub fn export_public_bundle(
    mnemonic: &Mnemonic,
    specs: &[(&str, u32, &str)],
) -> Result<PublicKeyBundle, RecoveryError> {
    let mut keys = Vec::with_capacity(specs.len());
    for &(purpose, index, label) in specs {
        keys.push(export_public_key(mnemonic, purpose, index, label)?);
    }
    Ok(PublicKeyBundle {
        version: PUBLIC_KEY_BUNDLE_VERSION,
        keys,
    })
}

fn parse_phrase(phrase: &str) -> Result<Mnemonic, RecoveryError> {
    phrase
        .parse()
        .map_err(|e: bip39::Error| RecoveryError::Mnemonic(e.to_string()))
}

fn validate_purpose(purpose: &str) -> Result<(), RecoveryError> {
    if purpose.is_empty() || purpose.len() > 32 {
        return Err(RecoveryError::InvalidPurpose(
            "purpose must be 1..=32 ASCII characters".into(),
        ));
    }
    if !purpose
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(RecoveryError::InvalidPurpose(
            "purpose may contain only ASCII [a-z0-9_-]".into(),
        ));
    }
    Ok(())
}

fn pubkey_fingerprint(armored_pubkey: &str) -> String {
    let digest = Sha256::digest(armored_pubkey.trim().as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn derive_hybrid_identity(mnemonic: &Mnemonic) -> HybridPqIdentity {
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let hk = Hkdf::<Sha512>::new(None, &*seed);
    let mut master = Zeroizing::new([0u8; 32]);
    hk.expand(RECOVERY_HYBRID_PQ_HKDF_INFO, master.as_mut())
        .expect("32 bytes is well within HKDF-SHA512 expand bounds");
    HybridPqIdentity::from_seed(*master)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_then_recover_via_mnemonic_yields_same_identity() {
        let generated = generate().expect("generate");
        assert!(
            generated
                .armored_pubkey
                .as_str()
                .starts_with("age1mlkem1024x255191")
        );
        let recovered = from_mnemonic(&generated.mnemonic).expect("recover");

        assert_eq!(
            generated.armored_pubkey.as_str(),
            recovered.armored_pubkey().as_str()
        );
    }

    #[test]
    fn from_phrase_round_trips() {
        let generated = generate().expect("generate");
        let phrase = generated.mnemonic.to_string();
        let recovered = from_phrase(&phrase).expect("recover from phrase");
        assert_eq!(
            generated.armored_pubkey.as_str(),
            recovered.armored_pubkey().as_str()
        );
    }

    #[test]
    fn invalid_phrase_errors() {
        let res = from_phrase("not a valid bip39 phrase");
        match res {
            Ok(_) => panic!("expected error from invalid phrase"),
            Err(RecoveryError::Mnemonic(_)) => {}
            Err(other) => panic!("wrong error: {other:?}"),
        }
    }

    #[test]
    fn mnemonic_is_24_words() {
        let generated = generate().expect("generate");
        let phrase = generated.mnemonic.to_string();
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(words.len(), 24);
    }

    #[test]
    fn deterministic_derivation_locked_by_info_string() {
        let generated = generate().expect("generate");
        let a = from_mnemonic(&generated.mnemonic).unwrap();
        let b = from_mnemonic(&generated.mnemonic).unwrap();
        assert_eq!(a.armored_pubkey().as_str(), b.armored_pubkey().as_str());
    }

    #[test]
    fn slot_0_recovery_child_matches_from_mnemonic_and_children_are_distinct() {
        let generated = generate().expect("generate");
        let m = &generated.mnemonic;

        let root = from_mnemonic(m).unwrap();
        let slot0 = derive_child(m, DEFAULT_RECOVERY_PURPOSE, 0).unwrap();
        assert_eq!(
            root.armored_pubkey().as_str(),
            slot0.armored_pubkey().as_str()
        );
        assert_eq!(
            root.to_armored_secret().expose_secret(),
            slot0.to_armored_secret().expose_secret()
        );

        let rec1 = derive_child(m, DEFAULT_RECOVERY_PURPOSE, 1).unwrap();
        let laptop = derive_child(m, "laptop", 0).unwrap();
        let phone = derive_child(m, "android_device", 0).unwrap();

        let pubs = [
            slot0.armored_pubkey(),
            rec1.armored_pubkey(),
            laptop.armored_pubkey(),
            phone.armored_pubkey(),
        ];
        for i in 0..pubs.len() {
            for j in (i + 1)..pubs.len() {
                assert_ne!(pubs[i], pubs[j], "child keys {i} and {j} must be distinct");
            }
        }

        let phrase = m.to_string();
        assert_eq!(
            derive_child_from_phrase(&phrase, "laptop", 0)
                .unwrap()
                .armored_pubkey(),
            laptop.armored_pubkey()
        );

        for bad in ["", "UPPER", "has space", "bad:colon", &"a".repeat(33)] {
            assert!(matches!(
                derive_child(m, bad, 0).unwrap_err(),
                RecoveryError::InvalidPurpose(_)
            ));
        }
    }

    #[test]
    fn public_key_export_contains_no_secret_and_round_trips_encryption() {
        let generated = generate().expect("generate");
        let m = &generated.mnemonic;

        let exported = export_public_key(m, "workstation", 2, "ThinkPad X1").unwrap();
        assert_eq!(exported.purpose, "workstation");
        assert_eq!(exported.index, 2);
        assert_eq!(exported.label, "ThinkPad X1");
        assert_eq!(exported.fingerprint.len(), 64);
        assert!(exported.short_sas.contains(" · "));

        let json = serde_json::to_string(&exported).unwrap();
        assert!(!json.contains("AGE-SECRET-KEY"));
        let first_word = m.to_string().split_whitespace().next().unwrap().to_string();
        assert!(!json.contains(&format!("\"{first_word}")));

        let blob = crate::encrypt(
            b"child-key-secret",
            &[crate::Recipient::SoftwarePassphrase {
                armored_pubkey: exported.armored_pubkey.clone(),
            }],
        )
        .unwrap();
        let child_id = derive_child(m, "workstation", 2).unwrap();
        let root_id = from_mnemonic(m).unwrap();

        assert!(crate::decrypt(&blob, &[Box::new(root_id)]).is_err());
        assert_eq!(
            crate::decrypt(&blob, &[Box::new(child_id)]).unwrap().as_slice(),
            b"child-key-secret"
        );

        let bundle = export_public_bundle(
            m,
            &[
                (DEFAULT_RECOVERY_PURPOSE, 0, "Paper backup"),
                ("workstation", 2, "ThinkPad X1"),
            ],
        )
        .unwrap();
        assert_eq!(bundle.version, PUBLIC_KEY_BUNDLE_VERSION);
        assert_eq!(bundle.keys.len(), 2);
        assert_eq!(bundle.keys[1], exported);
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        assert!(!bundle_json.contains("AGE-SECRET-KEY"));
        let reparsed: PublicKeyBundle = serde_json::from_str(&bundle_json).unwrap();
        assert_eq!(reparsed, bundle);
    }

    #[test]
    fn phrase_opens_hybrid_pq_blob() {
        let generated = generate().expect("generate");
        let phrase = generated.mnemonic.to_string();

        let pq_blob = crate::encrypt(
            b"pq-secret",
            &[crate::Recipient::SoftwarePassphrase {
                armored_pubkey: generated.armored_pubkey.clone(),
            }],
        )
        .unwrap();

        let ids = identities_from_phrase(&phrase).unwrap();
        assert_eq!(
            crate::decrypt(&pq_blob, &ids).unwrap().as_slice(),
            b"pq-secret"
        );
    }
}
