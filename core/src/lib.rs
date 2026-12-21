#![forbid(unsafe_code)]
#![warn(rust_2018_idioms)]

use thiserror::Error;
use zeroize::Zeroizing;

pub mod armored;
pub mod audit;
pub mod bech32;
#[cfg(feature = "bitwarden")]
pub mod bitwarden;
pub mod container;
pub mod generator;
#[cfg(feature = "history")]
pub mod history;
#[cfg(feature = "reqwest-client")]
pub mod http_reqwest;
pub mod hybrid_pq;
pub mod identity;
#[cfg(feature = "bitwarden")]
pub mod kdf;
#[cfg(feature = "sync")]
pub mod offline;
pub mod pairing;
#[cfg(feature = "policy")]
pub mod policy;
pub mod protected;
pub mod recipient;
pub mod recovery;
#[cfg(feature = "registry")]
pub mod registry;
pub mod stanza;
pub mod stanza_format;
#[cfg(feature = "sync")]
pub mod sync;
#[cfg(feature = "bitwarden")]
pub mod tokens;
pub mod totp;
#[cfg(feature = "policy")]
pub mod trust;
#[cfg(feature = "bitwarden")]
pub mod type2;

#[cfg(all(test, feature = "bitwarden"))]
mod tests;

pub use armored::{ArmoredAgeRecipient, ArmoredAgeSecret, ArmoredKeyError};
pub use container::{
    TAG_ARGON2ID_V2, decrypt_with_passphrase, encrypt_with_passphrase, visit_header_stanzas_bytes,
};
pub use hybrid_pq::{HybridPqError, HybridPqIdentity, HybridPqRecipient, TAG_MLKEM1024_X25519_SHA512};
pub use identity::{FileKey, Identity, IdentityError};
pub use recipient::Recipient;
pub use stanza::Stanza;
#[cfg(feature = "bitwarden")]
pub use tokens::{BearerToken, RefreshToken};
#[cfg(feature = "bitwarden")]
pub use type2::Type2EncString;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeBlob(pub Vec<u8>);

impl AgeBlob {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_str(&self) -> Result<&str, AgeBlobUtf8Error> {
        std::str::from_utf8(&self.0).map_err(|e| AgeBlobUtf8Error {
            valid_up_to: e.valid_up_to(),
        })
    }

    pub fn to_string_lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error(
    "encrypted blob is not valid UTF-8 (first bad byte at offset {valid_up_to}); ASCII-armored ragewarden output always is"
)]
pub struct AgeBlobUtf8Error {
    pub valid_up_to: usize,
}

pub type Plaintext = Zeroizing<Vec<u8>>;

#[derive(Debug, Error)]
pub enum EncryptError {
    #[error("no recipients provided")]
    NoRecipients,

    #[error(
        "recipient `{0}` needs PRF output supplied via encrypt_with_prf; not available at encrypt time"
    )]
    NeedsPrfOutput(&'static str),

    #[error("recipient: {0}")]
    Recipient(String),

    #[error("age: {0}")]
    Age(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Error)]
pub enum DecryptError {
    #[error("no supplied identity matched any stanza in the header")]
    NoMatchingIdentity,

    #[error("identity: {0}")]
    Identity(#[from] IdentityError),

    #[error("age: {0}")]
    Age(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl DecryptError {
    /// Stable machine-readable code for this failure, for boundaries (WASM,
    /// native messaging) whose callers must branch on the cause without
    /// string-matching the human message.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoMatchingIdentity => "no_matching_identity",
            Self::Identity(_) => "identity_failed",
            Self::Age(_) => "age_error",
            Self::Io(_) => "io_error",
        }
    }
}

pub fn encrypt(plaintext: &[u8], recipients: &[Recipient]) -> Result<AgeBlob, EncryptError> {
    encrypt_with_prf(plaintext, recipients, &[])
}

pub type PrfTable<'a> = &'a [PrfEntry<'a>];

/// One authenticator evaluation for `encrypt_with_prf`: the PRF output the
/// credential `credential_id` under `rp_id` returned for `salt`. The salt is
/// what the stanza carries, so drawing a fresh one per secret
/// ([`prf_requests_for`]) makes every secret need its own evaluation -- one
/// captured output opens one secret, not the vault.
#[derive(Debug, Clone, Copy)]
pub struct PrfEntry<'a> {
    pub rp_id: &'a str,

    pub credential_id: &'a [u8],

    pub salt: &'a [u8; 32],

    pub prf_output: &'a [u8; 32],
}

/// What a client must have each PRF authenticator evaluate before one
/// `encrypt_with_prf` call: one fresh CSPRNG salt per PRF recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrfRequest {
    pub rp_id: String,

    pub credential_id: Vec<u8>,

    pub salt: [u8; 32],
}

pub fn prf_requests_for(recipients: &[Recipient]) -> Vec<PrfRequest> {
    use rand_core::Rng;
    recipients
        .iter()
        .filter_map(|r| match r {
            Recipient::Fido2HmacSecret {
                credential_id,
                rp_id,
                ..
            }
            | Recipient::PasskeyPrf {
                credential_id,
                rp_id,
                ..
            } => {
                let mut salt = [0u8; 32];
                rand::rng().fill_bytes(&mut salt);
                Some(PrfRequest {
                    rp_id: rp_id.clone(),
                    credential_id: credential_id.clone(),
                    salt,
                })
            }
            _ => None,
        })
        .collect()
}

/// Pre-parsed and validated recipient set for amortized multi-item encryption
/// (e.g., vault rewrap or batch import).
///
/// Constructing this once via [`prepare_recipients`] parses Bech32 armor,
/// validates ML-KEM-1024 encapsulation keys, checks X25519 low-order points,
/// and validates compressed P-256 curve points up front so repeated calls to
/// [`encrypt_prepared`] skip all parsing and key-validation work.
#[derive(Debug, Clone)]
pub struct PreparedRecipients {
    recipients: Vec<PreparedRecipient>,
}

impl PreparedRecipients {
    pub fn len(&self) -> usize {
        self.recipients.len()
    }

    pub fn is_empty(&self) -> bool {
        self.recipients.is_empty()
    }
}

#[derive(Debug, Clone)]
enum PreparedRecipient {
    HybridPq(hybrid_pq::HybridPqRecipient),
    PivX25519 {
        public_key: [u8; 32],
    },
    PivP256 {
        public_key: [u8; 33],
    },
    Fido2 {
        credential_id: Vec<u8>,
        rp_id: String,
    },
    WebauthnPrf {
        credential_id: Vec<u8>,
        rp_id: String,
    },
}

/// Parse and validate `recipients` once for repeated [`encrypt_prepared`] calls.
pub fn prepare_recipients(recipients: &[Recipient]) -> Result<PreparedRecipients, EncryptError> {
    if recipients.is_empty() {
        return Err(EncryptError::NoRecipients);
    }

    let mut prepared = Vec::with_capacity(recipients.len());
    for r in recipients {
        let entry = match r {
            Recipient::SoftwarePassphrase { armored_pubkey } => {
                let s = armored_pubkey.as_str();
                if hybrid_pq::is_forbidden_mlkem768_key(s) {
                    return Err(EncryptError::Recipient(
                        "mlkem768 is not accepted; use mlkem1024x25519-sha512".to_string(),
                    ));
                }
                let recip = hybrid_pq::HybridPqRecipient::from_armored(s)
                    .map_err(|e| EncryptError::Recipient(e.to_string()))?;
                PreparedRecipient::HybridPq(recip)
            }
            Recipient::YubiKeyPiv { public_key, .. } => {
                use subtle::ConstantTimeEq;
                use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
                let probe = X25519Secret::from([1u8; 32])
                    .diffie_hellman(&X25519Public::from(*public_key));
                if bool::from(probe.as_bytes().ct_eq(&[0u8; 32])) {
                    return Err(EncryptError::Recipient(
                        "YubiKeyPiv X25519 public key is all zeros or a low-order point"
                            .to_string(),
                    ));
                }
                PreparedRecipient::PivX25519 {
                    public_key: *public_key,
                }
            }
            Recipient::YubiKeyPivP256 { public_key, .. } => {
                if !stanza_format::is_valid_p256_sec1_compressed(public_key) {
                    return Err(EncryptError::Recipient(
                        "YubiKeyPivP256 pubkey must be a 33-byte SEC1-compressed P-256 point"
                            .to_string(),
                    ));
                }
                let arr: [u8; 33] = public_key.as_slice().try_into().map_err(|_| {
                    EncryptError::Recipient(
                        "YubiKeyPivP256 pubkey must be a 33-byte SEC1-compressed P-256 point"
                            .to_string(),
                    )
                })?;
                PreparedRecipient::PivP256 { public_key: arr }
            }
            Recipient::Fido2HmacSecret {
                credential_id,
                rp_id,
                ..
            } => PreparedRecipient::Fido2 {
                credential_id: credential_id.clone(),
                rp_id: rp_id.clone(),
            },
            Recipient::PasskeyPrf {
                credential_id,
                rp_id,
                ..
            } => PreparedRecipient::WebauthnPrf {
                credential_id: credential_id.clone(),
                rp_id: rp_id.clone(),
            },
        };
        prepared.push(entry);
    }

    Ok(PreparedRecipients {
        recipients: prepared,
    })
}

/// Encrypt `plaintext` to a pre-parsed [`PreparedRecipients`] set without
/// re-decoding Bech32 keys or re-validating ML-KEM-1024 / curve keys.
pub fn encrypt_prepared(
    plaintext: &[u8],
    prepared: &PreparedRecipients,
    prf_table: PrfTable<'_>,
) -> Result<AgeBlob, EncryptError> {
    if prepared.recipients.is_empty() {
        return Err(EncryptError::NoRecipients);
    }

    let file_key = container::generate_file_key();
    let mut stanzas = Vec::with_capacity(prepared.recipients.len());

    for r in &prepared.recipients {
        let stanza = match r {
            PreparedRecipient::HybridPq(recip) => recip
                .encrypt_stanza(&file_key)
                .map_err(|e| EncryptError::Recipient(e.to_string()))?,
            PreparedRecipient::PivX25519 { public_key } => {
                stanza_format::encrypt_piv_x25519_stanza(&file_key, public_key)
            }
            PreparedRecipient::PivP256 { public_key } => {
                stanza_format::encrypt_piv_ec_p256_stanza(&file_key, public_key)
                    .map_err(|e| EncryptError::Recipient(e.to_string()))?
            }
            PreparedRecipient::Fido2 {
                credential_id,
                rp_id,
            } => {
                let (salt, prf) = lookup_prf(prf_table, rp_id, credential_id)
                    .ok_or(EncryptError::NeedsPrfOutput(stanza_format::TAG_FIDO2_HMAC))?;
                stanza_format::encrypt_fido2_hmac_with_prf(
                    &file_key,
                    credential_id,
                    salt,
                    rp_id,
                    prf,
                )
            }
            PreparedRecipient::WebauthnPrf {
                credential_id,
                rp_id,
            } => {
                let (salt, prf) = lookup_prf(prf_table, rp_id, credential_id).ok_or(
                    EncryptError::NeedsPrfOutput(stanza_format::TAG_WEBAUTHN_PRF_V1),
                )?;
                stanza_format::encrypt_webauthn_prf_with_prf(
                    &file_key,
                    credential_id,
                    salt,
                    rp_id,
                    prf,
                )
            }
        };
        stanzas.push(stanza);
    }

    container::seal(plaintext, &stanzas, &file_key)
}

pub fn encrypt_with_prf(
    plaintext: &[u8],
    recipients: &[Recipient],
    prf_table: PrfTable<'_>,
) -> Result<AgeBlob, EncryptError> {
    let prepared = prepare_recipients(recipients)?;
    encrypt_prepared(plaintext, &prepared, prf_table)
}

fn lookup_prf<'a>(
    table: PrfTable<'a>,
    rp_id: &str,
    credential_id: &[u8],
) -> Option<(&'a [u8; 32], &'a [u8; 32])> {
    use subtle::ConstantTimeEq;
    if credential_id.is_empty() {
        return None;
    }
    table.iter().find_map(|e| {
        if e.credential_id.is_empty() {
            return None;
        }
        let rp_match: bool = e.rp_id.as_bytes().ct_eq(rp_id.as_bytes()).into();
        let cred_match: bool = e.credential_id.ct_eq(credential_id).into();
        (rp_match && cred_match).then_some((e.salt, e.prf_output))
    })
}

pub fn decrypt(
    blob: &AgeBlob,
    identities: &[Box<dyn Identity>],
) -> Result<Plaintext, DecryptError> {
    let binary = container::unarmor(blob.as_bytes())?;
    let parsed = container::parse_container(&binary)?;

    // Reject forbidden or retired stanza types before invoking any identity.
    for s in &parsed.stanzas {
        if hybrid_pq::is_forbidden_mlkem768_tag(&s.tag) {
            return Err(DecryptError::Age(
                "mlkem768 stanzas are not accepted; use mlkem1024x25519-sha512".to_string(),
            ));
        }
        if hybrid_pq::is_legacy_mlkem1024_sha256_tag(&s.tag) {
            return Err(DecryptError::Age(
                "mlkem1024x25519-sha256 (v1) stanzas are not accepted; use mlkem1024x25519-sha512 (v2)"
                    .to_string(),
            ));
        }
        if s.tag.eq_ignore_ascii_case("ragedroid-keystore-v1")
            || s.tag.eq_ignore_ascii_case("ragedroid-keystore-v2")
        {
            return Err(DecryptError::Age(
                "classical ragedroid-keystore P-256 stanzas are no longer accepted; use mlkem1024x25519-sha512"
                    .to_string(),
            ));
        }
        if s.tag.eq_ignore_ascii_case("X25519") {
            return Err(DecryptError::Age(
                "classical X25519 stanzas are not accepted; use mlkem1024x25519-sha512".to_string(),
            ));
        }
        if s.tag.eq_ignore_ascii_case("scrypt") {
            return Err(DecryptError::Age(
                "legacy scrypt passphrase stanzas are not accepted; use argon2id-v2".to_string(),
            ));
        }
        if stanza_format::is_legacy_piv_x25519_v1(s) {
            return Err(DecryptError::Age(
                "legacy piv-p256 X25519 v1 stanzas are not accepted; use piv-x25519-v2".to_string(),
            ));
        }
        if stanza_format::is_malformed_prf_stanza(s) {
            return Err(DecryptError::Age(
                "legacy or malformed PRF stanzas without 4 arguments (wrap_salt) are not accepted"
                    .to_string(),
            ));
        }
    }

    if identities.is_empty() {
        return Err(DecryptError::NoMatchingIdentity);
    }

    let mut failures = Vec::new();
    let mut unwrapped: Option<FileKey> = None;

    'search: for id in identities {
        for stanza in &parsed.stanzas {
            match id.try_unwrap_stanza(stanza) {
                Ok(Some(fk)) => {
                    unwrapped = Some(fk);
                    break 'search;
                }
                Ok(None) => {}
                Err(IdentityError::Cancelled) => {
                    return Err(DecryptError::Identity(IdentityError::Cancelled));
                }
                Err(e) => {
                    failures.push(e);
                }
            }
        }
    }

    let file_key = match unwrapped {
        Some(fk) => fk,
        None => {
            return Err(most_telling_failure(failures)
                .map_or(DecryptError::NoMatchingIdentity, DecryptError::Identity));
        }
    };

    // Verify header HMAC-SHA512 in constant time BEFORE decrypting any payload chunk.
    container::verify_header_mac(&file_key, parsed.header_mac_input, &parsed.mac)?;
    container::decrypt_payload(&file_key, parsed.payload)
}

/// The failure to report when no identity produced the file key: a refusal
/// by the user or the device outranks a device that was absent or broken,
/// which outranks a stanza that did not parse.
fn most_telling_failure(failures: Vec<IdentityError>) -> Option<IdentityError> {
    fn rank(e: &IdentityError) -> u8 {
        match e {
            IdentityError::Cancelled => 0,
            IdentityError::Auth(_) => 1,
            IdentityError::Hardware(_) => 2,
            IdentityError::Io(_) => 3,
            IdentityError::Crypto(_) => 4,
        }
    }
    failures.into_iter().min_by_key(rank)
}

/// The recipients an armored blob is wrapped to, one descriptor per stanza in
/// header order (see [`stanza_format::stanza_descriptor`]); empty when the
/// header does not parse.
pub fn recipient_descriptors(armored: &str) -> Vec<String> {
    let mut out = Vec::new();
    if visit_header_stanzas_bytes(armored.as_bytes(), |tag, args| {
        if let Some(desc) = stanza_format::stanza_descriptor_parts(tag, args) {
            out.push(desc);
        }
        true
    })
    .is_ok()
    {
        out
    } else {
        Vec::new()
    }
}

pub fn parse_header_stanzas(blob: &AgeBlob) -> Result<Vec<Stanza>, DecryptError> {
    parse_header_stanzas_bytes(blob.as_bytes())
}

/// Fast header-only stanza parser for ASCII-armored or binary `ragewarden.org/v2` blobs.
pub fn parse_header_stanzas_bytes(bytes: &[u8]) -> Result<Vec<Stanza>, DecryptError> {
    container::parse_header_stanzas_bytes(bytes)
}

#[derive(Debug, Error)]
pub enum RewrapError {
    #[error("decrypt: {0}")]
    Decrypt(#[from] DecryptError),

    #[error("encrypt: {0}")]
    Encrypt(#[from] EncryptError),
}

/// Opens `blob` with `identities` and wraps the same plaintext to
/// `recipients` in the current stanza formats. The plaintext never leaves
/// zeroizing memory.
pub fn rewrap(
    blob: &AgeBlob,
    identities: &[Box<dyn Identity>],
    recipients: &[Recipient],
    prf_table: PrfTable<'_>,
) -> Result<AgeBlob, RewrapError> {
    let plaintext = decrypt(blob, identities)?;
    Ok(encrypt_with_prf(&plaintext, recipients, prf_table)?)
}

pub fn no_hardware_identities() -> Vec<Box<dyn Identity>> {
    Vec::new()
}

pub fn software_passphrase_identity(
    armored_secret: &ArmoredAgeSecret,
) -> Result<SoftwareIdentity, DecryptError> {
    let s = armored_secret.expose_secret();
    if hybrid_pq::is_forbidden_mlkem768_key(s) {
        return Err(DecryptError::Age(
            "mlkem768 is not accepted; use mlkem1024x25519-sha512".to_string(),
        ));
    }
    let parsed = hybrid_pq::HybridPqIdentity::from_armored_secret(s)
        .map_err(|e| DecryptError::Age(e.to_string()))?;
    Ok(SoftwareIdentity { inner: parsed })
}

pub struct SoftwareIdentity {
    inner: hybrid_pq::HybridPqIdentity,
}

impl SoftwareIdentity {
    pub fn generate() -> Self {
        Self {
            inner: hybrid_pq::HybridPqIdentity::generate(),
        }
    }

    pub fn from_hybrid_pq(id: hybrid_pq::HybridPqIdentity) -> Self {
        Self { inner: id }
    }

    pub fn armored_pubkey(&self) -> ArmoredAgeRecipient {
        self.inner.armored_pubkey()
    }

    pub fn to_armored_secret(&self) -> ArmoredAgeSecret {
        self.inner.to_armored_secret()
    }
}

impl Identity for SoftwareIdentity {
    fn try_unwrap_stanza(&self, stanza: &Stanza) -> Result<Option<FileKey>, IdentityError> {
        self.inner.try_unwrap_stanza(stanza)
    }

    fn display(&self) -> &str {
        self.inner.display()
    }
}

#[cfg(test)]
mod security_unit_tests {
    use super::*;

    #[test]
    fn decrypt_refuses_all_retired_and_legacy_stanzas() {
        let id = HybridPqIdentity::generate();
        let ids: Vec<Box<dyn Identity>> = vec![Box::new(id)];
        let mac86 = "A".repeat(container::HEADER_MAC_B64_LEN);

        let cases = [
            ("mlkem768x25519 AAAA", "mlkem768"),
            ("mlkem1024x25519-sha256 AAAA BBBB", "mlkem1024x25519-sha256"),
            ("ragedroid-keystore-v1 AAAA BBBB", "ragedroid-keystore"),
            ("ragedroid-keystore-v2 AAAA BBBB", "ragedroid-keystore"),
            ("X25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "X25519"),
            ("scrypt AAAAAAAAAAAAAAAAAAAAAA 18", "scrypt"),
            (
                "piv-p256 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA BBBBBB",
                "piv-p256 X25519 v1",
            ),
            (
                "webauthn-prf-v1 Y3JlZA example.com AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "4 arguments",
            ),
            (
                "fido2-hmac Y3JlZA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA example.com",
                "4 arguments",
            ),
        ];

        for (header, expected_substr) in cases {
            let blob = AgeBlob::from_bytes(
                format!("ragewarden.org/v2\n-> {header}\nBBBB\n--- {mac86}\nDDDD").into_bytes(),
            );
            let err = decrypt(&blob, &ids).unwrap_err();
            assert!(
                err.to_string().contains(expected_substr),
                "for `{header}`, expected `{expected_substr}`, got `{err}`"
            );
        }
    }

    #[test]
    fn encrypt_rejects_low_order_yubikey_piv_x25519_pubkey() {
        let mut u1 = [0u8; 32];
        u1[0] = 1;
        for low_order in [[0u8; 32], u1] {
            let r = Recipient::YubiKeyPiv {
                public_key: low_order,
                serial: 1,
                slot: 0x9a,
            };
            assert!(matches!(
                encrypt(b"secret", &[r]).unwrap_err(),
                EncryptError::Recipient(_)
            ));
        }
    }

    #[test]
    fn prepared_recipients_round_trip_multiple_items_and_descriptors() {
        let id1 = HybridPqIdentity::generate();
        let id2 = HybridPqIdentity::generate();
        let recipients = vec![
            Recipient::SoftwarePassphrase {
                armored_pubkey: id1.armored_pubkey(),
            },
            Recipient::SoftwarePassphrase {
                armored_pubkey: id2.armored_pubkey(),
            },
        ];
        let prepared = prepare_recipients(&recipients).unwrap();
        assert_eq!(prepared.len(), 2);
        assert!(!prepared.is_empty());

        let ids1: Vec<Box<dyn Identity>> = vec![Box::new(id1.clone())];
        let ids2: Vec<Box<dyn Identity>> = vec![Box::new(id2.clone())];
        for i in 0..5 {
            let msg = format!("prepared-secret-{i}");
            let blob = encrypt_prepared(msg.as_bytes(), &prepared, &[]).unwrap();
            assert_eq!(decrypt(&blob, &ids1).unwrap().as_slice(), msg.as_bytes());
            assert_eq!(decrypt(&blob, &ids2).unwrap().as_slice(), msg.as_bytes());
            let descs = recipient_descriptors(blob.as_str().unwrap());
            assert_eq!(descs, vec![id1.to_public().descriptor(), id2.to_public().descriptor()]);
        }

        assert!(matches!(
            prepare_recipients(&[]).unwrap_err(),
            EncryptError::NoRecipients
        ));
    }
}
