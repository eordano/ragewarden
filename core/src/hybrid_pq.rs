//! Hybrid post-quantum + classical KEM (`mlkem1024x25519-sha512`).
//!
//! Combines FIPS 203 **ML-KEM-1024** (CNSA 2.0 Level 5) with classical
//! **X25519** via a transcript-binding SHA-512 / HKDF-SHA512 combiner and
//! AES-256-GCM file-key wrapping so that breaking *either* primitive alone
//! reveals nothing about the wrapped 256-bit [`FileKey`]. Never PQ-only, and
//! explicitly refuses ML-KEM-768 keys/stanzas as well as legacy v1
//! `mlkem1024x25519-sha256` stanzas.

use aes_gcm::{
    Aes256Gcm, Tag,
    aead::{Aead, AeadInOut, KeyInit, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD as B64};
use hkdf::Hkdf;
use ml_kem::{
    B32, Decapsulate, KeyExport, Seed,
    ml_kem_1024::{DecapsulationKey, EncapsulationKey},
};
use rand_core::Rng;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::identity::{FileKey, Identity, IdentityError};
use crate::stanza::Stanza;
use crate::{ArmoredAgeRecipient, ArmoredAgeSecret};

/// Container recipient stanza tag for hybrid ML-KEM-1024 + X25519 + SHA-512 + AES-256-GCM.
pub const TAG_MLKEM1024_X25519_SHA512: &str = "mlkem1024x25519-sha512";

/// Retired v1 tag (SHA-256 + ChaCha20-Poly1305); explicitly rejected on decrypt.
pub const TAG_MLKEM1024_X25519_SHA256_LEGACY: &str = "mlkem1024x25519-sha256";

/// Bech32 HRP for hybrid public recipients (`age1mlkem1024x255191...`).
pub const RECIPIENT_HRP: &str = "age1mlkem1024x25519";

/// Bech32 HRP for hybrid master-seed secrets (`AGE-SECRET-KEY-MLKEM1024X25519-1...`).
pub const SECRET_HRP: &str = "age-secret-key-mlkem1024x25519-";

pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const X25519_KEY_LEN: usize = 32;
pub const PUBLIC_KEY_BYTES_LEN: usize = MLKEM1024_EK_LEN + X25519_KEY_LEN;
pub const WRAPPED_FILE_KEY_LEN: usize = 32 + 16;
pub const STANZA_BODY_LEN: usize = MLKEM1024_CT_LEN + WRAPPED_FILE_KEY_LEN;

const SEED_INFO_MLKEM_D: &[u8] = b"ragewarden:mlkem1024x25519-sha512:mlkem-d";
const SEED_INFO_MLKEM_Z: &[u8] = b"ragewarden:mlkem1024x25519-sha512:mlkem-z";
const SEED_INFO_X25519: &[u8] = b"ragewarden:mlkem1024x25519-sha512:x25519";
const TAG_DOMAIN: &[u8] = b"mlkem1024x25519-sha512:tag";
const COMBINER_INFO: &[u8] = TAG_MLKEM1024_X25519_SHA512.as_bytes();
const AEAD_AD: &[u8] = TAG_MLKEM1024_X25519_SHA512.as_bytes();

#[derive(Debug, Error)]
pub enum HybridPqError {
    #[error("mlkem768 is not accepted; use mlkem1024x25519-sha512")]
    ForbiddenMlkem768,

    #[error("invalid hybrid recipient key: {0}")]
    InvalidRecipient(String),

    #[error("invalid hybrid secret key: {0}")]
    InvalidSecret(String),

    #[error("invalid hybrid stanza: {0}")]
    InvalidStanza(String),

    #[error("hybrid key agreement failed: {0}")]
    Crypto(String),
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// True for any ML-KEM-768 armored key prefix (`age1pq1...`, `age1tagpq1...`,
/// `AGE-SECRET-KEY-PQ-1...`), which must never be read or accepted.
pub fn is_forbidden_mlkem768_key(s: &str) -> bool {
    let trimmed = s.trim();
    starts_with_ignore_ascii_case(trimmed, "age1pq1")
        || starts_with_ignore_ascii_case(trimmed, "age1tagpq1")
        || starts_with_ignore_ascii_case(trimmed, "age-secret-key-pq-1")
}

/// True for any ML-KEM-768 stanza tag (e.g. `mlkem768x25519`, `mlkem768p256tag`),
/// which must never be read or accepted.
pub fn is_forbidden_mlkem768_tag(tag: &str) -> bool {
    starts_with_ignore_ascii_case(tag, "mlkem768")
}

/// True for the retired v1 `mlkem1024x25519-sha256` stanza tag.
pub fn is_legacy_mlkem1024_sha256_tag(tag: &str) -> bool {
    tag.eq_ignore_ascii_case(TAG_MLKEM1024_X25519_SHA256_LEGACY)
}

/// True when `s` carries the `mlkem1024x25519-sha512` recipient prefix.
pub fn is_hybrid_recipient_str(s: &str) -> bool {
    starts_with_ignore_ascii_case(s.trim(), "age1mlkem1024x255191")
}

/// True when `s` carries the `mlkem1024x25519-sha512` secret prefix.
pub fn is_hybrid_secret_str(s: &str) -> bool {
    starts_with_ignore_ascii_case(s.trim(), "age-secret-key-mlkem1024x25519-1")
}

fn compute_recipient_tag(ek_bytes: &[u8; MLKEM1024_EK_LEN], x25519_pk: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha512::new();
    h.update(TAG_DOMAIN);
    h.update(ek_bytes);
    h.update(x25519_pk);
    let digest = h.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn combine_body_key(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem: &[u8; MLKEM1024_CT_LEN],
    eph_x25519_pk: &[u8; 32],
    ek_bytes: &[u8; MLKEM1024_EK_LEN],
    recip_x25519_pk: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_mlkem);
    ikm[32..].copy_from_slice(ss_x25519);

    let mut transcript = Sha512::new();
    transcript.update(ct_mlkem);
    transcript.update(eph_x25519_pk);
    transcript.update(ek_bytes);
    transcript.update(recip_x25519_pk);
    let salt = transcript.finalize();

    let hk = Hkdf::<Sha512>::new(Some(&salt), &*ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(COMBINER_INFO, okm.as_mut())
        .expect("32-byte HKDF-SHA512 expand cannot fail");
    okm
}

fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    bool::from(bytes.ct_eq(&[0u8; 32]))
}

#[derive(Clone)]
pub struct HybridPqRecipient {
    ek_bytes: [u8; MLKEM1024_EK_LEN],
    ek: Box<EncapsulationKey>,
    x25519_pk: [u8; X25519_KEY_LEN],
    tag: [u8; 4],
}

impl PartialEq for HybridPqRecipient {
    fn eq(&self, other: &Self) -> bool {
        self.ek_bytes == other.ek_bytes && self.x25519_pk == other.x25519_pk
    }
}

impl Eq for HybridPqRecipient {}

impl std::fmt::Debug for HybridPqRecipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HybridPqRecipient({}:{})",
            TAG_MLKEM1024_X25519_SHA512,
            B64.encode(self.tag)
        )
    }
}

impl HybridPqRecipient {
    pub fn from_raw(
        ek_bytes: [u8; MLKEM1024_EK_LEN],
        x25519_pk: [u8; X25519_KEY_LEN],
    ) -> Result<Self, HybridPqError> {
        if is_all_zero_32(&x25519_pk) {
            return Err(HybridPqError::InvalidRecipient(
                "X25519 public key is all zeros".into(),
            ));
        }
        let ek = EncapsulationKey::new(&ek_bytes.into()).map_err(|_| {
            HybridPqError::InvalidRecipient("invalid ML-KEM-1024 encapsulation key".into())
        })?;
        let tag = compute_recipient_tag(&ek_bytes, &x25519_pk);
        Ok(Self {
            ek_bytes,
            ek: Box::new(ek),
            x25519_pk,
            tag,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridPqError> {
        if bytes.len() != PUBLIC_KEY_BYTES_LEN {
            return Err(HybridPqError::InvalidRecipient(format!(
                "expected {PUBLIC_KEY_BYTES_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut ek_bytes = [0u8; MLKEM1024_EK_LEN];
        let mut x25519_pk = [0u8; X25519_KEY_LEN];
        ek_bytes.copy_from_slice(&bytes[..MLKEM1024_EK_LEN]);
        x25519_pk.copy_from_slice(&bytes[MLKEM1024_EK_LEN..]);
        Self::from_raw(ek_bytes, x25519_pk)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(PUBLIC_KEY_BYTES_LEN);
        payload.extend_from_slice(&self.ek_bytes);
        payload.extend_from_slice(&self.x25519_pk);
        payload
    }

    pub fn from_armored(s: &str) -> Result<Self, HybridPqError> {
        if is_forbidden_mlkem768_key(s) {
            return Err(HybridPqError::ForbiddenMlkem768);
        }
        let bytes = crate::bech32::decode_public(s, RECIPIENT_HRP).ok_or_else(|| {
            HybridPqError::InvalidRecipient(format!("expected `{RECIPIENT_HRP}1...` bech32 key"))
        })?;
        Self::from_bytes(&bytes)
    }

    pub fn to_armored(&self) -> ArmoredAgeRecipient {
        let mut payload = [0u8; PUBLIC_KEY_BYTES_LEN];
        payload[..MLKEM1024_EK_LEN].copy_from_slice(&self.ek_bytes);
        payload[MLKEM1024_EK_LEN..].copy_from_slice(&self.x25519_pk);
        ArmoredAgeRecipient::from_trusted(crate::bech32::encode_public(RECIPIENT_HRP, &payload))
    }

    pub fn recipient_tag(&self) -> [u8; 4] {
        self.tag
    }

    pub fn descriptor(&self) -> String {
        format!("{}:{}", TAG_MLKEM1024_X25519_SHA512, B64.encode(self.tag))
    }

    pub fn encrypt_stanza(&self, file_key: &FileKey) -> Result<Stanza, HybridPqError> {
        let mut rng = rand::rng();

        let mut eph_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(eph_bytes.as_mut());
        let eph_sk = X25519Secret::from(*eph_bytes);
        let eph_pk = X25519Public::from(&eph_sk);
        let recip_x25519 = X25519Public::from(self.x25519_pk);
        let ss_x25519 = Zeroizing::new(eph_sk.diffie_hellman(&recip_x25519).to_bytes());
        if is_all_zero_32(&ss_x25519) {
            return Err(HybridPqError::Crypto(
                "X25519 shared secret is all zeros (low-order point)".into(),
            ));
        }

        let mut m = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(m.as_mut());
        let (ct_arr, ss_arr) = self.ek.encapsulate_deterministic(&B32::from(*m));
        let ct_mlkem: [u8; MLKEM1024_CT_LEN] = ct_arr.as_slice().try_into().map_err(|_| {
            HybridPqError::Crypto("unexpected ML-KEM-1024 ciphertext length".into())
        })?;
        let ss_mlkem = Zeroizing::new(
            <[u8; 32]>::try_from(ss_arr.as_slice()).map_err(|_| {
                HybridPqError::Crypto("unexpected ML-KEM-1024 shared key length".into())
            })?,
        );

        let body_key = combine_body_key(
            &ss_mlkem,
            &ss_x25519,
            &ct_mlkem,
            eph_pk.as_bytes(),
            &self.ek_bytes,
            &self.x25519_pk,
        );
        let cipher = Aes256Gcm::new((&*body_key).into());
        let nonce = [0u8; 12];
        let wrapped = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: file_key.as_slice(),
                    aad: AEAD_AD,
                },
            )
            .map_err(|_| HybridPqError::Crypto("AEAD wrap failed".into()))?;
        debug_assert_eq!(wrapped.len(), WRAPPED_FILE_KEY_LEN);

        let mut body = Vec::with_capacity(STANZA_BODY_LEN);
        body.extend_from_slice(&ct_mlkem);
        body.extend_from_slice(&wrapped);

        Ok(Stanza {
            tag: TAG_MLKEM1024_X25519_SHA512.to_string(),
            args: vec![B64.encode(eph_pk.as_bytes()), B64.encode(self.tag)],
            body,
        })
    }
}

pub struct HybridPqIdentity {
    seed: Zeroizing<[u8; 32]>,
    dk_mlkem: DecapsulationKey,
    x25519_sk: X25519Secret,
    recipient: HybridPqRecipient,
}

impl Clone for HybridPqIdentity {
    fn clone(&self) -> Self {
        Self::from_seed(*self.seed)
    }
}

impl std::fmt::Debug for HybridPqIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HybridPqIdentity({:?})", self.recipient)
    }
}

impl HybridPqIdentity {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(seed.as_mut());
        Self::from_seed(*seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let seed = Zeroizing::new(seed);
        let hk = Hkdf::<Sha512>::new(None, &*seed);

        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        let mut x_bytes = Zeroizing::new([0u8; 32]);
        hk.expand(SEED_INFO_MLKEM_D, d.as_mut())
            .expect("32-byte HKDF-SHA512 expand");
        hk.expand(SEED_INFO_MLKEM_Z, z.as_mut())
            .expect("32-byte HKDF-SHA512 expand");
        hk.expand(SEED_INFO_X25519, x_bytes.as_mut())
            .expect("32-byte HKDF-SHA512 expand");

        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        mlkem_seed[..32].copy_from_slice(&*d);
        mlkem_seed[32..].copy_from_slice(&*z);
        let dk_mlkem = DecapsulationKey::from_seed(Seed::from(*mlkem_seed));
        let ek = dk_mlkem.encapsulation_key().clone();
        let ek_enc = ek.to_bytes();
        let mut ek_bytes = [0u8; MLKEM1024_EK_LEN];
        ek_bytes.copy_from_slice(ek_enc.as_slice());

        let x25519_sk = X25519Secret::from(*x_bytes);
        let x25519_pk = X25519Public::from(&x25519_sk).to_bytes();
        let tag = compute_recipient_tag(&ek_bytes, &x25519_pk);
        let recipient = HybridPqRecipient {
            ek_bytes,
            ek: Box::new(ek),
            x25519_pk,
            tag,
        };
        Self {
            seed,
            dk_mlkem,
            x25519_sk,
            recipient,
        }
    }

    pub fn from_armored_secret(s: &str) -> Result<Self, HybridPqError> {
        if is_forbidden_mlkem768_key(s) {
            return Err(HybridPqError::ForbiddenMlkem768);
        }
        let bytes = crate::bech32::decode(s, SECRET_HRP)
            .map(Zeroizing::new)
            .ok_or_else(|| {
                HybridPqError::InvalidSecret(format!(
                    "expected `{}1...` bech32 secret",
                    SECRET_HRP.to_ascii_uppercase()
                ))
            })?;
        if bytes.len() != 32 {
            return Err(HybridPqError::InvalidSecret(format!(
                "expected 32-byte seed, got {}",
                bytes.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        Ok(Self::from_seed(*seed))
    }

    pub fn to_armored_secret(&self) -> ArmoredAgeSecret {
        let mut encoded = Zeroizing::new(crate::bech32::encode(SECRET_HRP, &*self.seed));
        encoded.make_ascii_uppercase();
        ArmoredAgeSecret::from_zeroizing(encoded)
    }

    pub fn to_public(&self) -> &HybridPqRecipient {
        &self.recipient
    }

    pub fn armored_pubkey(&self) -> ArmoredAgeRecipient {
        self.recipient.to_armored()
    }
}

impl Identity for HybridPqIdentity {
    fn try_unwrap_stanza(&self, stanza: &Stanza) -> Result<Option<FileKey>, IdentityError> {
        if stanza.tag != TAG_MLKEM1024_X25519_SHA512 {
            return Ok(None);
        }
        if stanza.args.len() != 2 || stanza.body.len() != STANZA_BODY_LEN {
            return Ok(None);
        }
        let tag_bytes = match B64.decode(stanza.args[1].as_bytes()) {
            Ok(b) if b.len() == 4 => b,
            _ => return Ok(None),
        };
        if !bool::from(tag_bytes.as_slice().ct_eq(&self.recipient.tag)) {
            return Ok(None);
        }

        let eph_bytes = B64
            .decode(stanza.args[0].as_bytes())
            .map_err(|e| IdentityError::Crypto(format!("mlkem1024x25519 eph_pk base64: {e}")))?;
        let eph_arr: [u8; 32] = eph_bytes.try_into().map_err(|_| {
            IdentityError::Crypto("mlkem1024x25519 eph_pk must be 32 bytes".into())
        })?;
        let ss_x25519 = Zeroizing::new(
            self.x25519_sk
                .diffie_hellman(&X25519Public::from(eph_arr))
                .to_bytes(),
        );
        let bad_x25519 = ss_x25519.as_slice().ct_eq(&[0u8; 32]);

        // Never short-circuit before ML-KEM decapsulation and AEAD verification.
        let (ct_slice, wrapped_slice) = stanza.body.split_at(MLKEM1024_CT_LEN);
        let ct_mlkem: [u8; MLKEM1024_CT_LEN] = ct_slice
            .try_into()
            .expect("split_at(MLKEM1024_CT_LEN) has exact length");
        let ss_arr = self.dk_mlkem.decapsulate(&ct_mlkem.into());
        let ss_mlkem = Zeroizing::new(
            <[u8; 32]>::try_from(ss_arr.as_slice()).map_err(|_| {
                IdentityError::Crypto("unexpected ML-KEM-1024 shared key length".into())
            })?,
        );

        let body_key = combine_body_key(
            &ss_mlkem,
            &ss_x25519,
            &ct_mlkem,
            &eph_arr,
            &self.recipient.ek_bytes,
            &self.recipient.x25519_pk,
        );

        let cipher = Aes256Gcm::new((&*body_key).into());
        let nonce = [0u8; 12];
        let (ct_fk, tag_fk) = wrapped_slice.split_at(32);
        let tag_arr = Tag::try_from(tag_fk).expect("wrapped_slice has 32-byte ciphertext + 16-byte tag");
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(ct_fk);
        let aead_ok = cipher
            .decrypt_inout_detached(
                (&nonce).into(),
                AEAD_AD,
                out.as_mut_slice().into(),
                &tag_arr,
            )
            .is_ok();
        let valid = subtle::Choice::from(u8::from(aead_ok)) & !bad_x25519;
        if bool::from(valid) {
            Ok(Some(out))
        } else {
            // Tag matched our 4-byte prefix by collision, corrupted stanza,
            // or low-order X25519 ephemeral point; `out` is zeroized on drop.
            drop(out);
            Ok(None)
        }
    }

    fn display(&self) -> &str {
        TAG_MLKEM1024_X25519_SHA512
    }
}

/// Extract the 4-byte recipient tag from a `mlkem1024x25519-sha512` stanza.
pub fn mlkem1024_x25519_recipient_tag(stanza: &Stanza) -> Option<[u8; 4]> {
    if stanza.tag != TAG_MLKEM1024_X25519_SHA512 || stanza.args.len() != 2 {
        return None;
    }
    let bytes = B64.decode(stanza.args[1].as_bytes()).ok()?;
    bytes.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_keypair_armored_roundtrip_and_stanza_open() {
        let id = HybridPqIdentity::generate();
        let pub_armored = id.armored_pubkey();
        let sec_armored = id.to_armored_secret();

        assert!(pub_armored.as_str().starts_with("age1mlkem1024x255191"));
        assert!(sec_armored
            .expose_secret()
            .starts_with("AGE-SECRET-KEY-MLKEM1024X25519-1"));

        let parsed_pub = HybridPqRecipient::from_armored(pub_armored.as_str()).unwrap();
        let parsed_id = HybridPqIdentity::from_armored_secret(sec_armored.expose_secret()).unwrap();
        assert_eq!(&parsed_pub, parsed_id.to_public());
        assert_eq!(parsed_pub.recipient_tag(), id.to_public().recipient_tag());

        let fk = Zeroizing::new([0x42u8; 32]);
        let stanza = parsed_pub.encrypt_stanza(&fk).unwrap();
        assert_eq!(stanza.tag, TAG_MLKEM1024_X25519_SHA512);
        assert_eq!(stanza.args.len(), 2);
        assert_eq!(stanza.body.len(), STANZA_BODY_LEN);
        assert_eq!(STANZA_BODY_LEN, 1616);

        let opened = parsed_id.try_unwrap_stanza(&stanza).unwrap().unwrap();
        assert_eq!(&*opened, &*fk);

        let other = HybridPqIdentity::generate();
        assert!(other.try_unwrap_stanza(&stanza).unwrap().is_none());
    }

    #[test]
    fn tampered_mlkem_ciphertext_or_eph_x25519_fails_combiner() {
        let id = HybridPqIdentity::generate();
        let fk = Zeroizing::new([0x77u8; 32]);
        let stanza = id.to_public().encrypt_stanza(&fk).unwrap();

        let mut bad_pq = stanza.clone();
        bad_pq.body[0] ^= 0x01;
        assert!(id.try_unwrap_stanza(&bad_pq).unwrap().is_none());

        let mut bad_x = stanza.clone();
        let mut eph = B64.decode(bad_x.args[0].as_bytes()).unwrap();
        eph[0] ^= 0x01;
        bad_x.args[0] = B64.encode(&eph);
        assert!(id.try_unwrap_stanza(&bad_x).unwrap().is_none());
    }

    #[test]
    fn forbids_mlkem768_keys_and_tags() {
        assert!(matches!(
            HybridPqRecipient::from_armored("age1pq1qqqqqqqqqqqqqqqqqqqq"),
            Err(HybridPqError::ForbiddenMlkem768)
        ));
        assert!(matches!(
            HybridPqRecipient::from_armored("age1tagpq1qqqqqqqqqqqqqqqqqq"),
            Err(HybridPqError::ForbiddenMlkem768)
        ));
        assert!(matches!(
            HybridPqIdentity::from_armored_secret("AGE-SECRET-KEY-PQ-1QQQQQQ"),
            Err(HybridPqError::ForbiddenMlkem768)
        ));
        assert!(is_forbidden_mlkem768_tag("mlkem768x25519"));
        assert!(is_forbidden_mlkem768_tag("mlkem768p256tag"));
        assert!(!is_forbidden_mlkem768_tag(TAG_MLKEM1024_X25519_SHA512));
        assert!(is_legacy_mlkem1024_sha256_tag("mlkem1024x25519-sha256"));
        assert!(!is_legacy_mlkem1024_sha256_tag(TAG_MLKEM1024_X25519_SHA512));
    }

    #[test]
    fn low_order_x25519_ephemeral_returns_uniform_ok_none() {
        let id = HybridPqIdentity::generate();
        let fk = Zeroizing::new([0x5au8; 32]);
        let stanza = id.to_public().encrypt_stanza(&fk).unwrap();

        let mut low_order_u1 = [0u8; 32];
        low_order_u1[0] = 1;

        for low_order_eph in [[0u8; 32], low_order_u1] {
            let mut tampered = stanza.clone();
            tampered.args[0] = B64.encode(low_order_eph);
            assert!(
                id.try_unwrap_stanza(&tampered)
                    .expect("low-order point must return Ok(None), not Err")
                    .is_none()
            );

            let ek = EncapsulationKey::new(&id.recipient.ek_bytes.into()).unwrap();
            let (ct_arr, ss_arr) = ek.encapsulate_deterministic(&B32::from([0x22u8; 32]));
            let ct_mlkem: [u8; MLKEM1024_CT_LEN] = ct_arr.as_slice().try_into().unwrap();
            let ss_mlkem: [u8; 32] = ss_arr.as_slice().try_into().unwrap();
            let body_key = combine_body_key(
                &ss_mlkem,
                &[0u8; 32],
                &ct_mlkem,
                &low_order_eph,
                &id.recipient.ek_bytes,
                &id.recipient.x25519_pk,
            );
            let cipher = Aes256Gcm::new((&*body_key).into());
            let nonce = [0u8; 12];
            let wrapped = cipher
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: fk.as_slice(),
                        aad: AEAD_AD,
                    },
                )
                .unwrap();
            let mut body = Vec::with_capacity(STANZA_BODY_LEN);
            body.extend_from_slice(&ct_mlkem);
            body.extend_from_slice(&wrapped);
            let forged = Stanza {
                tag: TAG_MLKEM1024_X25519_SHA512.to_string(),
                args: vec![B64.encode(low_order_eph), B64.encode(id.recipient.tag)],
                body,
            };
            assert!(
                id.try_unwrap_stanza(&forged)
                    .expect("forged low-order stanza must return Ok(None), not Err")
                    .is_none()
            );
        }
    }
}
