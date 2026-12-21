use aes_gcm::{
    Aes256Gcm, Tag,
    aead::{Aead, AeadInOut, KeyInit, Payload},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD_NO_PAD as B64, URL_SAFE_NO_PAD as B64URL},
};
use hkdf::Hkdf;
use p256::{
    PublicKey as P256PublicKey, SecretKey as P256SecretKey, elliptic_curve::Generate,
    elliptic_curve::sec1::ToSec1Point,
};
use rand_core::Rng;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::identity::FileKey;
use crate::stanza::Stanza;

pub const FILE_KEY_LEN: usize = 32;
pub const WRAPPED_FILEKEY_LEN: usize = FILE_KEY_LEN + 16;

pub use crate::container::TAG_ARGON2ID_V2;
pub use crate::hybrid_pq::TAG_MLKEM1024_X25519_SHA512;

/// P-256 PIV stanza (`[recipient_tag, ephemeral_pub]`, 6 + 44 base64 chars;
/// [`PivStanzaKind::P256`]).
pub const TAG_PIV_P256: &str = "piv-p256";

/// X25519 PIV stanza (`[ephemeral_pub, recipient_tag]`, 43 + 6 base64 chars;
/// [`PivStanzaKind::X25519V2`]), binding both ephemeral and recipient public keys
/// into the HKDF-SHA512 salt.
pub const TAG_PIV_X25519_V2: &str = "piv-x25519-v2";

pub const TAG_FIDO2_HMAC: &str = "fido2-hmac";

pub const TAG_WEBAUTHN_PRF_V1: &str = "webauthn-prf-v1";

/// Every tag a ragewarden client can name a recipient by, for header
/// inspection (`stanza_descriptor`-style code in the frontends).
pub const RECIPIENT_TAGS: &[&str] = &[
    TAG_MLKEM1024_X25519_SHA512,
    TAG_ARGON2ID_V2,
    TAG_PIV_P256,
    TAG_PIV_X25519_V2,
    TAG_FIDO2_HMAC,
    TAG_WEBAUTHN_PRF_V1,
];

const HKDF_INFO_PIV_X25519_V2: &[u8] = TAG_PIV_X25519_V2.as_bytes();
const HKDF_INFO_PIV_P256: &[u8] = TAG_PIV_P256.as_bytes();
const HKDF_INFO_FIDO2_HMAC: &[u8] = TAG_FIDO2_HMAC.as_bytes();
const HKDF_INFO_WEBAUTHN_PRF: &[u8] = TAG_WEBAUTHN_PRF_V1.as_bytes();

const AD_PIV_X25519_V2: &[u8] = TAG_PIV_X25519_V2.as_bytes();
const AD_PIV_P256: &[u8] = b"";
const AD_FIDO2_HMAC: &[u8] = TAG_FIDO2_HMAC.as_bytes();
const AD_WEBAUTHN_PRF: &[u8] = TAG_WEBAUTHN_PRF_V1.as_bytes();

pub const WRAP_SALT_LEN: usize = 32;

const PRF_ARGS_COUNT: usize = 4;

#[derive(Debug, Error)]
pub enum StanzaFormatError {
    #[error("stanza shape: {0}")]
    Shape(String),

    #[error("base64: {0}")]
    Base64(String),

    #[error("aead decrypt failed (wrong key or tampered)")]
    AeadFailed,

    #[error("body length: expected {expected}, got {got}")]
    BodyLength { expected: usize, got: usize },
}

/// The two PIV stanza shapes this crate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PivStanzaKind {
    /// `-> piv-x25519-v2 <x25519_ephemeral_pub> <recipient_tag>`, HKDF-SHA512
    /// salt = ephemeral pub || recipient pub.
    X25519V2,
    /// `-> piv-p256 <recipient_tag> <p256_ephemeral_pub_compressed>`,
    /// HKDF-SHA512 salt = ephemeral pub || recipient pub, no associated data.
    P256,
}

const B64_LEN_4: usize = 6;
const B64_LEN_32: usize = 43;
const B64_LEN_33: usize = 44;

/// Classifies a PIV stanza by tag and argument shape, or `None` when it is
/// not one this crate reads.
pub fn piv_stanza_kind(stanza: &Stanza) -> Option<PivStanzaKind> {
    if stanza.args.len() != 2 {
        return None;
    }
    match (stanza.tag.as_str(), stanza.args[0].len(), stanza.args[1].len()) {
        (TAG_PIV_X25519_V2, B64_LEN_32, B64_LEN_4) => Some(PivStanzaKind::X25519V2),
        (TAG_PIV_P256, B64_LEN_4, B64_LEN_33) => Some(PivStanzaKind::P256),
        _ => None,
    }
}

/// True for the retired pre-v2 `piv-p256` X25519 stanza shape (`[43, 6]`),
/// which did not bind the recipient public key into its HKDF salt.
pub fn is_legacy_piv_x25519_v1(stanza: &Stanza) -> bool {
    stanza.tag == TAG_PIV_P256
        && stanza.args.len() == 2
        && stanza.args[0].len() == B64_LEN_32
        && stanza.args[1].len() == B64_LEN_4
}

/// The first four bytes of SHA-256 over the recipient's public key bytes (raw
/// 32-byte X25519, or 33-byte compressed SEC1 P-256) -- a non-secret matching
/// hint shared across Rust, JS (`native-proof.js`), and Kotlin clients.
pub fn piv_recipient_tag(recipient_pubkey: &[u8]) -> [u8; 4] {
    use sha2::Digest;
    let h = Sha256::digest(recipient_pubkey);
    let mut out = [0u8; 4];
    out.copy_from_slice(&h[..4]);
    out
}

/// Wraps a 256-bit file key to an X25519 PIV slot (`piv-x25519-v2`,
/// HKDF-SHA512 with salt `eph_pub || recipient_pub` + AES-256-GCM).
pub fn encrypt_piv_x25519_stanza(
    file_key: &[u8; FILE_KEY_LEN],
    recipient_pubkey: &[u8; 32],
) -> Stanza {
    let mut eph_seed = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(eph_seed.as_mut());
    piv_x25519_stanza_from(file_key, recipient_pubkey, &eph_seed)
}

fn piv_x25519_stanza_from(
    file_key: &[u8; FILE_KEY_LEN],
    recipient_pubkey: &[u8; 32],
    eph_seed: &[u8; 32],
) -> Stanza {
    let eph_secret = X25519Secret::from(*eph_seed);
    let eph_public = X25519Public::from(&eph_secret);
    let shared = Zeroizing::new(
        eph_secret
            .diffie_hellman(&X25519Public::from(*recipient_pubkey))
            .to_bytes(),
    );

    let salt = concat_salt(eph_public.as_bytes(), recipient_pubkey);
    let body_key = hkdf_extract_expand(Some(&salt), HKDF_INFO_PIV_X25519_V2, &*shared);
    let body = aead_encrypt_filekey(&body_key, AD_PIV_X25519_V2, file_key);

    Stanza {
        tag: TAG_PIV_X25519_V2.to_string(),
        args: vec![
            B64.encode(eph_public.as_bytes()),
            B64.encode(piv_recipient_tag(recipient_pubkey)),
        ],
        body,
    }
}

/// The ephemeral X25519 public key of a `piv-x25519-v2` stanza: what the
/// card's GENERAL AUTHENTICATE needs.
pub fn piv_x25519_ephemeral_pub(stanza: &Stanza) -> Result<[u8; 32], StanzaFormatError> {
    expect_piv_kind(stanza, &[PivStanzaKind::X25519V2])?;
    decode_fixed::<32>(&stanza.args[0], "ephemeral pub")
}

pub fn piv_x25519_recipient_tag(stanza: &Stanza) -> Result<[u8; 4], StanzaFormatError> {
    expect_piv_kind(stanza, &[PivStanzaKind::X25519V2])?;
    decode_fixed::<4>(&stanza.args[1], "recipient tag")
}

/// Unwraps a `piv-x25519-v2` stanza given the ECDH share the card computed and
/// the slot's own public key, which is bound into the HKDF salt.
pub fn decrypt_piv_x25519_with_ecdh_share(
    stanza: &Stanza,
    ecdh_share: &[u8; 32],
    recipient_pubkey: &[u8; 32],
) -> Result<FileKey, StanzaFormatError> {
    expect_piv_kind(stanza, &[PivStanzaKind::X25519V2])?;
    let eph_pub = decode_fixed::<32>(&stanza.args[0], "ephemeral pub")?;
    if bool::from(ecdh_share.ct_eq(&[0u8; 32])) {
        return Err(StanzaFormatError::AeadFailed);
    }
    let salt = concat_salt(&eph_pub, recipient_pubkey);
    let body_key = hkdf_extract_expand(Some(&salt), HKDF_INFO_PIV_X25519_V2, ecdh_share);
    aead_decrypt_filekey(&body_key, AD_PIV_X25519_V2, &stanza.body)
}

/// Wraps a 256-bit file key to a P-256 PIV slot (`piv-p256`, HKDF-SHA512 + AES-256-GCM).
pub fn encrypt_piv_ec_p256_stanza(
    file_key: &[u8; FILE_KEY_LEN],
    recipient_pubkey_sec1_compressed: &[u8],
) -> Result<Stanza, StanzaFormatError> {
    let eph = P256SecretKey::generate_from_rng(&mut rand::rng());
    piv_ec_p256_stanza_from(file_key, recipient_pubkey_sec1_compressed, &eph)
}

fn piv_ec_p256_stanza_from(
    file_key: &[u8; FILE_KEY_LEN],
    recipient_pubkey_sec1_compressed: &[u8],
    eph: &P256SecretKey,
) -> Result<Stanza, StanzaFormatError> {
    let recipient_pk = p256_compressed_point(recipient_pubkey_sec1_compressed, "PIV P-256 pubkey")?;
    let eph_point = eph.public_key().to_sec1_point(true);
    let shared = p256_diffie_hellman(eph, &recipient_pk);
    let salt = concat_salt(eph_point.as_bytes(), recipient_pubkey_sec1_compressed);
    let body_key = hkdf_extract_expand(
        Some(&salt),
        HKDF_INFO_PIV_P256,
        shared.raw_secret_bytes().as_slice(),
    );
    Ok(Stanza {
        tag: TAG_PIV_P256.to_string(),
        args: vec![
            B64.encode(piv_recipient_tag(recipient_pubkey_sec1_compressed)),
            B64.encode(eph_point.as_bytes()),
        ],
        body: aead_encrypt_filekey(&body_key, AD_PIV_P256, file_key),
    })
}

/// The compressed SEC1 ephemeral point of a P-256 PIV stanza, validated as a
/// point on the curve.
pub fn piv_ec_p256_ephemeral_pub(stanza: &Stanza) -> Result<[u8; 33], StanzaFormatError> {
    expect_piv_kind(stanza, &[PivStanzaKind::P256])?;
    let bytes = decode_fixed::<33>(&stanza.args[1], "ephemeral pub")?;
    p256_compressed_point(&bytes, "ephemeral pub")?;
    Ok(bytes)
}

pub fn piv_ec_p256_recipient_tag(stanza: &Stanza) -> Result<[u8; 4], StanzaFormatError> {
    expect_piv_kind(stanza, &[PivStanzaKind::P256])?;
    decode_fixed::<4>(&stanza.args[0], "recipient tag")
}

/// Unwraps a P-256 PIV stanza given the P-256 ECDH share (the x-coordinate the
/// card returns) and the slot's compressed public key.
pub fn decrypt_piv_ec_p256_with_ecdh_share(
    stanza: &Stanza,
    ecdh_share: &[u8; 32],
    recipient_pubkey_sec1_compressed: &[u8],
) -> Result<FileKey, StanzaFormatError> {
    let eph = piv_ec_p256_ephemeral_pub(stanza)?;
    let salt = concat_salt(&eph, recipient_pubkey_sec1_compressed);
    let body_key = hkdf_extract_expand(Some(&salt), HKDF_INFO_PIV_P256, ecdh_share);
    aead_decrypt_filekey(&body_key, AD_PIV_P256, &stanza.body)
}

fn expect_piv_kind(
    stanza: &Stanza,
    allowed: &[PivStanzaKind],
) -> Result<PivStanzaKind, StanzaFormatError> {
    match piv_stanza_kind(stanza) {
        Some(k) if allowed.contains(&k) => Ok(k),
        Some(k) => Err(StanzaFormatError::Shape(format!(
            "{} stanza is {k:?}, expected one of {allowed:?}",
            stanza.tag
        ))),
        None => Err(StanzaFormatError::Shape(format!(
            "not a PIV stanza this crate reads: tag {} with {} args",
            stanza.tag,
            stanza.args.len()
        ))),
    }
}

fn decode_fixed<const N: usize>(arg: &str, what: &str) -> Result<[u8; N], StanzaFormatError> {
    let bytes = B64
        .decode(arg.as_bytes())
        .map_err(|e| StanzaFormatError::Base64(format!("{what}: {e}")))?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        StanzaFormatError::Shape(format!("{what} must be {N} bytes, got {}", b.len()))
    })
}

fn p256_compressed_point(bytes: &[u8], what: &str) -> Result<P256PublicKey, StanzaFormatError> {
    if !is_valid_p256_sec1_compressed(bytes) {
        return Err(StanzaFormatError::Shape(format!(
            "{what} must be a 33-byte SEC1-compressed P-256 point"
        )));
    }
    P256PublicKey::from_sec1_bytes(bytes)
        .map_err(|_| StanzaFormatError::Shape(format!("{what} is not on the curve")))
}

fn concat_salt(ephemeral: &[u8], recipient: &[u8]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(ephemeral.len() + recipient.len());
    salt.extend_from_slice(ephemeral);
    salt.extend_from_slice(recipient);
    salt
}

fn p256_diffie_hellman(eph: &P256SecretKey, peer: &P256PublicKey) -> p256::ecdh::SharedSecret {
    p256::ecdh::diffie_hellman(eph.to_nonzero_scalar(), peer.as_affine())
}

pub fn encrypt_fido2_hmac_with_prf(
    file_key: &[u8; FILE_KEY_LEN],
    credential_id: &[u8],
    salt: &[u8; 32],
    rp_id: &str,
    prf_output: &[u8; 32],
) -> Stanza {
    fido2_hmac_stanza_from(
        file_key,
        credential_id,
        salt,
        rp_id,
        prf_output,
        &fresh_wrap_salt(),
    )
}

fn fido2_hmac_stanza_from(
    file_key: &[u8; FILE_KEY_LEN],
    credential_id: &[u8],
    salt: &[u8; 32],
    rp_id: &str,
    prf_output: &[u8; 32],
    wrap_salt: &[u8; WRAP_SALT_LEN],
) -> Stanza {
    let body_key = prf_body_key(salt, wrap_salt, HKDF_INFO_FIDO2_HMAC, prf_output);
    let body = aead_encrypt_filekey(&body_key, AD_FIDO2_HMAC, file_key);

    Stanza {
        tag: TAG_FIDO2_HMAC.to_string(),
        args: vec![
            B64URL.encode(credential_id),
            B64.encode(salt),
            rp_id.to_string(),
            B64.encode(wrap_salt),
        ],
        body,
    }
}

pub fn decrypt_fido2_hmac_with_prf(
    stanza: &Stanza,
    prf_output: &[u8; 32],
) -> Result<FileKey, StanzaFormatError> {
    if stanza.tag != TAG_FIDO2_HMAC {
        return Err(StanzaFormatError::Shape(format!(
            "expected tag {TAG_FIDO2_HMAC}, got {}",
            stanza.tag
        )));
    }
    let salt = fido2_hmac_salt(stanza)?;
    let wrap_salt = fido2_hmac_wrap_salt(stanza)?;
    let body_key = prf_body_key(&salt, &wrap_salt, HKDF_INFO_FIDO2_HMAC, prf_output);
    aead_decrypt_filekey(&body_key, AD_FIDO2_HMAC, &stanza.body)
}

pub fn fido2_hmac_credential_id(stanza: &Stanza) -> Result<Vec<u8>, StanzaFormatError> {
    if stanza.tag != TAG_FIDO2_HMAC {
        return Err(StanzaFormatError::Shape(format!(
            "expected tag fido2-hmac, got {}",
            stanza.tag
        )));
    }
    check_prf_stanza_arity(stanza, TAG_FIDO2_HMAC)?;
    B64URL
        .decode(stanza.args[0].as_bytes())
        .map_err(|e| StanzaFormatError::Base64(format!("credential id: {e}")))
}

pub fn fido2_hmac_salt(stanza: &Stanza) -> Result<[u8; 32], StanzaFormatError> {
    check_prf_stanza_arity(stanza, TAG_FIDO2_HMAC)?;
    decode_salt_arg(&stanza.args[1], "salt")
}

pub fn fido2_hmac_rp_id(stanza: &Stanza) -> Result<&str, StanzaFormatError> {
    check_prf_stanza_arity(stanza, TAG_FIDO2_HMAC)?;
    Ok(stanza.args[2].as_str())
}

pub fn fido2_hmac_wrap_salt(stanza: &Stanza) -> Result<[u8; 32], StanzaFormatError> {
    check_prf_stanza_arity(stanza, TAG_FIDO2_HMAC)?;
    decode_wrap_salt_arg(&stanza.args[3])
}

pub fn encrypt_webauthn_prf_with_prf(
    file_key: &[u8; FILE_KEY_LEN],
    credential_id: &[u8],
    salt: &[u8; 32],
    rp_id: &str,
    prf_output: &[u8; 32],
) -> Stanza {
    webauthn_prf_stanza_from(
        file_key,
        credential_id,
        salt,
        rp_id,
        prf_output,
        &fresh_wrap_salt(),
    )
}

fn webauthn_prf_stanza_from(
    file_key: &[u8; FILE_KEY_LEN],
    credential_id: &[u8],
    salt: &[u8; 32],
    rp_id: &str,
    prf_output: &[u8; 32],
    wrap_salt: &[u8; WRAP_SALT_LEN],
) -> Stanza {
    let body_key = prf_body_key(salt, wrap_salt, HKDF_INFO_WEBAUTHN_PRF, prf_output);
    let body = aead_encrypt_filekey(&body_key, AD_WEBAUTHN_PRF, file_key);

    Stanza {
        tag: TAG_WEBAUTHN_PRF_V1.to_string(),
        args: vec![
            B64URL.encode(credential_id),
            rp_id.to_string(),
            B64.encode(salt),
            B64.encode(wrap_salt),
        ],
        body,
    }
}

pub fn decrypt_webauthn_prf_with_prf(
    stanza: &Stanza,
    prf_output: &[u8; 32],
) -> Result<FileKey, StanzaFormatError> {
    if stanza.tag != TAG_WEBAUTHN_PRF_V1 {
        return Err(StanzaFormatError::Shape(format!(
            "expected tag {TAG_WEBAUTHN_PRF_V1}, got {}",
            stanza.tag
        )));
    }
    let salt = webauthn_prf_salt(stanza)?;
    let wrap_salt = webauthn_prf_wrap_salt(stanza)?;
    let body_key = prf_body_key(&salt, &wrap_salt, HKDF_INFO_WEBAUTHN_PRF, prf_output);
    aead_decrypt_filekey(&body_key, AD_WEBAUTHN_PRF, &stanza.body)
}

pub fn webauthn_prf_credential_id(stanza: &Stanza) -> Result<Vec<u8>, StanzaFormatError> {
    if stanza.tag != TAG_WEBAUTHN_PRF_V1 {
        return Err(StanzaFormatError::Shape(format!(
            "expected tag webauthn-prf-v1, got {}",
            stanza.tag
        )));
    }
    check_prf_stanza_arity(stanza, TAG_WEBAUTHN_PRF_V1)?;
    B64URL
        .decode(stanza.args[0].as_bytes())
        .map_err(|e| StanzaFormatError::Base64(format!("credential id: {e}")))
}

pub fn webauthn_prf_rp_id(stanza: &Stanza) -> Result<&str, StanzaFormatError> {
    check_prf_stanza_arity(stanza, TAG_WEBAUTHN_PRF_V1)?;
    Ok(stanza.args[1].as_str())
}

pub fn webauthn_prf_salt(stanza: &Stanza) -> Result<[u8; 32], StanzaFormatError> {
    check_prf_stanza_arity(stanza, TAG_WEBAUTHN_PRF_V1)?;
    decode_salt_arg(&stanza.args[2], "salt")
}

pub fn webauthn_prf_wrap_salt(stanza: &Stanza) -> Result<[u8; 32], StanzaFormatError> {
    check_prf_stanza_arity(stanza, TAG_WEBAUTHN_PRF_V1)?;
    decode_wrap_salt_arg(&stanza.args[3])
}

/// True when `stanza` is a PRF stanza (`fido2-hmac` or `webauthn-prf-v1`)
/// whose argument count is not the required 4 arguments (with `wrap_salt`).
pub fn is_malformed_prf_stanza(stanza: &Stanza) -> bool {
    (stanza.tag == TAG_WEBAUTHN_PRF_V1 || stanza.tag == TAG_FIDO2_HMAC)
        && stanza.args.len() != PRF_ARGS_COUNT
}

/// A 33-byte SEC1 point with the compressed tag (`0x02`/`0x03`) that lies on
/// P-256. `from_sec1_bytes` alone also accepts the 33-byte compact encoding
/// (`0x05`), which is not what any writer here produces.
pub fn is_valid_p256_sec1_compressed(bytes: &[u8]) -> bool {
    bytes.len() == 33
        && matches!(bytes[0], 0x02 | 0x03)
        && P256PublicKey::from_sec1_bytes(bytes).is_ok()
}

fn check_prf_stanza_arity(stanza: &Stanza, tag: &str) -> Result<(), StanzaFormatError> {
    let n = stanza.args.len();
    if n != PRF_ARGS_COUNT {
        return Err(StanzaFormatError::Shape(format!(
            "{tag} stanza must have {PRF_ARGS_COUNT} args (including wrap_salt), got {n}"
        )));
    }
    Ok(())
}

fn decode_salt_arg(arg: &str, what: &str) -> Result<[u8; 32], StanzaFormatError> {
    let bytes = B64
        .decode(arg.as_bytes())
        .map_err(|e| StanzaFormatError::Base64(format!("{what}: {e}")))?;
    if bytes.len() != WRAP_SALT_LEN {
        return Err(StanzaFormatError::Shape(format!(
            "{what} must be {WRAP_SALT_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// HMAC zero-pads keys shorter than its block size, so `prf_salt || 0^32`
/// would collide with `prf_salt` alone; no honest writer draws an all-zero
/// `wrap_salt` from the CSPRNG, so it is refused in constant time.
fn decode_wrap_salt_arg(arg: &str) -> Result<[u8; 32], StanzaFormatError> {
    let wrap = decode_salt_arg(arg, "wrap salt")?;
    if bool::from(wrap.ct_eq(&[0u8; WRAP_SALT_LEN])) {
        return Err(StanzaFormatError::Shape(
            "wrap salt is all zeros, which is forbidden".into(),
        ));
    }
    Ok(wrap)
}

fn fresh_wrap_salt() -> [u8; WRAP_SALT_LEN] {
    let mut out = [0u8; WRAP_SALT_LEN];
    rand::rng().fill_bytes(&mut out);
    out
}

fn prf_body_key(
    prf_salt: &[u8; 32],
    wrap_salt: &[u8; WRAP_SALT_LEN],
    info: &[u8],
    prf_output: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 32 + WRAP_SALT_LEN];
    salt[..32].copy_from_slice(prf_salt);
    salt[32..].copy_from_slice(wrap_salt);
    hkdf_extract_expand(Some(&salt), info, prf_output)
}

fn hkdf_extract_expand(salt: Option<&[u8]>, info: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha512>::new(salt, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is well within HKDF-SHA512 expand bounds");
    out
}

fn aead_encrypt_filekey(key: &[u8; 32], ad: &[u8], file_key: &[u8; FILE_KEY_LEN]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce = [0u8; 12];
    cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: file_key,
                aad: ad,
            },
        )
        .expect("AES-256-GCM encrypt of 32 bytes always succeeds")
}

fn aead_decrypt_filekey(
    key: &[u8; 32],
    ad: &[u8],
    body: &[u8],
) -> Result<FileKey, StanzaFormatError> {
    if body.len() != WRAPPED_FILEKEY_LEN {
        return Err(StanzaFormatError::BodyLength {
            expected: WRAPPED_FILEKEY_LEN,
            got: body.len(),
        });
    }
    let cipher = Aes256Gcm::new(key.into());
    let nonce = [0u8; 12];
    let (ct, tag) = body.split_at(FILE_KEY_LEN);
    let mut out = Zeroizing::new([0u8; FILE_KEY_LEN]);
    out.copy_from_slice(ct);
    let tag = Tag::try_from(tag).map_err(|_| StanzaFormatError::AeadFailed)?;
    cipher
        .decrypt_inout_detached(&nonce.into(), ad, out.as_mut_slice().into(), &tag)
        .map_err(|_| StanzaFormatError::AeadFailed)?;
    Ok(out)
}

/// The recipient a header stanza names from borrowed `(tag, args)` slices, or
/// `None` when it names none. Used by zero-allocation header scanners.
pub fn stanza_descriptor_parts(tag: &str, args: &[&str]) -> Option<String> {
    match tag {
        TAG_MLKEM1024_X25519_SHA512 if args.len() == 2 => {
            Some(format!("{TAG_MLKEM1024_X25519_SHA512}:{}", args[1]))
        }
        TAG_ARGON2ID_V2 => Some(tag.to_string()),
        TAG_PIV_X25519_V2
            if args.len() == 2
                && args[0].len() == B64_LEN_32
                && args[1].len() == B64_LEN_4 =>
        {
            Some(format!("{TAG_PIV_X25519_V2}:{}", args[1]))
        }
        TAG_PIV_P256
            if args.len() == 2
                && args[0].len() == B64_LEN_4
                && args[1].len() == B64_LEN_33 =>
        {
            Some(format!("{TAG_PIV_P256}:{}", args[0]))
        }
        TAG_FIDO2_HMAC if args.len() == PRF_ARGS_COUNT => {
            Some(format!("{TAG_FIDO2_HMAC}:{}", args[0]))
        }
        TAG_WEBAUTHN_PRF_V1 if args.len() == PRF_ARGS_COUNT => {
            Some(format!("{TAG_WEBAUTHN_PRF_V1}:{}", args[0]))
        }
        _ => None,
    }
}

/// The recipient a header stanza names, or `None` when it names none.
pub fn stanza_descriptor(s: &Stanza) -> Option<String> {
    let args = &s.args;
    match s.tag.as_str() {
        TAG_MLKEM1024_X25519_SHA512 if args.len() == 2 => {
            Some(format!("{TAG_MLKEM1024_X25519_SHA512}:{}", args[1]))
        }
        TAG_ARGON2ID_V2 => Some(s.tag.clone()),
        TAG_PIV_P256 | TAG_PIV_X25519_V2 => match piv_stanza_kind(s)? {
            PivStanzaKind::X25519V2 => Some(format!("{TAG_PIV_X25519_V2}:{}", args[1])),
            PivStanzaKind::P256 => Some(format!("{TAG_PIV_P256}:{}", args[0])),
        },
        TAG_FIDO2_HMAC if args.len() == PRF_ARGS_COUNT => {
            Some(format!("{TAG_FIDO2_HMAC}:{}", args[0]))
        }
        TAG_WEBAUTHN_PRF_V1 if args.len() == PRF_ARGS_COUNT => {
            Some(format!("{TAG_WEBAUTHN_PRF_V1}:{}", args[0]))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_file_key() -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        k
    }

    fn x25519_keypair_from_seed(seed: u8) -> ([u8; 32], [u8; 32]) {
        let mut s = [0u8; 32];
        s[0] = seed;
        let secret = X25519Secret::from(s);
        let public = X25519Public::from(&secret);
        (s, *public.as_bytes())
    }

    fn x25519_share(seed: [u8; 32], stanza: &Stanza) -> [u8; 32] {
        let eph = piv_x25519_ephemeral_pub(stanza).unwrap();
        *X25519Secret::from(seed)
            .diffie_hellman(&X25519Public::from(eph))
            .as_bytes()
    }

    #[test]
    fn piv_x25519_v2_round_trip_and_recipient_binding() {
        let file_key = fixed_file_key();
        let (seed, recipient_pub) = x25519_keypair_from_seed(7);
        let (_, other_pub) = x25519_keypair_from_seed(8);

        let stanza = encrypt_piv_x25519_stanza(&file_key, &recipient_pub);
        assert_eq!(stanza.tag, TAG_PIV_X25519_V2);
        assert_eq!(stanza.body.len(), WRAPPED_FILEKEY_LEN);
        assert_eq!(piv_stanza_kind(&stanza), Some(PivStanzaKind::X25519V2));
        assert_eq!(
            piv_x25519_recipient_tag(&stanza).unwrap(),
            piv_recipient_tag(&recipient_pub)
        );
        let share = x25519_share(seed, &stanza);
        let recovered =
            decrypt_piv_x25519_with_ecdh_share(&stanza, &share, &recipient_pub).unwrap();
        assert_eq!(&*recovered, &file_key);

        assert!(matches!(
            decrypt_piv_x25519_with_ecdh_share(&stanza, &share, &other_pub).unwrap_err(),
            StanzaFormatError::AeadFailed
        ));

        assert!(matches!(
            decrypt_piv_x25519_with_ecdh_share(&stanza, &[0xff; 32], &recipient_pub).unwrap_err(),
            StanzaFormatError::AeadFailed
        ));
    }

    fn p256_keypair() -> (p256::SecretKey, Vec<u8>) {
        let sk = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let pk = sk.public_key().to_sec1_point(true).as_bytes().to_vec();
        (sk, pk)
    }

    fn p256_share(sk: &p256::SecretKey, peer_compressed: &[u8]) -> [u8; 32] {
        let peer = P256PublicKey::from_sec1_bytes(peer_compressed).unwrap();
        let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine());
        shared.raw_secret_bytes().as_slice().try_into().unwrap()
    }

    #[test]
    fn piv_p256_v2_round_trip_and_tamper_detection() {
        let file_key = fixed_file_key();
        let (sk, pk) = p256_keypair();
        let stanza = encrypt_piv_ec_p256_stanza(&file_key, &pk).unwrap();
        assert_eq!(stanza.tag, TAG_PIV_P256);
        assert_eq!(stanza.args[0].len(), 6);
        assert_eq!(stanza.args[1].len(), 44);
        assert_eq!(stanza.body.len(), WRAPPED_FILEKEY_LEN);
        assert_eq!(piv_stanza_kind(&stanza), Some(PivStanzaKind::P256));
        assert_eq!(
            piv_ec_p256_recipient_tag(&stanza).unwrap(),
            piv_recipient_tag(&pk)
        );

        let eph = piv_ec_p256_ephemeral_pub(&stanza).unwrap();
        let share = p256_share(&sk, &eph);
        let recovered = decrypt_piv_ec_p256_with_ecdh_share(&stanza, &share, &pk).unwrap();
        assert_eq!(&*recovered, &file_key);

        let mut tampered = stanza.clone();
        tampered.body[0] ^= 0x01;
        assert!(matches!(
            decrypt_piv_ec_p256_with_ecdh_share(&tampered, &share, &pk).unwrap_err(),
            StanzaFormatError::AeadFailed
        ));

        let (_, other_pk) = p256_keypair();
        assert!(matches!(
            decrypt_piv_ec_p256_with_ecdh_share(&stanza, &share, &other_pk).unwrap_err(),
            StanzaFormatError::AeadFailed
        ));
    }

    #[test]
    fn legacy_piv_x25519_v1_shape_is_refused() {
        let legacy_v1 = Stanza {
            tag: TAG_PIV_P256.into(),
            args: vec!["A".repeat(B64_LEN_32), "B".repeat(B64_LEN_4)],
            body: vec![0; WRAPPED_FILEKEY_LEN],
        };
        assert!(is_legacy_piv_x25519_v1(&legacy_v1));
        assert_eq!(piv_stanza_kind(&legacy_v1), None);
        assert!(piv_x25519_ephemeral_pub(&legacy_v1).is_err());
        assert!(piv_ec_p256_ephemeral_pub(&legacy_v1).is_err());
    }

    #[test]
    fn piv_p256_rejects_an_off_curve_ephemeral_point() {
        let file_key = fixed_file_key();
        let (_, pk) = p256_keypair();
        let mut stanza = encrypt_piv_ec_p256_stanza(&file_key, &pk).unwrap();
        let mut epk = B64.decode(&stanza.args[1]).unwrap();
        epk[0] = 0x05;
        stanza.args[1] = B64.encode(&epk);
        assert!(piv_ec_p256_ephemeral_pub(&stanza).is_err());
        let mut off_curve = [0x01u8; 33];
        off_curve[0] = 0x02;
        assert!(encrypt_piv_ec_p256_stanza(&file_key, &off_curve).is_err());
    }

    #[test]
    fn fido2_hmac_round_trip() {
        let file_key = fixed_file_key();
        let credential_id = b"\x01\x02\x03\x04";
        let salt = [0xab; 32];
        let prf = [0x42; 32];
        let stanza =
            encrypt_fido2_hmac_with_prf(&file_key, credential_id, &salt, "ragewarden", &prf);
        assert_eq!(stanza.tag, "fido2-hmac");
        assert_eq!(stanza.args.len(), PRF_ARGS_COUNT);
        assert_eq!(stanza.body.len(), WRAPPED_FILEKEY_LEN);

        let recovered = decrypt_fido2_hmac_with_prf(&stanza, &prf).unwrap();
        assert_eq!(&*recovered, &file_key);
    }

    #[test]
    fn fido2_hmac_arg_extraction() {
        let file_key = fixed_file_key();
        let credential_id = b"cred-id-abc";
        let salt = [0xab; 32];
        let stanza =
            encrypt_fido2_hmac_with_prf(&file_key, credential_id, &salt, "ragewarden", &[0x42; 32]);
        assert_eq!(fido2_hmac_credential_id(&stanza).unwrap(), credential_id);
        assert_eq!(fido2_hmac_salt(&stanza).unwrap(), salt);
        assert_eq!(fido2_hmac_rp_id(&stanza).unwrap(), "ragewarden");
    }

    #[test]
    fn fido2_hmac_wrong_prf_fails() {
        let file_key = fixed_file_key();
        let stanza =
            encrypt_fido2_hmac_with_prf(&file_key, b"cred", &[0xab; 32], "ragewarden", &[0x42; 32]);
        let err = decrypt_fido2_hmac_with_prf(&stanza, &[0xff; 32]).unwrap_err();
        assert!(matches!(err, StanzaFormatError::AeadFailed));
    }

    #[test]
    fn webauthn_prf_round_trip() {
        let file_key = fixed_file_key();
        let credential_id = b"webauthn-cred";
        let salt = [0xcd; 32];
        let prf = [0x77; 32];
        let stanza =
            encrypt_webauthn_prf_with_prf(&file_key, credential_id, &salt, "ragewarden", &prf);
        assert_eq!(stanza.tag, "webauthn-prf-v1");
        assert_eq!(stanza.args.len(), PRF_ARGS_COUNT);
        assert_eq!(stanza.body.len(), WRAPPED_FILEKEY_LEN);

        assert_eq!(webauthn_prf_credential_id(&stanza).unwrap(), credential_id);
        assert_eq!(webauthn_prf_rp_id(&stanza).unwrap(), "ragewarden");
        assert_eq!(webauthn_prf_salt(&stanza).unwrap(), salt);

        let recovered = decrypt_webauthn_prf_with_prf(&stanza, &prf).unwrap();
        assert_eq!(&*recovered, &file_key);
    }

    #[test]
    fn webauthn_prf_does_not_decrypt_with_fido2_hmac_key() {
        let file_key = fixed_file_key();
        let prf = [0x55; 32];
        let salt = [0x11; 32];
        let cred = b"x";
        let s_fido = encrypt_fido2_hmac_with_prf(&file_key, cred, &salt, "rp", &prf);
        let s_prf = encrypt_webauthn_prf_with_prf(&file_key, cred, &salt, "rp", &prf);
        assert!(
            decrypt_webauthn_prf_with_prf(
                &Stanza {
                    tag: "webauthn-prf-v1".into(),
                    ..s_fido.clone()
                },
                &prf,
            )
            .is_err()
        );
        assert!(
            decrypt_fido2_hmac_with_prf(
                &Stanza {
                    tag: "fido2-hmac".into(),
                    ..s_prf.clone()
                },
                &prf,
            )
            .is_err()
        );
    }

    #[test]
    fn webauthn_prf_kat_body_bytes() {
        let file_key = fixed_file_key();
        let salt = [0xab; 32];
        let wrap_salt = [0x33; 32];
        let prf = [0x42; 32];

        let body_key = prf_body_key(&salt, &wrap_salt, HKDF_INFO_WEBAUTHN_PRF, &prf);
        let body = aead_encrypt_filekey(&body_key, AD_WEBAUTHN_PRF, &file_key);
        let body2 = aead_encrypt_filekey(&body_key, AD_WEBAUTHN_PRF, &file_key);
        assert_eq!(body, body2);
        assert_eq!(
            body.len(),
            WRAPPED_FILEKEY_LEN,
            "AES-256-GCM(32-byte pt) = 48 bytes"
        );

        let stanza = Stanza {
            tag: TAG_WEBAUTHN_PRF_V1.to_string(),
            args: vec![
                B64URL.encode(b"cred"),
                "ragewarden".into(),
                B64.encode(salt),
                B64.encode(wrap_salt),
            ],
            body,
        };
        let recovered = decrypt_webauthn_prf_with_prf(&stanza, &prf).unwrap();
        assert_eq!(&*recovered, &file_key);
    }

    fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
        a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
    }

    const FK_A: [u8; 32] = [0x11; 32];
    const FK_B: [u8; 32] = [0x22; 32];

    #[test]
    fn webauthn_prf_two_secrets_to_one_recipient_do_not_reuse_keystream() {
        let salt = [0xab; 32];
        let prf = [0x42; 32];
        let s1 = encrypt_webauthn_prf_with_prf(&FK_A, b"cred", &salt, "rp", &prf);
        let s2 = encrypt_webauthn_prf_with_prf(&FK_B, b"cred", &salt, "rp", &prf);

        assert_ne!(
            webauthn_prf_wrap_salt(&s1).unwrap(),
            webauthn_prf_wrap_salt(&s2).unwrap(),
            "wrap salt must be freshly drawn per stanza",
        );
        assert_ne!(
            xor(&s1.body[..32], &s2.body[..32]),
            xor(&FK_A, &FK_B),
            "distinct wrap_salts must derive distinct AES-GCM keys",
        );
        assert_ne!(&s1.body[32..], &s2.body[32..], "GCM tags collided");

        assert_eq!(&*decrypt_webauthn_prf_with_prf(&s1, &prf).unwrap(), &FK_A);
        assert_eq!(&*decrypt_webauthn_prf_with_prf(&s2, &prf).unwrap(), &FK_B);
    }

    #[test]
    fn fido2_hmac_two_secrets_to_one_recipient_do_not_reuse_keystream() {
        let salt = [0xcd; 32];
        let prf = [0x77; 32];
        let s1 = encrypt_fido2_hmac_with_prf(&FK_A, b"cred", &salt, "rp", &prf);
        let s2 = encrypt_fido2_hmac_with_prf(&FK_B, b"cred", &salt, "rp", &prf);

        assert_ne!(
            fido2_hmac_wrap_salt(&s1).unwrap(),
            fido2_hmac_wrap_salt(&s2).unwrap(),
        );
        assert_ne!(xor(&s1.body[..32], &s2.body[..32]), xor(&FK_A, &FK_B));
        assert_ne!(&s1.body[32..], &s2.body[32..]);

        assert_eq!(&*decrypt_fido2_hmac_with_prf(&s1, &prf).unwrap(), &FK_A);
        assert_eq!(&*decrypt_fido2_hmac_with_prf(&s2, &prf).unwrap(), &FK_B);
    }

    #[test]
    fn same_file_key_twice_to_one_recipient_yields_different_bodies() {
        let salt = [0x01; 32];
        let prf = [0x02; 32];
        let a = encrypt_webauthn_prf_with_prf(&FK_A, b"c", &salt, "rp", &prf);
        let b = encrypt_webauthn_prf_with_prf(&FK_A, b"c", &salt, "rp", &prf);
        assert_ne!(a.body, b.body);
        let c = encrypt_fido2_hmac_with_prf(&FK_A, b"c", &salt, "rp", &prf);
        let d = encrypt_fido2_hmac_with_prf(&FK_A, b"c", &salt, "rp", &prf);
        assert_ne!(c.body, d.body);
    }

    #[test]
    fn piv_two_secrets_to_one_recipient_do_not_reuse_keystream() {
        let (_, recipient_pub) = x25519_keypair_from_seed(9);
        let s1 = encrypt_piv_x25519_stanza(&FK_A, &recipient_pub);
        let s2 = encrypt_piv_x25519_stanza(&FK_B, &recipient_pub);
        assert_ne!(
            piv_x25519_ephemeral_pub(&s1).unwrap(),
            piv_x25519_ephemeral_pub(&s2).unwrap(),
            "ephemeral key must be fresh per encryption",
        );
        assert_ne!(xor(&s1.body[..32], &s2.body[..32]), xor(&FK_A, &FK_B));

        let (_, p_pub) = p256_keypair();
        let s1 = encrypt_piv_ec_p256_stanza(&FK_A, &p_pub).unwrap();
        let s2 = encrypt_piv_ec_p256_stanza(&FK_B, &p_pub).unwrap();
        assert_ne!(s1.args[1], s2.args[1]);
        assert_ne!(xor(&s1.body[..32], &s2.body[..32]), xor(&FK_A, &FK_B));
    }

    #[test]
    fn wrong_arity_prf_stanzas_are_rejected() {
        let salt = [0x33; 32];
        let prf = [0x44; 32];

        let three_arg_prf = Stanza {
            tag: TAG_WEBAUTHN_PRF_V1.into(),
            args: vec![B64URL.encode(b"cred"), "rp".into(), B64.encode(salt)],
            body: vec![0u8; WRAPPED_FILEKEY_LEN],
        };
        assert!(is_malformed_prf_stanza(&three_arg_prf));
        assert!(matches!(
            decrypt_webauthn_prf_with_prf(&three_arg_prf, &prf).unwrap_err(),
            StanzaFormatError::Shape(_)
        ));

        let three_arg_fido = Stanza {
            tag: TAG_FIDO2_HMAC.into(),
            args: vec![B64URL.encode(b"cred"), B64.encode(salt), "rp".into()],
            body: vec![0u8; WRAPPED_FILEKEY_LEN],
        };
        assert!(is_malformed_prf_stanza(&three_arg_fido));
        assert!(matches!(
            decrypt_fido2_hmac_with_prf(&three_arg_fido, &prf).unwrap_err(),
            StanzaFormatError::Shape(_)
        ));

        let s5 = Stanza {
            tag: TAG_WEBAUTHN_PRF_V1.into(),
            args: vec!["a".into(), "b".into(), "c".into(), "d".into(), "e".into()],
            body: vec![0u8; WRAPPED_FILEKEY_LEN],
        };
        assert!(is_malformed_prf_stanza(&s5));
        assert!(matches!(
            webauthn_prf_salt(&s5).unwrap_err(),
            StanzaFormatError::Shape(_)
        ));
    }

    #[test]
    fn an_all_zero_wrap_salt_is_refused() {
        let salt = [0x99; 32];
        let prf = [0x88; 32];
        let zero_prf = webauthn_prf_stanza_from(&FK_A, b"c", &salt, "rp", &prf, &[0u8; 32]);
        assert!(webauthn_prf_wrap_salt(&zero_prf).is_err());
        assert!(decrypt_webauthn_prf_with_prf(&zero_prf, &prf).is_err());

        let zero_fido = fido2_hmac_stanza_from(&FK_B, b"c", &salt, "rp", &prf, &[0u8; 32]);
        assert!(fido2_hmac_wrap_salt(&zero_fido).is_err());
        assert!(decrypt_fido2_hmac_with_prf(&zero_fido, &prf).is_err());
    }

    fn stanza_json(s: &Stanza) -> serde_json::Value {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        serde_json::json!({"tag": s.tag, "args": s.args, "body_hex": hex(&s.body)})
    }

    /// Byte-exact answers for every stanza writer from fixed keys, ephemerals
    /// and salts, pinned in `tests/vectors/stanza_kat_v2.json`.
    /// `RAGEWARDEN_BLESS_VECTORS=1` rewrites the file.
    #[test]
    fn stanza_writers_match_the_pinned_known_answers() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let fk = [0x0fu8; FILE_KEY_LEN];
        let x_secret = [0x42u8; 32];
        let x_pub = *X25519Public::from(&X25519Secret::from(x_secret)).as_bytes();
        let x_eph = [0x17u8; 32];
        let p_secret = P256SecretKey::from_slice(&[0x21u8; 32]).unwrap();
        let p_pub = p_secret
            .public_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let p_eph_bytes = [0x35u8; 32];
        let p_eph = P256SecretKey::from_slice(&p_eph_bytes).unwrap();
        let cred = b"kat-credential";
        let prf_salt = [0x51u8; 32];
        let prf_output = [0x63u8; 32];
        let wrap_salt = [0x74u8; 32];

        let stanzas = [
            (
                "piv_x25519_v2",
                piv_x25519_stanza_from(&fk, &x_pub, &x_eph),
            ),
            (
                "piv_p256",
                piv_ec_p256_stanza_from(&fk, &p_pub, &p_eph).unwrap(),
            ),
            (
                "webauthn_prf_v1",
                webauthn_prf_stanza_from(
                    &fk,
                    cred,
                    &prf_salt,
                    "kat.example",
                    &prf_output,
                    &wrap_salt,
                ),
            ),
            (
                "fido2_hmac",
                fido2_hmac_stanza_from(
                    &fk,
                    cred,
                    &prf_salt,
                    "kat.example",
                    &prf_output,
                    &wrap_salt,
                ),
            ),
        ];

        let x_share = |s: &Stanza| -> [u8; 32] {
            *X25519Secret::from(x_secret)
                .diffie_hellman(&X25519Public::from(piv_x25519_ephemeral_pub(s).unwrap()))
                .as_bytes()
        };
        for (name, s) in &stanzas {
            let recovered = match *name {
                "piv_x25519_v2" => decrypt_piv_x25519_with_ecdh_share(s, &x_share(s), &x_pub),
                "piv_p256" => decrypt_piv_ec_p256_with_ecdh_share(
                    s,
                    &p256_share(&p_secret, &piv_ec_p256_ephemeral_pub(s).unwrap()),
                    &p_pub,
                ),
                "webauthn_prf_v1" => decrypt_webauthn_prf_with_prf(s, &prf_output),
                "fido2_hmac" => decrypt_fido2_hmac_with_prf(s, &prf_output),
                other => panic!("unexpected KAT case {other}"),
            };
            assert_eq!(*recovered.unwrap(), fk, "{name} does not round-trip");
        }

        let mut doc = serde_json::json!({
            "comment": "Known answers for core::stanza_format CNSA 2.0 writers (HKDF-SHA512 + AES-256-GCM + 32-byte FileKey). Inputs are fixed; outputs must match byte for byte. Regenerate only with RAGEWARDEN_BLESS_VECTORS=1 after a deliberate format change.",
            "inputs": {
                "file_key_hex": hex(&fk),
                "x25519_recipient_secret_hex": hex(&x_secret),
                "x25519_recipient_pub_hex": hex(&x_pub),
                "x25519_ephemeral_secret_hex": hex(&x_eph),
                "p256_recipient_secret_hex": hex(&[0x21u8; 32]),
                "p256_recipient_pub_hex": hex(&p_pub),
                "p256_ephemeral_secret_hex": hex(&p_eph_bytes),
                "prf_credential_id_hex": hex(cred),
                "prf_rp_id": "kat.example",
                "prf_salt_hex": hex(&prf_salt),
                "prf_output_hex": hex(&prf_output),
                "wrap_salt_hex": hex(&wrap_salt),
            },
        });
        for (name, s) in &stanzas {
            doc[*name] = stanza_json(s);
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/stanza_kat_v2.json"
        );
        if std::env::var("RAGEWARDEN_BLESS_VECTORS").as_deref() == Ok("1") {
            std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
        }
        let pinned: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).unwrap();
        assert_eq!(
            doc, pinned,
            "a stanza writer's output drifted from the pinned answers"
        );
    }

    #[test]
    fn piv_x25519_all_zero_shared_secret_is_refused() {
        let file_key = fixed_file_key();
        let (_, recipient_pub) = x25519_keypair_from_seed(7);
        let eph_pub = [0u8; 32];
        let zero_share = [0u8; 32];

        let v2_salt = concat_salt(&eph_pub, &recipient_pub);
        let v2_key = hkdf_extract_expand(Some(&v2_salt), HKDF_INFO_PIV_X25519_V2, &zero_share);
        let v2_stanza = Stanza {
            tag: TAG_PIV_X25519_V2.to_string(),
            args: vec![
                B64.encode(eph_pub),
                B64.encode(piv_recipient_tag(&recipient_pub)),
            ],
            body: aead_encrypt_filekey(&v2_key, AD_PIV_X25519_V2, &file_key),
        };
        assert!(matches!(
            decrypt_piv_x25519_with_ecdh_share(&v2_stanza, &zero_share, &recipient_pub)
                .unwrap_err(),
            StanzaFormatError::AeadFailed
        ));
    }
}
