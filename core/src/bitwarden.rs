use base64::{Engine, engine::general_purpose::STANDARD as B64};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyInit as CipherKeyInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::Rng;
use rsa::PrivateKey;
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use sha2::Sha256;
use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use thiserror::Error;
use zeroize::Zeroizing;

pub const KDF_PBKDF2: u32 = 0;

pub const KDF_ARGON2ID: u32 = 1;

pub const KDF_ITERATIONS_DEFAULT: u32 = 600_000;

/// Hard floor for a *server-supplied* PBKDF2-SHA256 iteration count.
///
/// 100_000 is the Bitwarden client default that shipped from 2018 until the
/// 2023 bump to 600_000. A count below it (down to the 5_000 of the 2013-era
/// default, [`crate::kdf::KDF_ITERATIONS_LEGACY_MIN`]) is a legacy account: a
/// stolen master-password hash is up to 120x cheaper to crack, so login asks
/// the user to confirm it and then raises the count on the server with
/// [`crate::sync::upgrade_kdf`].
///
/// A floor alone does not close the downgrade attack: a hostile server can
/// answer prelogin with 100_000 for an account that really uses 600_000. The
/// parameters pinned from the last login catch that; see
/// [`crate::sync::check_server_kdf`].
pub const KDF_ITERATIONS_MIN: u32 = 100_000;

/// Floor for a count *this client chooses* when creating an account.
///
/// Nothing legacy can exist at registration time, so there is no reason to
/// accept less than the current OWASP / Bitwarden recommendation.
pub const KDF_ITERATIONS_MIN_NEW_ACCOUNT: u32 = KDF_ITERATIONS_DEFAULT;

pub fn kdf_type_name(kdf: u32) -> &'static str {
    match kdf {
        KDF_PBKDF2 => "PBKDF2-SHA256",
        KDF_ARGON2ID => "Argon2id",
        _ => "unknown",
    }
}

#[derive(Debug, Error)]
pub enum Type2Error {
    #[error("malformed Type-2 string")]
    Malformed,

    #[error("EncString type {0} is not Type-2 (AES-256-CBC + HMAC-SHA256); not decryptable here")]
    UnsupportedEncType(u32),

    #[error("MAC verification failed")]
    MacFailed,

    #[error("decryption failed: {0}")]
    Decrypt(String),

    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),
}

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

#[inline]
fn ct_b64_char(v: u8) -> u8 {
    let v = v & 0x3f;
    let mut c = v.wrapping_add(b'A');
    c = u8::conditional_select(&c, &v.wrapping_add(b'a' - 26), v.ct_gt(&25u8));
    c = u8::conditional_select(&c, &v.wrapping_sub(52 - b'0'), v.ct_gt(&51u8));
    c = u8::conditional_select(&c, &b'+', v.ct_eq(&62u8));
    c = u8::conditional_select(&c, &b'/', v.ct_eq(&63u8));
    c
}

fn ct_b64_encode_inner(bytes: &[u8], pad: bool) -> Zeroizing<String> {
    let full = bytes.len() / 3;
    let rem = bytes.len() % 3;
    let cap = if pad {
        bytes.len().div_ceil(3) * 4
    } else {
        full * 4
            + match rem {
                0 => 0,
                1 => 2,
                _ => 3,
            }
    };
    let mut out = Zeroizing::new(String::with_capacity(cap));
    let chunks = bytes.chunks_exact(3);
    let remainder = chunks.remainder();
    for chunk in chunks {
        let b0 = chunk[0];
        let b1 = chunk[1];
        let b2 = chunk[2];
        out.push(ct_b64_char(b0 >> 2) as char);
        out.push(ct_b64_char(((b0 & 0x03) << 4) | (b1 >> 4)) as char);
        out.push(ct_b64_char(((b1 & 0x0f) << 2) | (b2 >> 6)) as char);
        out.push(ct_b64_char(b2 & 0x3f) as char);
    }
    match remainder {
        &[] => {}
        &[b0] => {
            out.push(ct_b64_char(b0 >> 2) as char);
            out.push(ct_b64_char((b0 & 0x03) << 4) as char);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        &[b0, b1] => {
            out.push(ct_b64_char(b0 >> 2) as char);
            out.push(ct_b64_char(((b0 & 0x03) << 4) | (b1 >> 4)) as char);
            out.push(ct_b64_char((b1 & 0x0f) << 2) as char);
            if pad {
                out.push('=');
            }
        }
        _ => unreachable!("chunks_exact(3) remainder has length < 3"),
    }
    out
}

/// Constant-time RFC 4648 standard Base64 encoder (with `=` padding).
///
/// Maps each 6-bit value arithmetically via `subtle` conditional selection
/// instead of secret-indexed lookup tables, avoiding cache-timing side
/// channels when encoding key material or password hashes.
pub fn ct_b64_encode(bytes: &[u8]) -> Zeroizing<String> {
    ct_b64_encode_inner(bytes, true)
}

/// Constant-time RFC 4648 standard Base64 encoder without `=` padding.
pub fn ct_b64_encode_nopad(bytes: &[u8]) -> Zeroizing<String> {
    ct_b64_encode_inner(bytes, false)
}

pub fn derive_master_key(password: &str, email: &str, iterations: u32) -> Zeroizing<[u8; 32]> {
    let salt = Zeroizing::new(email.to_lowercase());
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        salt.as_bytes(),
        iterations,
        out.as_mut(),
    );
    out
}

pub fn master_password_hash(master_key: &[u8; 32], password: &str) -> String {
    let mut hash = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), 1, &mut hash[..]);
    let mut encoded = ct_b64_encode(&hash[..]);
    std::mem::take(&mut *encoded)
}

pub fn stretch_master_key(master_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hkdf = Hkdf::<Sha256>::from_prk(master_key).expect("master key is exactly 32 bytes");
    let mut enc = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"enc", enc.as_mut())
        .expect("32 bytes is well within HKDF expand limits");
    hkdf.expand(b"mac", mac.as_mut())
        .expect("32 bytes is well within HKDF expand limits");
    (enc, mac)
}

/// Pre-expanded AES-256 + HMAC-SHA256 state for decrypting/encrypting many
/// Type-2 strings under the same key pair (e.g., an entire vault sync) without
/// re-expanding the 14-round AES key schedule or HMAC ipad/opad per field.
#[derive(Clone)]
pub struct Type2Keys {
    aes: aes::Aes256,
    hmac: HmacSha256,
}

impl Type2Keys {
    pub fn new(enc_key: &[u8; 32], mac_key: &[u8; 32]) -> Self {
        Self {
            aes: aes::Aes256::new(enc_key.into()),
            hmac: HmacSha256::new_from_slice(mac_key).expect("HMAC accepts any key length"),
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> String {
        let mut iv = [0u8; 16];
        rand::rng().fill_bytes(&mut iv);

        let cipher = Aes256CbcEnc::inner_iv_init(self.aes.clone(), (&iv).into());
        let ct = cipher.encrypt_padded_vec::<Pkcs7>(plaintext);

        let mut mac = self.hmac.clone();
        mac.update(&iv);
        mac.update(&ct);
        let mac_bytes = mac.finalize().into_bytes();

        let mut iv_b64 = [0u8; 24];
        let iv_len = B64.encode_slice(iv, &mut iv_b64).expect("24 bytes fits 16B b64");
        let mut mac_b64 = [0u8; 44];
        let mac_len = B64
            .encode_slice(mac_bytes, &mut mac_b64)
            .expect("44 bytes fits 32B b64");
        let ct_b64 = B64.encode(&ct);

        let mut out = String::with_capacity(2 + iv_len + 1 + ct_b64.len() + 1 + mac_len);
        out.push_str("2.");
        out.push_str(std::str::from_utf8(&iv_b64[..iv_len]).unwrap());
        out.push('|');
        out.push_str(&ct_b64);
        out.push('|');
        out.push_str(std::str::from_utf8(&mac_b64[..mac_len]).unwrap());
        out
    }

    pub fn decrypt(&self, s: &str) -> Result<Zeroizing<Vec<u8>>, Type2Error> {
        let body = match s.split_once('.') {
            Some(("2", body)) => body,
            Some((n, _)) => {
                return Err(n
                    .parse::<u32>()
                    .map_or(Type2Error::Malformed, Type2Error::UnsupportedEncType));
            }
            None => return Err(Type2Error::Malformed),
        };
        let mut parts = body.split('|');
        let iv_b64 = parts.next().ok_or(Type2Error::Malformed)?;
        let ct_b64 = parts.next().ok_or(Type2Error::Malformed)?;
        let mac_b64 = parts.next().ok_or(Type2Error::Malformed)?;
        if parts.next().is_some() {
            return Err(Type2Error::Malformed);
        }

        // Stack-decode IV (16 bytes -> <= 24 b64 chars) and MAC (32 bytes -> <= 44 b64 chars)
        // to eliminate 2 heap allocations per decrypted field.
        if iv_b64.len() > 28 || mac_b64.len() > 48 {
            return Err(Type2Error::Malformed);
        }
        let mut iv_buf = [0u8; 24];
        let iv_len = B64
            .decode_slice(iv_b64.as_bytes(), &mut iv_buf)
            .map_err(|e| match e {
                base64::DecodeSliceError::DecodeError(de) => Type2Error::Base64(de),
                base64::DecodeSliceError::OutputSliceTooSmall => Type2Error::Malformed,
            })?;
        if iv_len != 16 {
            return Err(Type2Error::Malformed);
        }
        let iv_arr: [u8; 16] = iv_buf[..16].try_into().expect("iv length checked above");

        let mut mac_buf = [0u8; 40];
        let mac_len = B64
            .decode_slice(mac_b64.as_bytes(), &mut mac_buf)
            .map_err(|e| match e {
                base64::DecodeSliceError::DecodeError(de) => Type2Error::Base64(de),
                base64::DecodeSliceError::OutputSliceTooSmall => Type2Error::Malformed,
            })?;
        if mac_len != 32 {
            return Err(Type2Error::Malformed);
        }

        let ct = B64.decode(ct_b64.as_bytes())?;

        let mut mac = self.hmac.clone();
        mac.update(&iv_arr);
        mac.update(&ct);
        let mac_expected = mac.finalize().into_bytes();
        if mac_expected.as_slice().ct_eq(&mac_buf[..32]).unwrap_u8() != 1 {
            return Err(Type2Error::MacFailed);
        }

        let cipher = Aes256CbcDec::inner_iv_init(self.aes.clone(), (&iv_arr).into());
        let mut buf = Zeroizing::new(ct);
        let len = cipher
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|e| Type2Error::Decrypt(format!("{e}")))?
            .len();
        buf.truncate(len);
        Ok(buf)
    }
}

pub fn encrypt_type2(plaintext: &[u8], enc_key: &[u8; 32], mac_key: &[u8; 32]) -> String {
    Type2Keys::new(enc_key, mac_key).encrypt(plaintext)
}

#[derive(Debug)]
pub struct UserKey {
    pub enc_key: Zeroizing<[u8; 32]>,

    pub mac_key: Zeroizing<[u8; 32]>,

    pub protected: String,
}

pub fn make_user_key(master_key: &[u8; 32]) -> UserKey {
    let mut raw = Zeroizing::new([0u8; 64]);
    rand::rng().fill_bytes(raw.as_mut());

    let (stretch_enc, stretch_mac) = stretch_master_key(master_key);
    let protected = encrypt_type2(raw.as_ref(), &stretch_enc, &stretch_mac);

    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&raw[..32]);
    mac_key.copy_from_slice(&raw[32..]);
    UserKey {
        enc_key,
        mac_key,
        protected,
    }
}

pub const MIN_RSA_BITS: usize = 4096;
pub const REGISTRATION_RSA_BITS: usize = 4096;

#[derive(Debug)]
pub struct RegistrationKeys {
    pub public_key_b64: String,

    pub encrypted_private_key: String,
}

pub fn validate_rsa_public_key_spki(spki_der: &[u8]) -> Result<usize, RsaError> {
    let pk = rsa::PublicKey::from_public_key_der(spki_der)
        .map_err(|e| RsaError::Encode(format!("public spki decode: {e}")))?;
    let bits = pk.size() * 8;
    if bits < MIN_RSA_BITS {
        return Err(RsaError::KeyTooSmall {
            bits,
            min: MIN_RSA_BITS,
        });
    }
    Ok(bits)
}

pub fn make_rsa_keypair_for_registration(
    user_enc_key: &[u8; 32],
    user_mac_key: &[u8; 32],
) -> Result<RegistrationKeys, RsaError> {
    let mut rng = rand::rng();
    let private = PrivateKey::new(&mut rng, REGISTRATION_RSA_BITS)
        .map_err(|e| RsaError::Generate(e.to_string()))?;
    let public = private.to_public_key();

    let spki = public
        .to_public_key_der()
        .map_err(|e| RsaError::Encode(format!("public spki: {e}")))?;
    validate_rsa_public_key_spki(spki.as_bytes())?;
    let pkcs8 = private
        .to_pkcs8_der()
        .map_err(|e| RsaError::Encode(format!("private pkcs8: {e}")))?;

    let public_key_b64 = B64.encode(spki.as_bytes());
    let encrypted_private_key = encrypt_type2(pkcs8.as_bytes(), user_enc_key, user_mac_key);
    Ok(RegistrationKeys {
        public_key_b64,
        encrypted_private_key,
    })
}

#[derive(Debug, Error)]
pub enum RsaError {
    #[error("rsa keypair generate: {0}")]
    Generate(String),

    #[error("rsa encode: {0}")]
    Encode(String),

    #[error("rsa key size {bits} bits is forbidden (minimum {min} bits)")]
    KeyTooSmall { bits: usize, min: usize },
}

pub fn decrypt_type2(
    s: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, Type2Error> {
    Type2Keys::new(enc_key, mac_key).decrypt(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD_NO_PAD;

    #[test]
    fn ct_b64_encode_matches_standard_for_all_lengths_0_to_64() {
        for len in 0..=64 {
            let input: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            assert_eq!(*ct_b64_encode(&input), B64.encode(&input), "len={len}");
            assert_eq!(
                *ct_b64_encode_nopad(&input),
                STANDARD_NO_PAD.encode(&input),
                "nopad len={len}"
            );
        }
    }

    #[test]
    fn ct_b64_encode_matches_standard_for_all_256_byte_values() {
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        assert_eq!(*ct_b64_encode(&all_bytes), B64.encode(&all_bytes));
        assert_eq!(
            *ct_b64_encode_nopad(&all_bytes),
            STANDARD_NO_PAD.encode(&all_bytes)
        );

        for b in 0u8..=255 {
            for sample in [
                &[b][..],
                &[b, b][..],
                &[b, 0][..],
                &[0, b][..],
                &[b, b, b][..],
                &[b, 0, 0][..],
                &[0, b, 0][..],
                &[0, 0, b][..],
            ] {
                assert_eq!(*ct_b64_encode(sample), B64.encode(sample));
                assert_eq!(
                    *ct_b64_encode_nopad(sample),
                    STANDARD_NO_PAD.encode(sample)
                );
            }
        }
    }

    #[test]
    fn registration_generates_rsa_4096_accepted_by_validator() {
        let enc = [0x11u8; 32];
        let mac = [0x22u8; 32];
        let keys = make_rsa_keypair_for_registration(&enc, &mac).expect("rsa-4096 registration");
        let spki_der = B64.decode(&keys.public_key_b64).unwrap();
        let bits = validate_rsa_public_key_spki(&spki_der).expect("4096-bit spki accepted");
        assert_eq!(bits, 4096);
    }

    #[test]
    fn validate_rsa_public_key_spki_forbids_rsa_2048() {
        let mut rng = rand::rng();
        let weak = PrivateKey::new(&mut rng, 2048).unwrap();
        let spki = weak.to_public_key().to_public_key_der().unwrap();
        let err = validate_rsa_public_key_spki(spki.as_bytes()).unwrap_err();
        assert!(
            matches!(err, RsaError::KeyTooSmall { bits: 2048, min: 4096 }),
            "expected KeyTooSmall(2048, 4096), got {err:?}"
        );
    }
}
