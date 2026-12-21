use super::{js_err, js_object};

use ragewarden_core::{
    AgeBlob, Identity, Recipient, decrypt as core_decrypt, encrypt as core_encrypt,
    software_passphrase_identity,
};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = wasm_software_keygen)]
pub fn wasm_software_keygen() -> Result<JsValue, JsValue> {
    hybrid_identity_js(&ragewarden_core::HybridPqIdentity::generate())
}

fn hybrid_identity_js(identity: &ragewarden_core::HybridPqIdentity) -> Result<JsValue, JsValue> {
    let secret = identity.to_armored_secret();
    let secret_armored = secret.expose_secret();
    let public_armored = identity.armored_pubkey();
    let public_key = ragewarden_core::bech32::decode(
        public_armored.as_str(),
        ragewarden_core::hybrid_pq::RECIPIENT_HRP,
    )
    .ok_or_else(|| js_err("decode hybrid pubkey"))?;

    js_object(&[
        (
            "secret",
            js_sys::Uint8Array::from(secret_armored.as_bytes()).into(),
        ),
        (
            "public_key",
            js_sys::Uint8Array::from(&public_key[..]).into(),
        ),
        ("armored_pubkey", JsValue::from_str(public_armored.as_str())),
        ("armored_secret", JsValue::from_str(secret_armored)),
    ])
}

#[wasm_bindgen(js_name = wasm_generate_recovery_phrase)]
pub fn wasm_generate_recovery_phrase() -> Result<JsValue, JsValue> {
    let generated = ragewarden_core::recovery::generate()
        .map_err(|e| js_err(format!("recovery::generate: {e}")))?;
    let phrase = generated.mnemonic.to_string();
    let armored_pubkey: String = generated.armored_pubkey.into_inner();
    let armored_secret = generated.armored_secret;
    let public_key = ragewarden_core::bech32::decode(
        &armored_pubkey,
        ragewarden_core::hybrid_pq::RECIPIENT_HRP,
    )
    .ok_or_else(|| js_err("decode hybrid recovery pubkey"))?;

    js_object(&[
        ("phrase", JsValue::from_str(&phrase)),
        ("armored_pubkey", JsValue::from_str(&armored_pubkey)),
        ("armored_secret", JsValue::from_str(armored_secret.expose_secret())),
        (
            "public_key",
            js_sys::Uint8Array::from(&public_key[..]).into(),
        ),
        (
            "secret",
            js_sys::Uint8Array::from(armored_secret.expose_secret().as_bytes()).into(),
        ),
    ])
}

#[wasm_bindgen(js_name = wasm_recovery_identity_from_phrase)]
pub fn wasm_recovery_identity_from_phrase(phrase: &str) -> Result<JsValue, JsValue> {
    let identity = ragewarden_core::recovery::from_phrase(phrase)
        .map_err(|e| js_err(format!("recovery from phrase: {e}")))?;
    hybrid_identity_js(&identity)
}

/// The phrase's key for an import: its public key, and its secret as bytes
/// only (no JS string the caller could not wipe).
#[wasm_bindgen(js_name = wasm_recovery_key_from_phrase)]
pub fn wasm_recovery_key_from_phrase(phrase: &str) -> Result<JsValue, JsValue> {
    let identity = ragewarden_core::recovery::from_phrase(phrase)
        .map_err(|e| js_err(format!("recovery from phrase: {e}")))?;
    let secret = identity.to_armored_secret();
    js_object(&[
        (
            "secret",
            js_sys::Uint8Array::from(secret.expose_secret().as_bytes()).into(),
        ),
        (
            "armored_pubkey",
            JsValue::from_str(identity.armored_pubkey().as_str()),
        ),
    ])
}

#[wasm_bindgen(js_name = wasm_recovery_export_public_key)]
pub fn wasm_recovery_export_public_key(
    phrase: &str,
    purpose: &str,
    index: u32,
) -> Result<JsValue, JsValue> {
    let exported = ragewarden_core::recovery::export_public_key_from_phrase(
        phrase, purpose, index, "",
    )
    .map_err(|e| js_err(format!("recovery export public key: {e}")))?;
    js_object(&[
        (
            "armored_pubkey",
            JsValue::from_str(exported.armored_pubkey.as_str()),
        ),
        ("purpose", JsValue::from_str(&exported.purpose)),
        ("index", JsValue::from_f64(exported.index as f64)),
        ("fingerprint", JsValue::from_str(&exported.fingerprint)),
        ("short_sas", JsValue::from_str(&exported.short_sas)),
    ])
}

#[wasm_bindgen(js_name = wasm_encrypt)]
pub fn wasm_encrypt(plaintext: &[u8], recipient_pubkey: &[u8]) -> Result<Vec<u8>, JsValue> {
    let recip = ragewarden_core::HybridPqRecipient::from_bytes(recipient_pubkey).map_err(js_err)?;
    let recipient = Recipient::SoftwarePassphrase {
        armored_pubkey: recip.to_armored(),
    };
    let blob = core_encrypt(plaintext, &[recipient]).map_err(js_err)?;
    Ok(blob.0)
}

/// `wasm_encrypt` to an `age1mlkem1024x255191...` hybrid PQ recipient string.
#[wasm_bindgen(js_name = wasm_encrypt_to_age)]
pub fn wasm_encrypt_to_age(plaintext: &[u8], recipient: &str) -> Result<Vec<u8>, JsValue> {
    let armored = ragewarden_core::ArmoredAgeRecipient::try_new(recipient.to_string())
        .map_err(js_err)?;
    let r = Recipient::SoftwarePassphrase {
        armored_pubkey: armored,
    };
    let blob = core_encrypt(plaintext, &[r]).map_err(js_err)?;
    Ok(blob.0)
}

#[wasm_bindgen(js_name = wasm_decrypt_with_software)]
pub fn wasm_decrypt_with_software(blob: &[u8], armored_secret: &str) -> Result<Vec<u8>, JsValue> {
    let secret = ragewarden_core::ArmoredAgeSecret::from_trusted(armored_secret.to_string());
    let identity = software_passphrase_identity(&secret).map_err(js_err)?;
    let identities: Vec<Box<dyn Identity>> = vec![Box::new(identity)];
    let blob = AgeBlob::from_bytes(blob.to_vec());
    let plaintext = core_decrypt(&blob, &identities).map_err(js_err)?;
    Ok(plaintext.to_vec())
}

/// `core::generator::password`: the shared generator, so the popup draws
/// from the same alphabets and the same unbiased sampler as the other clients.
#[wasm_bindgen(js_name = wasm_generate_password)]
pub fn wasm_generate_password(
    length: usize,
    lowercase: bool,
    uppercase: bool,
    digits: bool,
    symbols: bool,
) -> Result<String, JsValue> {
    let policy = ragewarden_core::generator::PasswordPolicy {
        length,
        lowercase,
        uppercase,
        digits,
        symbols,
    };
    ragewarden_core::generator::password(&policy)
        .map(|p| p.to_string())
        .map_err(|e| js_err(format!("generate: {e}")))
}

#[wasm_bindgen(js_name = wasm_generate_passphrase_with)]
pub fn wasm_generate_passphrase_with(
    words: usize,
    separator: &str,
    capitalize: bool,
    include_number: bool,
) -> Result<String, JsValue> {
    ragewarden_core::generator::passphrase_with(&ragewarden_core::generator::PassphraseOptions {
        words,
        separator,
        capitalize,
        include_number,
    })
    .map(|p| p.to_string())
    .map_err(|e| js_err(format!("generate: {e}")))
}

#[wasm_bindgen(js_name = wasm_totp_generate)]
pub fn wasm_totp_generate(input: &str) -> Result<JsValue, JsValue> {
    let cfg = if input.starts_with("otpauth://") {
        ragewarden_core::totp::TotpConfig::from_otpauth_uri(input)
    } else {
        ragewarden_core::totp::TotpConfig::from_base32_secret(input)
    }
    .map_err(|e| js_err(format!("totp: {e}")))?;
    let now_ms = js_sys::Date::now();
    if !now_ms.is_finite() || now_ms < 0.0 {
        return Err(js_err("totp: Date.now() returned non-finite value"));
    }
    let unix_ts = (now_ms / 1000.0) as u64;
    let code = ragewarden_core::totp::generate_at(&cfg, unix_ts)
        .map_err(|e| js_err(format!("totp: {e}")))?;
    js_object(&[
        ("code", JsValue::from_str(&code.code)),
        (
            "seconds_remaining",
            JsValue::from_f64(code.seconds_remaining as f64),
        ),
        ("period", JsValue::from_f64(code.period as f64)),
    ])
}
