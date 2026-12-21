//! Post-quantum device keypair, recovery key-tree export, and bidirectional QR
//! pairing JNI entrypoints.

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD as B64};
use jni::EnvUnowned;
use jni::objects::{JByteArray, JClass, JObjectArray, JString};
use jni::sys::{jbyteArray, jint, jstring};
use ragewarden_core::pairing::{
    PairingPayload, PubkeyFrameAssembler, decode_pairing_nonce, encode_pairing_nonce,
    encode_pubkey_frames, generate_pairing_nonce, short_sas_for,
};
use ragewarden_core::{
    AgeBlob, DecryptError, HybridPqIdentity, HybridPqRecipient, Identity, PrfEntry, Recipient,
    Stanza, decrypt, encrypt_prepared, prepare_recipients,
};
use rand::Rng;
use rayon::prelude::{IntoParallelRefIterator, ParallelIterator};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{ExKind, guarded, throw_kind};
use crate::{
    jbyte_array_to_fixed, jbyte_array_to_vec, json_out, jstring_array_to_vec, throw_runtime,
    vec_to_jbyte_array,
};

#[derive(Serialize)]
struct GeneratedPqDeviceKeypair {
    seed_b64: String,
    armored_pubkey: String,
}

#[derive(Serialize)]
struct DerivedRecoveryChild {
    armored_pubkey: String,
    armored_secret: String,
}

#[derive(Serialize)]
struct ParsedPairingUri {
    entry_id: String,
    fingerprint: String,
    device_name: String,
    short_sas: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
}

#[derive(Serialize)]
struct ValidatedPqPubkey {
    armored_pubkey: String,
    fingerprint: String,
    descriptor: String,
    short_sas: String,
}

fn generate_pq_device_keypair_json() -> Result<Zeroizing<Vec<u8>>, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(seed.as_mut());
    let id = HybridPqIdentity::from_seed(*seed);
    let seed_b64 = Zeroizing::new(B64.encode(&*seed));
    let armored_pubkey = id.armored_pubkey().into_inner();
    let dto = GeneratedPqDeviceKeypair {
        seed_b64: (*seed_b64).clone(),
        armored_pubkey,
    };
    let json = serde_json::to_vec(&dto).map_err(|e| format!("encode keypair: {e}"))?;
    Ok(Zeroizing::new(json))
}

fn unwrap_pq_stanza_with_seed_impl(
    stanza: &Stanza,
    seed: [u8; 32],
) -> Result<Option<ragewarden_core::FileKey>, (ExKind, String)> {
    let seed = Zeroizing::new(seed);
    let id = HybridPqIdentity::from_seed(*seed);
    id.try_unwrap_stanza(stanza)
        .map_err(|e| (ExKind::AeadFailure, e.to_string()))
}

fn parse_pairing_uri_impl(uri: &str) -> Result<ParsedPairingUri, String> {
    let payload = PairingPayload::parse_uri(uri).map_err(|e| e.to_string())?;
    let short_sas = payload.short_sas();
    Ok(ParsedPairingUri {
        entry_id: payload.entry_id,
        fingerprint: payload.fingerprint,
        device_name: payload.device_name,
        short_sas,
        nonce: payload.nonce,
    })
}

fn pairing_uri_with_nonce_impl(
    entry_id: &str,
    fingerprint: &str,
    device_name: &str,
    nonce_b64: &str,
) -> Result<String, String> {
    let nonce = decode_pairing_nonce(nonce_b64).map_err(|e| e.to_string())?;
    Ok(PairingPayload::new(entry_id, fingerprint, device_name)
        .with_nonce(&nonce)
        .to_uri())
}

fn assemble_pubkey_frames_impl(frames: &[String]) -> Result<String, String> {
    let mut asm = PubkeyFrameAssembler::new();
    for frame in frames {
        asm.push_frame(frame).map_err(|e| e.to_string())?;
    }
    asm.finish()
        .map(|k| k.into_inner())
        .map_err(|e| e.to_string())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_generatePqDeviceKeypair<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    guarded(env, |env| match generate_pq_device_keypair_json() {
        Ok(bytes) => vec_to_jbyte_array(env, &bytes),
        Err(e) => throw_runtime(env, e),
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_unwrapPqStanzaWithSeed<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    stanza_tag: JString<'local>,
    stanza_args: JObjectArray<'local, JString<'local>>,
    stanza_body: JByteArray<'local>,
    seed_bytes: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let tag: String = match stanza_tag.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("stanzaTag: {e}")),
        };
        let Some(args) = jstring_array_to_vec(env, &stanza_args) else {
            return std::ptr::null_mut();
        };
        let Some(body) = jbyte_array_to_vec(env, &stanza_body) else {
            return std::ptr::null_mut();
        };
        let Some(seed) = jbyte_array_to_fixed::<32>(env, &seed_bytes, "seedBytes") else {
            return std::ptr::null_mut();
        };
        let seed = Zeroizing::new(seed);
        let stanza = Stanza { tag, args, body };
        match unwrap_pq_stanza_with_seed_impl(&stanza, *seed) {
            Ok(Some(fk)) => vec_to_jbyte_array(env, fk.as_ref()),
            Ok(None) => std::ptr::null_mut(),
            Err((kind, msg)) => throw_kind(env, kind, msg),
        }
    })
}

#[derive(Deserialize)]
pub(crate) struct OwnedPrfEntry {
    pub(crate) rp_id: String,
    #[serde(default)]
    pub(crate) credential_id: Vec<u8>,
    pub(crate) salt: [u8; 32],
    pub(crate) prf_output: [u8; 32],
}

impl Drop for OwnedPrfEntry {
    fn drop(&mut self) {
        self.prf_output.zeroize();
        self.salt.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BatchRewrapResult {
    pub(crate) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) blob: Option<String>,
    pub(crate) no_matching: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// Decrypts and re-encrypts a batch of armored blobs in parallel using a single
/// derived `HybridPqIdentity` and a single pre-validated `PreparedRecipients` set.
///
/// The 32-byte seed and every decrypted plaintext are wrapped in `Zeroizing` and
/// dropped immediately once no longer needed. Preserves exact input order.
pub(crate) fn rewrap_batch_with_seed_impl(
    seed: [u8; 32],
    recipients: &[Recipient],
    prf_entries: &[OwnedPrfEntry],
    blobs: &[String],
) -> Result<Vec<BatchRewrapResult>, String> {
    let seed = Zeroizing::new(seed);
    let prepared = prepare_recipients(recipients).map_err(|e| format!("prepare_recipients: {e}"))?;
    let identity = HybridPqIdentity::from_seed(*seed);
    drop(seed);

    let identities: [Box<dyn Identity>; 1] = [Box::new(identity)];
    let prf_table: Vec<PrfEntry<'_>> = prf_entries
        .iter()
        .map(|p| PrfEntry {
            rp_id: p.rp_id.as_str(),
            credential_id: &p.credential_id,
            salt: &p.salt,
            prf_output: &p.prf_output,
        })
        .collect();

    let results: Vec<BatchRewrapResult> = blobs
        .par_iter()
        .map(|armored| {
            let age_blob = AgeBlob::from_bytes(armored.as_bytes());
            let plaintext = match decrypt(&age_blob, &identities) {
                Ok(pt) => pt,
                Err(DecryptError::NoMatchingIdentity) => {
                    return BatchRewrapResult {
                        ok: false,
                        blob: None,
                        no_matching: true,
                        error: None,
                    };
                }
                Err(e) => {
                    return BatchRewrapResult {
                        ok: false,
                        blob: None,
                        no_matching: false,
                        error: Some(e.to_string()),
                    };
                }
            };

            let encrypted = encrypt_prepared(&plaintext, &prepared, &prf_table);
            drop(plaintext);

            match encrypted {
                Ok(new_blob) => match new_blob.as_str() {
                    Ok(s) => BatchRewrapResult {
                        ok: true,
                        blob: Some(s.to_owned()),
                        no_matching: false,
                        error: None,
                    },
                    Err(e) => BatchRewrapResult {
                        ok: false,
                        blob: None,
                        no_matching: false,
                        error: Some(e.to_string()),
                    },
                },
                Err(e) => BatchRewrapResult {
                    ok: false,
                    blob: None,
                    no_matching: false,
                    error: Some(e.to_string()),
                },
            }
        })
        .collect();

    Ok(results)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_rewrapBatchWithSeed<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    seed_bytes: JByteArray<'local>,
    recipients_json: JByteArray<'local>,
    prf_json: JByteArray<'local>,
    blobs_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some(seed) = jbyte_array_to_fixed::<32>(env, &seed_bytes, "seedBytes") else {
            return std::ptr::null_mut();
        };
        let seed = Zeroizing::new(seed);
        let Some(recipients_bytes) = jbyte_array_to_vec(env, &recipients_json) else {
            return std::ptr::null_mut();
        };
        let Some(prf_bytes) = jbyte_array_to_vec(env, &prf_json) else {
            return std::ptr::null_mut();
        };
        let prf_bytes = Zeroizing::new(prf_bytes);
        let Some(blobs_bytes) = jbyte_array_to_vec(env, &blobs_json) else {
            return std::ptr::null_mut();
        };

        let recipients: Vec<Recipient> = match serde_json::from_slice(&recipients_bytes) {
            Ok(v) => v,
            Err(e) => {
                return throw_kind(
                    env,
                    ExKind::MalformedStanza,
                    format!("recipients_json: {e}"),
                );
            }
        };
        let prf_entries: Vec<OwnedPrfEntry> = if prf_bytes.is_empty() {
            Vec::new()
        } else {
            match serde_json::from_slice(&prf_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return throw_kind(env, ExKind::MalformedStanza, format!("prf_json: {e}"));
                }
            }
        };
        let blobs: Vec<String> = match serde_json::from_slice(&blobs_bytes) {
            Ok(v) => v,
            Err(e) => {
                return throw_kind(env, ExKind::MalformedStanza, format!("blobs_json: {e}"));
            }
        };

        let results = match rewrap_batch_with_seed_impl(*seed, &recipients, &prf_entries, &blobs) {
            Ok(r) => r,
            Err(e) => return throw_kind(env, ExKind::AeadFailure, format!("rewrap_batch: {e}")),
        };
        json_out(env, &results, "BatchRewrapResults")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_exportRecoveryPublicKey<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    phrase: JString<'local>,
    purpose: JString<'local>,
    index: jint,
    label: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let phrase = match phrase.try_to_string(env) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => return throw_runtime(env, format!("phrase: {e}")),
        };
        let purpose: String = match purpose.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("purpose: {e}")),
        };
        let label: String = match label.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("label: {e}")),
        };
        let idx = match u32::try_from(index) {
            Ok(v) => v,
            Err(_) => return throw_runtime(env, format!("index must be non-negative, got {index}")),
        };
        match ragewarden_core::recovery::export_public_key_from_phrase(
            phrase.trim(),
            &purpose,
            idx,
            label,
        ) {
            Ok(exported) => json_out(env, &exported, "PublicKeyExport"),
            Err(e) => throw_runtime(env, format!("exportRecoveryPublicKey: {e}")),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_deriveRecoveryChild<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    phrase: JString<'local>,
    purpose: JString<'local>,
    index: jint,
) -> jbyteArray {
    guarded(env, |env| {
        let phrase = match phrase.try_to_string(env) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => return throw_runtime(env, format!("phrase: {e}")),
        };
        let purpose: String = match purpose.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("purpose: {e}")),
        };
        let idx = match u32::try_from(index) {
            Ok(v) => v,
            Err(_) => return throw_runtime(env, format!("index must be non-negative, got {index}")),
        };
        let child = match ragewarden_core::recovery::derive_child_from_phrase(
            phrase.trim(),
            &purpose,
            idx,
        ) {
            Ok(id) => id,
            Err(e) => return throw_runtime(env, format!("deriveRecoveryChild: {e}")),
        };
        let secret = child.to_armored_secret();
        let dto = DerivedRecoveryChild {
            armored_pubkey: child.armored_pubkey().into_inner(),
            armored_secret: secret.expose_secret().to_string(),
        };
        match serde_json::to_vec(&dto) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                vec_to_jbyte_array(env, &bytes)
            }
            Err(e) => throw_runtime(env, format!("encode DerivedRecoveryChild: {e}")),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_pairingUri<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    entry_id: JString<'local>,
    fingerprint: JString<'local>,
    device_name: JString<'local>,
) -> jstring {
    guarded(env, |env| {
        let entry_id: String = match entry_id.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("entryId: {e}"));
                return std::ptr::null_mut();
            }
        };
        let fingerprint: String = match fingerprint.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("fingerprint: {e}"));
                return std::ptr::null_mut();
            }
        };
        let device_name: String = match device_name.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("deviceName: {e}"));
                return std::ptr::null_mut();
            }
        };
        let uri = PairingPayload::new(entry_id, fingerprint, device_name).to_uri();
        match env.new_string(uri) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                throw_runtime(env, format!("new_string: {e}"));
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_generatePairingNonce<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded(env, |env| {
        let nonce = generate_pairing_nonce();
        let encoded = Zeroizing::new(encode_pairing_nonce(&nonce));
        match env.new_string(encoded.as_str()) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                throw_runtime(env, format!("new_string: {e}"));
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_pairingUriWithNonce<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    entry_id: JString<'local>,
    fingerprint: JString<'local>,
    device_name: JString<'local>,
    nonce_b64: JString<'local>,
) -> jstring {
    guarded(env, |env| {
        let entry_id: String = match entry_id.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("entryId: {e}"));
                return std::ptr::null_mut();
            }
        };
        let fingerprint: String = match fingerprint.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("fingerprint: {e}"));
                return std::ptr::null_mut();
            }
        };
        let device_name: String = match device_name.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("deviceName: {e}"));
                return std::ptr::null_mut();
            }
        };
        let nonce_b64 = match nonce_b64.try_to_string(env) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                throw_runtime(env, format!("nonceB64: {e}"));
                return std::ptr::null_mut();
            }
        };
        match pairing_uri_with_nonce_impl(&entry_id, &fingerprint, &device_name, &nonce_b64) {
            Ok(uri) => {
                let uri = Zeroizing::new(uri);
                match env.new_string(uri.as_str()) {
                    Ok(s) => s.into_raw(),
                    Err(e) => {
                        throw_runtime(env, format!("new_string: {e}"));
                        std::ptr::null_mut()
                    }
                }
            }
            Err(e) => {
                throw_runtime(env, e);
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_parsePairingUri<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    uri: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let uri: String = match uri.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("uri: {e}")),
        };
        match parse_pairing_uri_impl(&uri) {
            Ok(parsed) => json_out(env, &parsed, "ParsedPairingUri"),
            Err(e) => throw_runtime(env, e),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_shortSas<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    entry_id: JString<'local>,
    fingerprint: JString<'local>,
) -> jstring {
    guarded(env, |env| {
        let entry_id: String = match entry_id.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("entryId: {e}"));
                return std::ptr::null_mut();
            }
        };
        let fingerprint: String = match fingerprint.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("fingerprint: {e}"));
                return std::ptr::null_mut();
            }
        };
        let sas = short_sas_for(&entry_id, &fingerprint);
        match env.new_string(sas) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                throw_runtime(env, format!("new_string: {e}"));
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_encodePubkeyFrames<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    armored_pubkey: JString<'local>,
    frames: jint,
) -> jbyteArray {
    guarded(env, |env| {
        let pubkey: String = match armored_pubkey.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("armoredPubkey: {e}")),
        };
        let count = match usize::try_from(frames) {
            Ok(n) => n,
            Err(_) => return throw_runtime(env, format!("frames must be positive, got {frames}")),
        };
        match encode_pubkey_frames(&pubkey, count) {
            Ok(list) => json_out(env, &list, "PubkeyFrames"),
            Err(e) => throw_runtime(env, format!("encodePubkeyFrames: {e}")),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_assemblePubkeyFrames<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    frames_json: JByteArray<'local>,
) -> jstring {
    guarded(env, |env| {
        let Some(bytes) = jbyte_array_to_vec(env, &frames_json) else {
            return std::ptr::null_mut();
        };
        let frames: Vec<String> = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                throw_runtime(env, format!("framesJson: {e}"));
                return std::ptr::null_mut();
            }
        };
        match assemble_pubkey_frames_impl(&frames) {
            Ok(pubkey) => match env.new_string(pubkey) {
                Ok(s) => s.into_raw(),
                Err(e) => {
                    throw_runtime(env, format!("new_string: {e}"));
                    std::ptr::null_mut()
                }
            },
            Err(e) => {
                throw_runtime(env, e);
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_validateHybridPqPubkey<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    armored_pubkey: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let trimmed = match armored_pubkey.try_to_string(env) {
            Ok(s) => s.trim().to_string(),
            Err(e) => return throw_runtime(env, format!("armoredPubkey: {e}")),
        };
        let parsed = match HybridPqRecipient::from_armored(&trimmed) {
            Ok(r) => r,
            Err(e) => return throw_kind(env, ExKind::MalformedStanza, format!("pubkey: {e}")),
        };
        let normalized = parsed.to_armored().into_inner();
        let digest = sha2::Sha256::digest(normalized.as_bytes());
        let fingerprint: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let descriptor = parsed.descriptor();
        let short_sas = short_sas_for("pubkey", &fingerprint);
        let dto = ValidatedPqPubkey {
            armored_pubkey: normalized,
            fingerprint,
            descriptor,
            short_sas,
        };
        json_out(env, &dto, "ValidatedPqPubkey")
    })
}

use sha2::Digest;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_device_keypair_and_stanza_unwrap_round_trip() {
        let json = generate_pq_device_keypair_json().expect("generate");
        let parsed: serde_json::Value = serde_json::from_slice(&json).expect("json");
        let seed_b64 = parsed["seed_b64"].as_str().expect("seed_b64");
        let pubkey = parsed["armored_pubkey"].as_str().expect("armored_pubkey");
        assert!(pubkey.starts_with("age1mlkem1024x255191"));

        let seed_vec = B64.decode(seed_b64).expect("b64");
        let seed: [u8; 32] = seed_vec.try_into().expect("32 bytes");

        let fk = Zeroizing::new([0x3au8; 32]);
        let recip = HybridPqRecipient::from_armored(pubkey).expect("recip");
        let stanza = recip.encrypt_stanza(&fk).expect("encrypt");

        let unwrapped = unwrap_pq_stanza_with_seed_impl(&stanza, seed)
            .expect("unwrap")
            .expect("matched");
        assert_eq!(&*unwrapped, &*fk);

        let wrong = unwrap_pq_stanza_with_seed_impl(&stanza, [0xffu8; 32]).expect("no error");
        assert!(wrong.is_none());
    }

    #[test]
    fn pairing_uri_and_sas_round_trip() {
        let fp = "a".repeat(64);
        let uri = PairingPayload::new("entry-42", &fp, "Pixel 10 Pro").to_uri();
        assert!(uri.starts_with("rw-pair://v1?"));
        let parsed = parse_pairing_uri_impl(&uri).expect("parse");
        assert_eq!(parsed.entry_id, "entry-42");
        assert_eq!(parsed.fingerprint, fp);
        assert_eq!(parsed.device_name, "Pixel 10 Pro");
        assert_eq!(parsed.short_sas, short_sas_for("entry-42", &fp));
        assert!(parsed.short_sas.contains(" · "));
        assert!(parsed.nonce.is_none());
    }

    #[test]
    fn parse_pairing_uri_impl_handles_with_and_without_nonce() {
        let fp = "b".repeat(64);
        let plain_uri = PairingPayload::new("entry+1", &fp, "Pixel+10").to_uri();
        let plain_json = serde_json::to_value(parse_pairing_uri_impl(&plain_uri).expect("plain"))
            .expect("json");
        assert_eq!(plain_json["entry_id"], "entry+1");
        assert_eq!(plain_json["device_name"], "Pixel+10");
        assert!(plain_json.get("nonce").is_none());

        let nonce = generate_pairing_nonce();
        let nonce_b64 = encode_pairing_nonce(&nonce);
        assert_eq!(nonce_b64.len(), 43);

        let qr_uri = pairing_uri_with_nonce_impl("entry+1", &fp, "Pixel+10", &nonce_b64)
            .expect("pairing_uri_with_nonce");
        assert!(qr_uri.contains("&n="));
        let parsed_qr = parse_pairing_uri_impl(&qr_uri).expect("parse with nonce");
        assert_eq!(parsed_qr.nonce.as_deref(), Some(nonce_b64.as_str()));
        let qr_json = serde_json::to_value(&parsed_qr).expect("json");
        assert_eq!(qr_json["nonce"], nonce_b64);

        // Literal `+` in query value stays `+`, never turns into space.
        let plus_uri = format!("rw-pair://v1?id=id+1&fp={fp}&name=Name+Two&n={nonce_b64}");
        let parsed_plus = parse_pairing_uri_impl(&plus_uri).expect("plus literal");
        assert_eq!(parsed_plus.entry_id, "id+1");
        assert_eq!(parsed_plus.device_name, "Name+Two");

        // Malformed nonce, fragment, duplicate key, or bad base64url hard-fails.
        assert!(pairing_uri_with_nonce_impl("entry-1", &fp, "Pixel", "short").is_err());
        assert!(parse_pairing_uri_impl(&format!("{plain_uri}&n=bad")).is_err());
        assert!(parse_pairing_uri_impl(&format!("{qr_uri}#frag")).is_err());
        assert!(parse_pairing_uri_impl(&format!("{qr_uri}&n={nonce_b64}")).is_err());
    }

    #[test]
    fn pubkey_frames_round_trip_and_reject_classical() {
        let id = HybridPqIdentity::from_seed([0x44u8; 32]);
        let pubkey = id.armored_pubkey().into_inner();
        let frames = encode_pubkey_frames(&pubkey, 3).expect("encode 3 frames");
        assert_eq!(frames.len(), 3);
        assert!(frames[0].starts_with("rw-pub:1/3:"));
        let reassembled = assemble_pubkey_frames_impl(&[
            frames[2].clone(),
            frames[0].clone(),
            frames[1].clone(),
        ])
        .expect("reassemble out of order");
        assert_eq!(reassembled, pubkey);

        assert!(
            encode_pubkey_frames(
                "age1nukguzqzgkpd087j2ju3v54x9rdhzfq6gwms9cw35lvdwq3chpuq6xz32k",
                3
            )
            .is_err()
        );
    }

    #[test]
    fn recovery_export_and_child_derivation_work() {
        let generated = ragewarden_core::recovery::generate().expect("generate");
        let phrase = generated.mnemonic.to_string();
        let exported =
            ragewarden_core::recovery::export_public_key_from_phrase(&phrase, "backup", 1, "Safe")
                .expect("export");
        assert_eq!(exported.purpose, "backup");
        assert_eq!(exported.index, 1);
        assert_eq!(exported.label, "Safe");
        assert!(exported.armored_pubkey.as_str().starts_with("age1mlkem1024x255191"));

        let child =
            ragewarden_core::recovery::derive_child_from_phrase(&phrase, "backup", 1).expect("child");
        assert_eq!(child.armored_pubkey(), exported.armored_pubkey);

        let blob = ragewarden_core::encrypt(
            b"derived-secret",
            &[Recipient::SoftwarePassphrase {
                armored_pubkey: exported.armored_pubkey,
            }],
        )
        .expect("encrypt");
        let ids: Vec<Box<dyn Identity>> = vec![Box::new(child)];
        assert_eq!(
            ragewarden_core::decrypt(&blob, &ids).expect("decrypt").as_slice(),
            b"derived-secret"
        );
    }

    #[test]
    fn rewrap_batch_preserves_order_handles_no_matching_and_errors() {
        let seed_old = [0x11u8; 32];
        let seed_new = [0x22u8; 32];
        let seed_other = [0x33u8; 32];
        let id_old = HybridPqIdentity::from_seed(seed_old);
        let id_new = HybridPqIdentity::from_seed(seed_new);
        let id_other = HybridPqIdentity::from_seed(seed_other);

        let recip_old = Recipient::SoftwarePassphrase {
            armored_pubkey: id_old.armored_pubkey(),
        };
        let recip_new = Recipient::SoftwarePassphrase {
            armored_pubkey: id_new.armored_pubkey(),
        };
        let recip_other = Recipient::SoftwarePassphrase {
            armored_pubkey: id_other.armored_pubkey(),
        };

        let cred_id = b"batch-prf-cred".to_vec();
        let salt = [0x44u8; 32];
        let prf_out = [0x55u8; 32];
        let recip_prf = Recipient::PasskeyPrf {
            credential_id: cred_id.clone(),
            salt,
            rp_id: "ragewarden".to_string(),
            label: "passkey".to_string(),
        };

        let blob0 = ragewarden_core::encrypt(b"secret-0", std::slice::from_ref(&recip_old))
            .expect("encrypt 0")
            .as_str()
            .expect("utf8")
            .to_owned();
        let blob1_unmatched =
            ragewarden_core::encrypt(b"secret-other", std::slice::from_ref(&recip_other))
                .expect("encrypt other")
                .as_str()
                .expect("utf8")
                .to_owned();
        let blob2_malformed = "not a valid ragewarden blob".to_string();
        let blob3 = ragewarden_core::encrypt(b"secret-3", std::slice::from_ref(&recip_old))
            .expect("encrypt 3")
            .as_str()
            .expect("utf8")
            .to_owned();

        let blobs = vec![blob0, blob1_unmatched, blob2_malformed, blob3];
        let prf_entries = vec![OwnedPrfEntry {
            rp_id: "ragewarden".to_string(),
            credential_id: cred_id,
            salt,
            prf_output: prf_out,
        }];
        let targets = vec![recip_old, recip_new, recip_prf];

        let results =
            rewrap_batch_with_seed_impl(seed_old, &targets, &prf_entries, &blobs).expect("batch");
        assert_eq!(results.len(), 4);

        assert!(results[0].ok);
        assert!(!results[0].no_matching);
        assert!(results[0].error.is_none());
        let new_blob0 = AgeBlob::from_bytes(results[0].blob.as_ref().unwrap().as_bytes());
        let ids_old: Vec<Box<dyn Identity>> = vec![Box::new(id_old)];
        let ids_new: Vec<Box<dyn Identity>> = vec![Box::new(id_new)];
        assert_eq!(decrypt(&new_blob0, &ids_old).unwrap().as_slice(), b"secret-0");
        assert_eq!(decrypt(&new_blob0, &ids_new).unwrap().as_slice(), b"secret-0");

        assert!(!results[1].ok);
        assert!(results[1].no_matching);
        assert!(results[1].blob.is_none());
        assert!(results[1].error.is_none());

        assert!(!results[2].ok);
        assert!(!results[2].no_matching);
        assert!(results[2].blob.is_none());
        assert!(results[2].error.is_some());

        assert!(results[3].ok);
        let new_blob3 = AgeBlob::from_bytes(results[3].blob.as_ref().unwrap().as_bytes());
        assert_eq!(decrypt(&new_blob3, &ids_new).unwrap().as_slice(), b"secret-3");

        assert!(rewrap_batch_with_seed_impl(seed_old, &[], &[], &blobs).is_err());
    }

    #[test]
    fn bench_rewrap_batch_50_items() {
        use std::time::Instant;

        let n = 50usize;
        let seed_old = [0x71u8; 32];
        let seed_new = [0x72u8; 32];
        let seed_rec = [0x73u8; 32];
        let id_old = HybridPqIdentity::from_seed(seed_old);
        let id_new = HybridPqIdentity::from_seed(seed_new);
        let id_rec = HybridPqIdentity::from_seed(seed_rec);

        let recip_old = Recipient::SoftwarePassphrase {
            armored_pubkey: id_old.armored_pubkey(),
        };
        let targets = vec![
            recip_old.clone(),
            Recipient::SoftwarePassphrase {
                armored_pubkey: id_new.armored_pubkey(),
            },
            Recipient::SoftwarePassphrase {
                armored_pubkey: id_rec.armored_pubkey(),
            },
        ];
        let blobs: Vec<String> = (0..n)
            .map(|i| {
                let pt = format!("vault-item-secret-payload-{i:04}-0123456789abcdef");
                ragewarden_core::encrypt(pt.as_bytes(), std::slice::from_ref(&recip_old))
                    .expect("encrypt fixture")
                    .as_str()
                    .expect("utf8")
                    .to_owned()
            })
            .collect();

        let _ = rewrap_batch_with_seed_impl(seed_old, &targets, &[], &blobs[..2]).expect("warmup");

        let t0 = Instant::now();
        let mut seq_out = Vec::with_capacity(n);
        for armored in &blobs {
            let id = HybridPqIdentity::from_seed(seed_old);
            let ids: [Box<dyn Identity>; 1] = [Box::new(id)];
            let pt = decrypt(&AgeBlob::from_bytes(armored.as_bytes()), &ids).expect("seq decrypt");
            let re = ragewarden_core::encrypt(&pt, &targets).expect("seq encrypt");
            seq_out.push(re.as_str().expect("utf8").to_owned());
        }
        let seq_us = t0.elapsed().as_micros();

        let t1 = Instant::now();
        let batch_out =
            rewrap_batch_with_seed_impl(seed_old, &targets, &[], &blobs).expect("batch rewrap");
        let batch_us = t1.elapsed().as_micros();

        assert_eq!(seq_out.len(), n);
        assert_eq!(batch_out.len(), n);
        assert!(batch_out.iter().all(|r| r.ok && r.blob.is_some()));

        let speedup = seq_us as f64 / (batch_us.max(1) as f64);
        println!(
            "BENCH_50_ITEMS: sequential={}us, batch_rayon={}us, speedup={:.2}x",
            seq_us, batch_us, speedup
        );
    }
}
