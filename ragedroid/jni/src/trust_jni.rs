//! Which keys this phone encrypts to (core::trust), registry writes through
//! core's revision-checked read-modify-write, and the dropped-recipient guard.

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jbyteArray, jlong, jstring};
use jni::{Env, EnvUnowned};
use ragewarden_core::pairing::{
    PAIR_NONCE_LEN, PairingAck, PairingSession, decode_pairing_nonce, short_sas_for,
};
use ragewarden_core::registry::{self, WireDocument, WireEntry};
use ragewarden_core::sync::{self as core_sync, Vault};
use ragewarden_core::trust::{self, TrustedKeys};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::guarded;
use crate::http::{run_async, shared_client};
use crate::lock_jni::RawVaultDto;
use crate::{jbyte_array_to_vec, json_out, parse_session_blob, throw_runtime, vec_to_jbyte_array};

fn parse_or_default<T: for<'de> Deserialize<'de> + Default>(bytes: &[u8], what: &str) -> Result<T, String> {
    if bytes.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(bytes).map_err(|e| format!("{what}: {e}"))
}

#[derive(Deserialize, Default)]
struct OwnEntries {
    #[serde(default)]
    entries: Vec<WireEntry>,
}

fn bytes_arg(env: &mut Env<'_>, a: &JByteArray<'_>) -> Option<Vec<u8>> {
    if a.is_null() {
        return Some(Vec::new());
    }
    jbyte_array_to_vec(env, a)
}

/// `core::trust::review` of the registry document `docJson` for a phone
/// holding the keys in `ownJson` (a WireDocument), from the stored `stateJson`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_registryReview<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    doc_json: JByteArray<'local>,
    own_json: JByteArray<'local>,
    state_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let (Some(d), Some(o), Some(s)) = (bytes_arg(env, &doc_json), bytes_arg(env, &own_json), bytes_arg(env, &state_json)) else {
            return std::ptr::null_mut();
        };
        let parsed = (|| -> Result<_, String> {
            let doc: WireDocument = parse_or_default(&d, "registry")?;
            let own: OwnEntries = parse_or_default(&o, "own entries")?;
            let state: TrustedKeys = parse_or_default(&s, "trust state")?;
            Ok(trust::review(&doc, &own.entries, &state))
        })();
        match parsed {
            Ok(r) => json_out(env, &r, "review"),
            Err(e) => throw_runtime(env, e),
        }
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistryOp {
    #[serde(default)]
    publish: Vec<WireEntry>,
    #[serde(default)]
    revoke: Option<String>,
    #[serde(default)]
    now: i64,
}

#[derive(Serialize)]
struct RegistryOut {
    doc: WireDocument,
    refused: Vec<String>,
    revoked: bool,
    /// Whether the registry was written.
    changed: bool,
}

/// Publishes this phone's entries and/or revokes one, on the server's current
/// registry, redone on a fresh copy when another device wrote in between.
/// `savedSync` (may be empty) is a just-fetched RawVault used for the first try.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_registryUpdate<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    saved_sync: JByteArray<'local>,
    op_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let (Some(saved), Some(op_bytes)) = (bytes_arg(env, &saved_sync), bytes_arg(env, &op_json)) else {
            return std::ptr::null_mut();
        };
        let op: RegistryOp = match serde_json::from_slice(&op_bytes) {
            Ok(o) => o,
            Err(e) => return throw_runtime(env, format!("registry op: {e}")),
        };
        let vault = if saved.is_empty() {
            None
        } else {
            serde_json::from_slice::<RawVaultDto>(&saved).ok().map(|r| Vault {
                ciphers: r.ciphers,
                folders: r.folders,
                organizations: r.organizations,
            })
        };
        let client = match shared_client() {
            Ok(c) => c,
            Err(e) => return throw_runtime(env, format!("http client: {e}")),
        };
        let mut refused = Vec::new();
        let mut revoked = false;
        let mut changed = false;
        let res = run_async(registry::update_document(&client, &server, &session, vault, |doc| {
            if let Some(id) = &op.revoke {
                revoked = doc.revoke(id, op.now);
            }
            let (published, r) = doc.publish(&op.publish);
            refused = r;
            changed = changed_now(revoked, published);
            changed
        }));
        match res {
            Ok(doc) => json_out(env, &RegistryOut { doc, refused, revoked, changed }, "registry"),
            Err(e) => throw_runtime(env, format!("registry update: {e}")),
        }
    })
}

fn changed_now(revoked: bool, published: bool) -> bool {
    revoked || published
}

/// The registry document read straight from its cipher (one GET), for a
/// write that must not pick recipients from an old copy.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_registryFetch<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    marker_id: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let id: String = match marker_id.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("marker id: {e}")),
        };
        let client = match shared_client() {
            Ok(c) => c,
            Err(e) => return throw_runtime(env, format!("http client: {e}")),
        };
        let res = run_async(core_sync::get_cipher(&client, &server, &session, &id));
        let cipher = match res {
            Ok(c) => c,
            Err(e) => return throw_runtime(env, format!("registry fetch: {e}")),
        };
        if core_sync::cipher_name(&session, &cipher).ok().as_deref() != Some(registry::MARKER_NAME) {
            return throw_runtime(env, "registry fetch: that item is not the registry");
        }
        let vault = Vault { ciphers: vec![cipher], ..Vault::default() };
        match registry::extract_document(&session, &vault) {
            Ok(Some(doc)) => json_out(env, &doc, "registry"),
            Ok(None) => json_out(env, &WireDocument::default(), "registry"),
            Err(e) => throw_runtime(env, format!("registry fetch: {e}")),
        }
    })
}

#[derive(Serialize)]
struct Lost {
    descriptor: String,
    label: String,
}

/// The recipients `newArmored` lacks that `oldArmored` had, other than keys
/// the registry `docJson` records as revoked, each with a readable label.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_lostRecipients<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    old_armored: JString<'local>,
    new_armored: JString<'local>,
    doc_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let old: String = match old_armored.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("old: {e}")),
        };
        let new: String = match new_armored.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("new: {e}")),
        };
        let Some(d) = bytes_arg(env, &doc_json) else {
            return std::ptr::null_mut();
        };
        let doc: WireDocument = match parse_or_default(&d, "registry") {
            Ok(doc) => doc,
            Err(e) => return throw_runtime(env, e),
        };
        let lost: Vec<Lost> = trust::lost_recipients(&old, &new, &doc)
            .into_iter()
            .map(|descriptor| Lost { label: trust::describe_lost(&descriptor, &doc), descriptor })
            .collect();
        json_out(env, &lost, "lost")
    })
}

/// `WireEntry::fingerprint` of one entry (JSON).
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_entryFingerprint<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    entry_json: JByteArray<'local>,
) -> jstring {
    guarded(env, |env| {
        let Some(b) = jbyte_array_to_vec(env, &entry_json) else {
            return std::ptr::null_mut();
        };
        let fp = match serde_json::from_slice::<WireEntry>(&b) {
            Ok(e) => e.fingerprint(),
            Err(e) => {
                throw_runtime(env, format!("entry: {e}"));
                return std::ptr::null_mut();
            }
        };
        match env.new_string(fp) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

fn identity_of(secret: &[u8]) -> Result<ragewarden_core::SoftwareIdentity, String> {
    let text = std::str::from_utf8(secret).map_err(|_| "secret is not text".to_string())?;
    let armored =
        ragewarden_core::ArmoredAgeSecret::from_zeroizing(Zeroizing::new(text.trim().to_string()));
    ragewarden_core::software_passphrase_identity(&armored)
        .map_err(|e| format!("identity parse: {e}"))
}

/// The armored `age1mlkem1024x255191…` (or legacy `age1…`) public key of a
/// software/recovery secret held as bytes.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_recoveryPubkey<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    armored_secret: JByteArray<'local>,
) -> jstring {
    guarded(env, |env| {
        let Some(b) = jbyte_array_to_vec(env, &armored_secret) else {
            return std::ptr::null_mut();
        };
        let b = Zeroizing::new(b);
        let pubkey = match identity_of(&b) {
            Ok(id) => id.armored_pubkey().into_inner(),
            Err(e) => {
                throw_runtime(env, e);
                return std::ptr::null_mut();
            }
        };
        match env.new_string(pubkey) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// Decrypts `blob` with an X25519 secret passed as bytes, so the caller can
/// wipe it; every copy made here is wiped too.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_decryptWithSecretBytes<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    blob: JByteArray<'local>,
    armored_secret: JByteArray<'local>,
) -> jbyteArray {
    use crate::error::{ExKind, throw_kind};
    guarded(env, |env| {
        let (Some(blob_bytes), Some(secret)) = (jbyte_array_to_vec(env, &blob), jbyte_array_to_vec(env, &armored_secret)) else {
            return std::ptr::null_mut();
        };
        let secret = Zeroizing::new(secret);
        let Ok(text) = std::str::from_utf8(&secret) else {
            return throw_kind(env, ExKind::MalformedStanza, "secret is not text");
        };
        let armored = ragewarden_core::ArmoredAgeSecret::from_zeroizing(Zeroizing::new(text.trim().to_string()));
        let identity = match ragewarden_core::software_passphrase_identity(&armored) {
            Ok(i) => i,
            Err(e) => return throw_kind(env, ExKind::MalformedStanza, format!("identity parse: {e}")),
        };
        let identities: Vec<Box<dyn ragewarden_core::Identity>> = vec![Box::new(identity)];
        match ragewarden_core::decrypt(&ragewarden_core::AgeBlob::from_bytes(blob_bytes), &identities) {
            Ok(p) => vec_to_jbyte_array(env, &p),
            Err(e) => throw_kind(env, ExKind::IdentityMissing, format!("decrypt: {e}")),
        }
    })
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_fp_in_list(list: &[String], fp: &str) -> bool {
    let target = fp.trim().to_ascii_lowercase();
    list.iter().any(|r| {
        let norm = r.trim().to_ascii_lowercase();
        ct_eq_bytes(norm.as_bytes(), target.as_bytes())
    })
}

fn publish_pair_ack_in_doc(
    doc: &mut WireDocument,
    target_id: &str,
    target_fp: &str,
    scanner_id: &str,
    scanner_fp: &str,
    nonce: &[u8; PAIR_NONCE_LEN],
    local_revoked: &[String],
    now_ms: u64,
) -> bool {
    if doc.has_duplicate_ids() {
        return false;
    }
    let tfp = target_fp.trim().to_ascii_lowercase();
    let sfp = scanner_fp.trim().to_ascii_lowercase();
    if target_id == scanner_id || ct_eq_bytes(tfp.as_bytes(), sfp.as_bytes()) {
        return false;
    }
    if doc.is_revoked_fp(&tfp)
        || doc.is_revoked_fp(&sfp)
        || doc
            .revoked
            .iter()
            .any(|r| r.id == target_id || r.id == scanner_id)
        || is_fp_in_list(local_revoked, &tfp)
        || is_fp_in_list(local_revoked, &sfp)
    {
        return false;
    }
    let target_live_count = doc
        .entries
        .iter()
        .filter(|e| {
            ct_eq_bytes(e.id.as_bytes(), target_id.as_bytes())
                && ct_eq_bytes(e.fingerprint().as_bytes(), tfp.as_bytes())
                && !doc.is_revoked(e)
        })
        .count();
    let scanner_live_count = doc
        .entries
        .iter()
        .filter(|e| {
            ct_eq_bytes(e.id.as_bytes(), scanner_id.as_bytes())
                && ct_eq_bytes(e.fingerprint().as_bytes(), sfp.as_bytes())
                && !doc.is_revoked(e)
        })
        .count();
    if target_live_count != 1 || scanner_live_count != 1 {
        return false;
    }
    let Ok(ack) = PairingAck::sign(target_id, &tfp, scanner_id, &sfp, now_ms, nonce) else {
        return false;
    };
    let expected_mac = ack.mac.clone();
    if !doc.add_pair_ack(ack, now_ms) {
        return false;
    }
    doc.pair_acks.iter().any(|a| {
        a.target_id == target_id && a.scanner_id == scanner_id && a.mac == expected_mac
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifiedPairAckScanner {
    id: String,
    fingerprint: String,
    short_fingerprint: String,
    short_sas: String,
    display_name: String,
    device_label: String,
    kind: String,
    created_at: i64,
}

fn poll_pair_ack_in_doc(
    doc: &WireDocument,
    target_id: &str,
    target_fp: &str,
    nonce: Zeroizing<[u8; PAIR_NONCE_LEN]>,
    local_revoked: &[String],
) -> Option<VerifiedPairAckScanner> {
    let mut session = PairingSession::from_nonce(target_id, target_fp, nonce, 0);
    let scanner = session.try_accept_from_document(doc, local_revoked, 0)?;
    let fingerprint = scanner.fingerprint();
    let short_fingerprint = trust::short_fingerprint(&fingerprint);
    let short_sas = short_sas_for(&scanner.id, &fingerprint);
    Some(VerifiedPairAckScanner {
        id: scanner.id,
        fingerprint,
        short_fingerprint,
        short_sas,
        display_name: scanner.display_name,
        device_label: scanner.device_label,
        kind: scanner.kind,
        created_at: scanner.created_at,
    })
}

/// Signs and CAS-publishes a `PairingAck` for `(targetId, targetFp)` from
/// `(scannerId, scannerFp)` using the ephemeral 256-bit `nonceB64` scanned from
/// the target's QR code.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_publishPairAck<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    target_id: JString<'local>,
    target_fp: JString<'local>,
    scanner_id: JString<'local>,
    scanner_fp: JString<'local>,
    nonce_b64: JString<'local>,
    local_revoked_json: JByteArray<'local>,
    now_ms: jlong,
) -> jboolean {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return JNI_FALSE;
        };
        let target_id: String = match target_id.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("targetId: {e}"));
                return JNI_FALSE;
            }
        };
        let target_fp: String = match target_fp.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("targetFp: {e}"));
                return JNI_FALSE;
            }
        };
        let scanner_id: String = match scanner_id.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("scannerId: {e}"));
                return JNI_FALSE;
            }
        };
        let scanner_fp: String = match scanner_fp.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("scannerFp: {e}"));
                return JNI_FALSE;
            }
        };
        let nonce_b64 = match nonce_b64.try_to_string(env) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                throw_runtime(env, format!("nonceB64: {e}"));
                return JNI_FALSE;
            }
        };
        let nonce = match decode_pairing_nonce(&nonce_b64) {
            Ok(n) => n,
            Err(e) => {
                throw_runtime(env, format!("nonceB64: {e}"));
                return JNI_FALSE;
            }
        };
        let Some(revoked_bytes) = bytes_arg(env, &local_revoked_json) else {
            return JNI_FALSE;
        };
        let local_revoked: Vec<String> = match parse_or_default(&revoked_bytes, "localRevoked") {
            Ok(v) => v,
            Err(e) => {
                throw_runtime(env, e);
                return JNI_FALSE;
            }
        };
        let now_ms_u64 = match u64::try_from(now_ms) {
            Ok(v) => v,
            Err(_) => {
                throw_runtime(env, format!("nowMs must be non-negative, got {now_ms}"));
                return JNI_FALSE;
            }
        };
        let client = match shared_client() {
            Ok(c) => c,
            Err(e) => {
                throw_runtime(env, format!("http client: {e}"));
                return JNI_FALSE;
            }
        };
        let mut added = false;
        let res = run_async(registry::update_document(
            &client,
            &server,
            &session,
            None,
            |doc| {
                added = publish_pair_ack_in_doc(
                    doc,
                    &target_id,
                    &target_fp,
                    &scanner_id,
                    &scanner_fp,
                    &nonce,
                    &local_revoked,
                    now_ms_u64,
                );
                added
            },
        ));
        match res {
            Ok(_) => {
                if added {
                    JNI_TRUE
                } else {
                    JNI_FALSE
                }
            }
            Err(e) => {
                throw_runtime(env, format!("publishPairAck: {e}"));
                JNI_FALSE
            }
        }
    })
}

/// Fetches a fresh vault and checks `WireDocument.pairAcks` against `(targetId, targetFp, nonceB64)`.
/// Returns `null` if no verified ack matches, or JSON for the verified scanner `WireEntry`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_pollPairAck<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    target_id: JString<'local>,
    target_fp: JString<'local>,
    nonce_b64: JString<'local>,
    local_revoked_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let target_id: String = match target_id.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("targetId: {e}")),
        };
        let target_fp: String = match target_fp.try_to_string(env) {
            Ok(s) => s,
            Err(e) => return throw_runtime(env, format!("targetFp: {e}")),
        };
        let nonce_b64 = match nonce_b64.try_to_string(env) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => return throw_runtime(env, format!("nonceB64: {e}")),
        };
        let nonce = match decode_pairing_nonce(&nonce_b64) {
            Ok(n) => n,
            Err(e) => return throw_runtime(env, format!("nonceB64: {e}")),
        };
        let Some(revoked_bytes) = bytes_arg(env, &local_revoked_json) else {
            return std::ptr::null_mut();
        };
        let local_revoked: Vec<String> = match parse_or_default(&revoked_bytes, "localRevoked") {
            Ok(v) => v,
            Err(e) => return throw_runtime(env, e),
        };
        let client = match shared_client() {
            Ok(c) => c,
            Err(e) => return throw_runtime(env, format!("http client: {e}")),
        };
        let vault = match run_async(core_sync::fetch_vault(&client, &server, &session)) {
            Ok(v) => v,
            Err(e) => return throw_runtime(env, format!("pollPairAck fetch: {e}")),
        };
        let doc = match registry::extract_document(&session, &vault) {
            Ok(Some(doc)) => doc,
            Ok(None) => return std::ptr::null_mut(),
            Err(e) => return throw_runtime(env, format!("pollPairAck registry: {e}")),
        };
        match poll_pair_ack_in_doc(&doc, &target_id, &target_fp, nonce, &local_revoked) {
            Some(dto) => json_out(env, &dto, "VerifiedPairAckScanner"),
            None => std::ptr::null_mut(),
        }
    })
}

/// Best-effort CAS call to `registry::update_document` invoking `doc.consume_pair_acks_for(&targetId, &targetFp)`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_consumePairAcks<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    target_id: JString<'local>,
    target_fp: JString<'local>,
) {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return;
        };
        let target_id: String = match target_id.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("targetId: {e}"));
                return;
            }
        };
        let target_fp: String = match target_fp.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                throw_runtime(env, format!("targetFp: {e}"));
                return;
            }
        };
        let Ok(client) = shared_client() else {
            return;
        };
        let _ = run_async(registry::update_document(
            &client,
            &server,
            &session,
            None,
            |doc| doc.consume_pair_acks_for(&target_id, &target_fp),
        ));
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ragewarden_core::HybridPqIdentity;
    use ragewarden_core::pairing::{encode_pairing_nonce, generate_pairing_nonce};
    use ragewarden_core::registry::kinds;

    fn make_pq_entry(id: &str, seed: u8, name: &str, label: &str) -> WireEntry {
        WireEntry {
            id: id.into(),
            kind: kinds::DEVICE_PQ.into(),
            display_name: name.into(),
            device_label: label.into(),
            created_at: 42,
            default_encrypt: true,
            piv_pubkey: None,
            piv_serial: None,
            piv_slot: None,
            fido2_credential_id: None,
            fido2_rp_id: None,
            fido2_salt: None,
            recovery_armored_pubkey: Some(
                HybridPqIdentity::from_seed([seed; 32])
                    .armored_pubkey()
                    .into_inner(),
            ),
            attestation_public_key: None,
        }
    }

    #[test]
    fn publish_and_poll_pair_ack_enforce_cas_revocation_and_duplicates() {
        let entry_target = make_pq_entry("dev-target", 1, "Target Phone", "Pixel 10");
        let entry_scanner = make_pq_entry("dev-scanner", 2, "Scanner Phone", "Pixel 9");
        let target_fp = entry_target.fingerprint();
        let scanner_fp = entry_scanner.fingerprint();

        let mut doc = WireDocument::default();
        doc.publish(&[entry_target.clone(), entry_scanner.clone()]);

        let nonce = generate_pairing_nonce();
        let nonce_b64 = encode_pairing_nonce(&nonce);
        let decoded = decode_pairing_nonce(&nonce_b64).expect("decode");

        // Local revocation blocks publishing.
        assert!(!publish_pair_ack_in_doc(
            &mut doc,
            "dev-target",
            &target_fp,
            "dev-scanner",
            &scanner_fp,
            &decoded,
            std::slice::from_ref(&scanner_fp),
            1_000,
        ));
        assert!(doc.pair_acks.is_empty());

        // Duplicate entry IDs block publishing.
        let mut dup_doc = doc.clone();
        dup_doc.entries.push(make_pq_entry("dev-scanner", 9, "Dup", "Dup"));
        assert!(!publish_pair_ack_in_doc(
            &mut dup_doc,
            "dev-target",
            &target_fp,
            "dev-scanner",
            &scanner_fp,
            &decoded,
            &[],
            1_000,
        ));

        // Self-reflection blocked.
        assert!(!publish_pair_ack_in_doc(
            &mut doc,
            "dev-target",
            &target_fp,
            "dev-target",
            &target_fp,
            &decoded,
            &[],
            1_000,
        ));

        // Happy path publishes ack.
        assert!(publish_pair_ack_in_doc(
            &mut doc,
            "dev-target",
            &target_fp,
            "dev-scanner",
            &scanner_fp,
            &decoded,
            &[],
            1_000,
        ));
        assert_eq!(doc.pair_acks.len(), 1);

        // Local revocation blocks polling.
        assert!(
            poll_pair_ack_in_doc(
                &doc,
                "dev-target",
                &target_fp,
                Zeroizing::new(*decoded),
                std::slice::from_ref(&scanner_fp),
            )
            .is_none()
        );

        // Valid poll yields scanner DTO matching Kotlin contract.
        let verified = poll_pair_ack_in_doc(
            &doc,
            "dev-target",
            &target_fp,
            Zeroizing::new(*decoded),
            &[],
        )
        .expect("verified scanner");
        let v = serde_json::to_value(&verified).expect("json");
        assert_eq!(v["id"], "dev-scanner");
        assert_eq!(v["fingerprint"], scanner_fp);
        assert_eq!(v["shortFingerprint"], trust::short_fingerprint(&scanner_fp));
        assert_eq!(v["shortSas"], short_sas_for("dev-scanner", &scanner_fp));
        assert_eq!(v["displayName"], "Scanner Phone");
        assert_eq!(v["deviceLabel"], "Pixel 9");
        assert_eq!(v["kind"], kinds::DEVICE_PQ);
        assert_eq!(v["createdAt"], 42);

        // Wrong nonce fails polling.
        assert!(
            poll_pair_ack_in_doc(
                &doc,
                "dev-target",
                &target_fp,
                Zeroizing::new([0xffu8; PAIR_NONCE_LEN]),
                &[],
            )
            .is_none()
        );

        // Consume clears acks for target.
        assert!(doc.consume_pair_acks_for("dev-target", &target_fp));
        assert!(doc.pair_acks.is_empty());

        // Server revocation blocks publishing.
        assert!(doc.revoke("dev-scanner", 2_000));
        assert!(!publish_pair_ack_in_doc(
            &mut doc,
            "dev-target",
            &target_fp,
            "dev-scanner",
            &scanner_fp,
            &decoded,
            &[],
            3_000,
        ));
    }
}
