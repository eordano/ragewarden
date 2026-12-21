#![allow(unsafe_code)]
#![warn(rust_2018_idioms)]

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD as B64};
use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString};
use jni::strings::JNIString;
use jni::sys::{jbyteArray, jobject};
use jni::{Env, EnvUnowned, jni_str};

use ragewarden_core::stanza_format::{
    PivStanzaKind, TAG_FIDO2_HMAC, TAG_PIV_P256, TAG_PIV_X25519_V2, TAG_WEBAUTHN_PRF_V1,
    piv_stanza_kind,
};
use ragewarden_core::sync::{
    self as core_sync, CipherIn, Server, Session, build_meta_cipher, build_rage_cipher,
    build_rage_cipher_in_folder, create_cipher, extract_rage_blob, fetch_vault, register,
    update_cipher,
};
use ragewarden_core::{AgeBlob, Identity, PrfEntry, Recipient, decrypt, encrypt, encrypt_with_prf};

mod error;
mod http;
mod items_jni;
mod jni_identity;
mod lock_jni;
mod offline_jni;
mod pq_pairing_jni;
mod sync_jni;
mod trust_jni;

use error::{ExKind, guarded, throw_kind};
use http::{run_async, shared_client};
use jni_identity::JniIdentity;
use sync_jni::{
    CardDto, IdentityDto, RegisterResultDto, SessionDto, SshDto, VaultDto, VaultItemDto,
};

macro_rules! or_throw {
    ($env:expr, $res:expr, $ctx:literal) => {
        match $res {
            Ok(v) => v,
            Err(e) => return throw_runtime($env, format!(concat!($ctx, ": {}"), e)),
        }
    };
}

fn json_out<T: serde::Serialize>(env: &mut Env<'_>, v: &T, what: &str) -> jbyteArray {
    match serde_json::to_vec(v) {
        Ok(b) => vec_to_jbyte_array(env, &b),
        Err(e) => throw_runtime(env, format!("encode {what}: {e}")),
    }
}

fn throw_runtime(env: &mut Env<'_>, msg: impl std::fmt::Display) -> jbyteArray {
    let _ = env.throw_new(
        jni_str!("java/lang/RuntimeException"),
        JNIString::from(msg.to_string()),
    );
    std::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_initTls<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    #[cfg_attr(not(target_os = "android"), allow(unused_variables))] context: JObject<'local>,
) {
    #[cfg(target_os = "android")]
    guarded(env, |env| {
        if let Err(e) = rustls_platform_verifier::android::init_with_env(env, context) {
            let _ = env.throw_new(
                jni_str!("java/lang/RuntimeException"),
                JNIString::from(format!("rustls-platform-verifier init failed: {e:?}")),
            );
        }
    });
    #[cfg(not(target_os = "android"))]
    {
        let _ = (env, context);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(
    _vm: *mut std::ffi::c_void,
    _reserved: *mut std::ffi::c_void,
) -> jni::sys::jint {
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "<unknown>".into());
        let msg = if cfg!(debug_assertions) {
            format!("PANIC at {} :: {}", loc, info)
        } else {
            format!("PANIC at {}", loc)
        };
        eprintln!("[ragedroid-jni] {}", msg);
        #[cfg(target_os = "android")]
        // SAFETY: liblog's __android_log_write reads two NUL-terminated strings, both
        // owned here for the duration of the call.
        unsafe {
            unsafe extern "C" {
                fn __android_log_write(prio: i32, tag: *const u8, text: *const u8) -> i32;
            }
            let mut buf = msg.into_bytes();
            buf.push(0);
            __android_log_write(6, b"ragedroid-jni\0".as_ptr(), buf.as_ptr());
        }
    }));
    jni::sys::JNI_VERSION_1_6
}

fn jbyte_array_to_vec(env: &mut Env<'_>, arr: &JByteArray<'_>) -> Option<Vec<u8>> {
    match env.convert_byte_array(arr) {
        Ok(v) => Some(v),
        Err(e) => {
            let _ = env.throw_new(
                jni_str!("java/lang/RuntimeException"),
                JNIString::from(format!("byte[] convert: {e}")),
            );
            None
        }
    }
}

fn vec_to_jbyte_array(env: &mut Env<'_>, bytes: &[u8]) -> jbyteArray {
    match env.byte_array_from_slice(bytes) {
        Ok(arr) => arr.into_raw(),
        Err(e) => throw_runtime(env, format!("byte[] alloc: {e}")),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_selfTestPanic<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jni::sys::jint {
    guarded(env, |_env| panic!("selfTestPanic"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_smoke<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jni::sys::jstring {
    guarded(env, |env| match env.new_string("ragedroid-jni linked") {
        Ok(s) => s.into_raw(),
        Err(e) => {
            let _ = env.throw_new(
                jni_str!("java/lang/RuntimeException"),
                JNIString::from(format!("smoke: {e}")),
            );
            std::ptr::null_mut()
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_encrypt<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    plaintext: JByteArray<'local>,
    recipient_pubkey: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some(plaintext_bytes) = jbyte_array_to_vec(env, &plaintext) else {
            return std::ptr::null_mut();
        };
        let Some(pubkey_bytes) = jbyte_array_to_vec(env, &recipient_pubkey) else {
            return std::ptr::null_mut();
        };

        let recipient = if pubkey_bytes.len() == ragewarden_core::hybrid_pq::PUBLIC_KEY_BYTES_LEN {
            match ragewarden_core::HybridPqRecipient::from_bytes(&pubkey_bytes) {
                Ok(r) => Recipient::SoftwarePassphrase {
                    armored_pubkey: r.to_armored(),
                },
                Err(e) => {
                    return throw_kind(env, ExKind::MalformedStanza, format!("hybrid pubkey: {e}"));
                }
            }
        } else {
            return throw_kind(
                env,
                ExKind::MalformedStanza,
                format!(
                    "recipient pubkey must be {} bytes (mlkem1024x25519-sha512), got {}",
                    ragewarden_core::hybrid_pq::PUBLIC_KEY_BYTES_LEN,
                    pubkey_bytes.len()
                ),
            );
        };
        let blob = match encrypt(&plaintext_bytes, &[recipient]) {
            Ok(b) => b,
            Err(e) => return throw_kind(env, ExKind::AeadFailure, format!("encrypt: {e}")),
        };

        vec_to_jbyte_array(env, blob.as_bytes())
    })
}

/// One PRF evaluation from Kotlin. `credential_id` names the credential that
/// evaluated `salt`; when it is empty the entry names the recipient enrolled
/// with that salt (the per-recipient form; see `core::PrfEntry`).
#[derive(serde::Deserialize)]
struct PrfInputDto {
    rp_id: String,
    #[serde(default)]
    credential_id: Vec<u8>,
    salt: [u8; 32],
    prf_output: [u8; 32],
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_encryptToRecipients<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    plaintext: JByteArray<'local>,
    recipients_json: JByteArray<'local>,
    prf_inputs_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some(plaintext_bytes) = jbyte_array_to_vec(env, &plaintext) else {
            return std::ptr::null_mut();
        };
        let Some(recipients_bytes) = jbyte_array_to_vec(env, &recipients_json) else {
            return std::ptr::null_mut();
        };
        let Some(prf_inputs_bytes) = jbyte_array_to_vec(env, &prf_inputs_json) else {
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

        let prf_owned: Vec<PrfInputDto> = if prf_inputs_bytes.is_empty() {
            Vec::new()
        } else {
            match serde_json::from_slice(&prf_inputs_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return throw_kind(
                        env,
                        ExKind::MalformedStanza,
                        format!("prf_inputs_json: {e}"),
                    );
                }
            }
        };

        let prf_table: Vec<PrfEntry<'_>> = prf_owned
            .iter()
            .map(|p| PrfEntry {
                rp_id: p.rp_id.as_str(),
                credential_id: &p.credential_id,
                salt: &p.salt,
                prf_output: &p.prf_output,
            })
            .collect();

        let blob = match encrypt_with_prf(&plaintext_bytes, &recipients, &prf_table) {
            Ok(b) => b,
            Err(e) => return throw_kind(env, ExKind::AeadFailure, format!("encrypt: {e}")),
        };

        vec_to_jbyte_array(env, blob.as_bytes())
    })
}

/// The canonical recipient-selection policy, reached from Kotlin.
///
/// `BitwardenVaultRepository.collectActiveRecipients` used to reimplement this
/// in Kotlin and threw `RecipientKind.Software` away, so an item written on the
/// phone had no stanza for the terminal's or the browser's software key and was
/// cryptographically unopenable there -- silently, with the save reporting
/// success. rageterm and ragemanifest each had their own different filter. All
/// three now run `ragewarden_core::policy::select_for_encrypt`.
///
/// In:  `registry_json` and `local_json` are `registry::WireDocument`s (the
///      cross-device registry and this device's own entries);
///      `local_prf_ids_json` is a JSON array of registry ids whose
///      authenticator this device can evaluate during a wrap -- the one
///      sanctioned per-client divergence.
/// Out: `policy::Selection` as JSON. `recipients` is exactly what
///      `encryptToRecipients` consumes; `skipped` carries a named reason per
///      dropped entry so the caller can warn instead of losing coverage
///      quietly.
/// The Android route into the shared recipient policy: the registry and
/// local-recipient documents and the ids of the PRF authenticators this
/// device holds, each as the JSON Kotlin passes (empty = none).
fn select_encrypt_recipients(
    registry_json: &[u8],
    local_json: &[u8],
    local_prf_ids_json: &[u8],
) -> Result<ragewarden_core::policy::Selection, String> {
    use ragewarden_core::policy;
    use ragewarden_core::registry::WireDocument;
    fn parse_doc(bytes: &[u8], what: &str) -> Result<WireDocument, String> {
        if bytes.is_empty() {
            return Ok(WireDocument::default());
        }
        serde_json::from_slice(bytes).map_err(|e| format!("{what}: {e}"))
    }
    let registry = parse_doc(registry_json, "registry_json")?;
    let local = parse_doc(local_json, "local_json")?;
    let prf_ids: Vec<String> = if local_prf_ids_json.is_empty() {
        Vec::new()
    } else {
        serde_json::from_slice(local_prf_ids_json)
            .map_err(|e| format!("local_prf_ids_json: {e}"))?
    };
    Ok(policy::select_for_encrypt(
        &registry.entries,
        &local.entries,
        &policy::LocalAuthenticators::from_ids(prf_ids),
    ))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_selectEncryptRecipients<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    registry_json: JByteArray<'local>,
    local_json: JByteArray<'local>,
    local_prf_ids_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some(registry_bytes) = jbyte_array_to_vec(env, &registry_json) else {
            return std::ptr::null_mut();
        };
        let Some(local_bytes) = jbyte_array_to_vec(env, &local_json) else {
            return std::ptr::null_mut();
        };
        let Some(prf_ids_bytes) = jbyte_array_to_vec(env, &local_prf_ids_json) else {
            return std::ptr::null_mut();
        };
        let selection = or_throw!(
            env,
            select_encrypt_recipients(&registry_bytes, &local_bytes, &prf_ids_bytes),
            "select_encrypt_recipients"
        );
        json_out(env, &selection, "selection")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_decryptWithSoftwareSecret<
    'local,
>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    blob: JByteArray<'local>,
    armored_secret: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some(blob_bytes) = jbyte_array_to_vec(env, &blob) else {
            return std::ptr::null_mut();
        };
        let armored: String = or_throw!(env, armored_secret.try_to_string(env), "get_string");

        let secret = ragewarden_core::ArmoredAgeSecret::from_trusted(armored.trim().to_string());
        let identity = match ragewarden_core::software_passphrase_identity(&secret) {
            Ok(id) => id,
            Err(e) => {
                return throw_kind(env, ExKind::MalformedStanza, format!("identity parse: {e}"));
            }
        };
        let identities: Vec<Box<dyn Identity>> = vec![Box::new(identity)];

        let blob = AgeBlob::from_bytes(blob_bytes);
        let plaintext = match decrypt(&blob, &identities) {
            Ok(p) => p,
            Err(e) => return throw_kind(env, ExKind::IdentityMissing, format!("decrypt: {e}")),
        };

        vec_to_jbyte_array(env, &plaintext)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_generateSoftwareIdentity<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jni::sys::jstring {
    guarded(env, |env| {
        let secret = ragewarden_core::SoftwareIdentity::generate();
        let armored = secret.to_armored_secret();
        match env.new_string(armored.expose_secret()) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/RuntimeException"),
                    JNIString::from(format!("generateSoftwareIdentity: {e}")),
                );
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_pubkeyFromArmoredSecret<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    armored_secret: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let armored: String = or_throw!(env, armored_secret.try_to_string(env), "get_string");
        let parsed = match ragewarden_core::ArmoredAgeSecret::try_new(armored.trim().to_string()) {
            Ok(s) => s,
            Err(e) => {
                return throw_kind(env, ExKind::MalformedStanza, format!("identity parse: {e}"));
            }
        };
        let secret = match ragewarden_core::software_passphrase_identity(&parsed) {
            Ok(s) => s,
            Err(e) => {
                return throw_kind(env, ExKind::MalformedStanza, format!("identity parse: {e}"));
            }
        };
        let pubkey_armored = secret.armored_pubkey();
        let raw: Vec<u8> = match ragewarden_core::HybridPqRecipient::from_armored(
            pubkey_armored.as_str(),
        ) {
            Ok(h) => h.to_bytes(),
            Err(e) => {
                return throw_kind(
                    env,
                    ExKind::MalformedStanza,
                    format!("could not decode hybrid PQ public key from secret: {e}"),
                );
            }
        };
        vec_to_jbyte_array(env, &raw)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_totpGenerate<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    uri_or_secret: JString<'local>,
) -> jni::sys::jstring {
    guarded(env, |env| {
        let input: String = match uri_or_secret.try_to_string(env) {
            Ok(s) => s,
            Err(e) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/RuntimeException"),
                    JNIString::from(format!("get_string: {e}")),
                );
                return std::ptr::null_mut();
            }
        };
        let code = match ragewarden_core::totp::generate_for_uri_or_secret(&input) {
            Ok(c) => c,
            Err(e) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/RuntimeException"),
                    JNIString::from(format!("totp: {e}")),
                );
                return std::ptr::null_mut();
            }
        };
        let formatted = format!("{} {} {}", code.code, code.seconds_remaining, code.period);
        match env.new_string(&formatted) {
            Ok(s) => s.into_raw(),
            Err(e) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/RuntimeException"),
                    JNIString::from(format!("new_string: {e}")),
                );
                std::ptr::null_mut()
            }
        }
    })
}

/// `core::generator::password`, the generator every client shares.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_generatePassword<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    length: jni::sys::jint,
    lowercase: jni::sys::jboolean,
    uppercase: jni::sys::jboolean,
    digits: jni::sys::jboolean,
    symbols: jni::sys::jboolean,
) -> jni::sys::jstring {
    guarded(env, |env| {
        let policy = ragewarden_core::generator::PasswordPolicy {
            length: usize::try_from(length).unwrap_or(0),
            lowercase: lowercase == jni::sys::JNI_TRUE,
            uppercase: uppercase == jni::sys::JNI_TRUE,
            digits: digits == jni::sys::JNI_TRUE,
            symbols: symbols == jni::sys::JNI_TRUE,
        };
        generated_to_jstring(env, ragewarden_core::generator::password(&policy))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_generatePassphrase<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    words: jni::sys::jint,
    separator: JString<'local>,
) -> jni::sys::jstring {
    guarded(env, |env| {
        let separator: String = or_throw!(env, separator.try_to_string(env), "separator");
        let words = usize::try_from(words).unwrap_or(0);
        generated_to_jstring(
            env,
            ragewarden_core::generator::passphrase(words, &separator),
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_generatePassphraseWith<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    words: jni::sys::jint,
    separator: JString<'local>,
    capitalize: jni::sys::jboolean,
    include_number: jni::sys::jboolean,
) -> jni::sys::jstring {
    guarded(env, |env| {
        let separator: String = or_throw!(env, separator.try_to_string(env), "separator");
        let opts = ragewarden_core::generator::PassphraseOptions {
            words: usize::try_from(words).unwrap_or(0),
            separator: &separator,
            capitalize: capitalize == jni::sys::JNI_TRUE,
            include_number: include_number == jni::sys::JNI_TRUE,
        };
        generated_to_jstring(env, ragewarden_core::generator::passphrase_with(&opts))
    })
}

fn generated_to_jstring(
    env: &mut Env<'_>,
    generated: Result<zeroize::Zeroizing<String>, ragewarden_core::generator::GeneratorError>,
) -> jni::sys::jstring {
    match generated {
        Ok(s) => match env.new_string(s.as_str()) {
            Ok(j) => j.into_raw(),
            Err(e) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/RuntimeException"),
                    JNIString::from(format!("new_string: {e}")),
                );
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            let _ = env.throw_new(
                jni_str!("java/lang/IllegalArgumentException"),
                JNIString::from(format!("generate: {e}")),
            );
            std::ptr::null_mut()
        }
    }
}

fn build_server_or_throw(env: &mut Env<'_>, api_url: &str, identity_url: &str) -> Option<Server> {
    let server = Server::new(api_url, identity_url);
    if let Err(e) = server.require_secure() {
        let _ = env.throw_new(
            jni_str!("java/lang/RuntimeException"),
            JNIString::from(format!("server URL not https / loopback: {e}")),
        );
        return None;
    }
    Some(server)
}

fn server_from_url(env: &mut Env<'_>, server_url: &str) -> Option<Server> {
    let server = Server::self_hosted(server_url);
    if let Err(e) = server.require_secure() {
        let _ = env.throw_new(
            jni_str!("java/lang/RuntimeException"),
            JNIString::from(format!("server URL not https / loopback: {e}")),
        );
        return None;
    }
    Some(server)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_register<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    server_url: JString<'local>,
    email: JString<'local>,
    password: JString<'local>,
    name: JString<'local>,
    kdf_iterations: jni::sys::jint,
) -> jbyteArray {
    guarded(env, |env| {
        let server_url: String =
            or_throw!(env, server_url.try_to_string(env), "get_string(serverUrl)");
        let email: String = or_throw!(env, email.try_to_string(env), "get_string(email)");
        let password: String = or_throw!(env, password.try_to_string(env), "get_string(password)");
        let name: String = or_throw!(env, name.try_to_string(env), "get_string(name)");

        let Some(server) = server_from_url(env, &server_url) else {
            return std::ptr::null_mut();
        };
        let client = or_throw!(env, shared_client(), "http client");

        let res = run_async(async {
            register(
                &client,
                &server,
                &email,
                &password,
                &name,
                kdf_iterations as u32,
            )
            .await
        });
        let out = or_throw!(env, res, "register");
        let dto = RegisterResultDto {
            email: out.email,
            kdf_iterations: out.kdf.iterations,
            kdf_type: out.kdf.kdf,
        };
        json_out(env, &dto, "RegisterResult")
    })
}

fn session_from_dto_or_throw(env: &mut Env<'_>, dto: &SessionDto) -> Option<(Server, Session)> {
    let server = build_server_or_throw(env, &dto.api_url, &dto.identity_url)?;
    let user_enc_key = match B64.decode(&dto.user_enc_key_b64) {
        Ok(v) => v,
        Err(e) => {
            let _ = env.throw_new(
                jni_str!("java/lang/RuntimeException"),
                JNIString::from(format!("decode user_enc_key_b64: {e}")),
            );
            return None;
        }
    };
    let user_mac_key = match B64.decode(&dto.user_mac_key_b64) {
        Ok(v) => v,
        Err(e) => {
            let _ = env.throw_new(
                jni_str!("java/lang/RuntimeException"),
                JNIString::from(format!("decode user_mac_key_b64: {e}")),
            );
            return None;
        }
    };
    let session = Session {
        access_token: dto.access_token.clone(),
        refresh_token: dto.refresh_token.clone(),
        user_id: dto.user_id.clone(),
        email: dto.email.clone(),
        user_enc_key: user_enc_key.into(),
        user_mac_key: user_mac_key.into(),
        kdf: core_sync::KdfParams::from_parts(
            dto.kdf_type,
            dto.kdf_iterations,
            dto.kdf_memory_mib,
            dto.kdf_parallelism,
        ),
        device_id: dto.device_id.clone(),
    };
    Some((server, session))
}

struct CachedJniSession {
    blob_len: usize,
    blob_hash: [u8; 32],
    server: Server,
    session: Session,
}

static SESSION_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<CachedJniSession>>> =
    std::sync::OnceLock::new();

fn session_cache() -> &'static std::sync::Mutex<Option<CachedJniSession>> {
    SESSION_CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

fn hash_blob(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// Drops the cached outer Bitwarden session keys from native memory when the
/// vault locks or signs out. Rage-layer keys are never cached here.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_clearSessionCache<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
) {
    if let Ok(mut guard) = session_cache().lock() {
        *guard = None;
    }
}

fn parse_session_blob(env: &mut Env<'_>, blob: &JByteArray<'_>) -> Option<(Server, Session)> {
    let bytes = zeroize::Zeroizing::new(jbyte_array_to_vec(env, blob)?);
    let len = bytes.len();
    let digest = hash_blob(&bytes);
    if let Ok(guard) = session_cache().lock() {
        if let Some(hit) = guard.as_ref() {
            if hit.blob_len == len && hit.blob_hash == digest {
                return Some((hit.server.clone(), hit.session.clone()));
            }
        }
    }
    let dto: SessionDto = match serde_json::from_slice(&bytes) {
        Ok(d) => d,
        Err(e) => {
            let _ = env.throw_new(
                jni_str!("java/lang/RuntimeException"),
                JNIString::from(format!("parse Session: {e}")),
            );
            return None;
        }
    };
    let (server, session) = session_from_dto_or_throw(env, &dto)?;
    if let Ok(mut guard) = session_cache().lock() {
        *guard = Some(CachedJniSession {
            blob_len: len,
            blob_hash: digest,
            server: server.clone(),
            session: session.clone(),
        });
    }
    Some((server, session))
}

fn cipher_in_from_json(bytes: &[u8]) -> Result<CipherIn, serde_json::Error> {
    serde_json::from_slice(bytes)
}

fn build_vault_dto(session: &Session, vault: &core_sync::Vault) -> VaultDto {
    use rayon::prelude::*;

    let user_keys = core_sync::ItemKeys::user(session).ok();
    let folder_names: std::collections::BTreeMap<String, String> = vault
        .folders
        .par_iter()
        .filter_map(|f| {
            user_keys
                .as_ref()
                .and_then(|k| k.decrypt(&f.name).ok())
                .map(|n| (f.id.clone(), n))
        })
        .collect();
    let items: Vec<VaultItemDto> = vault
        .ciphers
        .par_iter()
        .map(|c| shape_cipher(user_keys.as_ref(), c, &folder_names))
        .collect();
    let folders = folder_names
        .iter()
        .map(|(id, name)| sync_jni::FolderNameDto {
            id: id.clone(),
            name: name.clone(),
        })
        .collect();
    VaultDto { items, folders }
}

fn rage_recipient_descriptors(armored: &str) -> Vec<String> {
    let mut descriptors = Vec::new();
    if ragewarden_core::visit_header_stanzas_bytes(armored.as_bytes(), |tag, args| {
        if let Some(desc) = ragewarden_core::stanza_format::stanza_descriptor_parts(tag, args) {
            descriptors.push(desc);
        }
        true
    })
    .is_ok()
    {
        descriptors
    } else {
        Vec::new()
    }
}

fn shape_cipher(
    user_keys: Option<&core_sync::ItemKeys>,
    c: &core_sync::Cipher,
    folder_names: &std::collections::BTreeMap<String, String>,
) -> VaultItemDto {
    let owned_cipher_keys;
    let cipher_keys = match (user_keys, c.key.as_ref()) {
        (Some(uk), Some(_)) => {
            owned_cipher_keys = uk.resolve_cipher_key(c.key.as_ref()).ok();
            owned_cipher_keys.as_ref()
        }
        (Some(uk), None) => Some(uk),
        (None, _) => None,
    };
    let dec_str = |s: &ragewarden_core::Type2EncString| -> Option<String> {
        cipher_keys
            .and_then(|k| k.decrypt(s).ok())
            .or_else(|| user_keys.and_then(|uk| uk.decrypt(s).ok()))
    };
    let id = c.id.clone().unwrap_or_default();
    let name = dec_str(&c.name).unwrap_or_default();
    let folder = c
        .folder_id
        .as_ref()
        .and_then(|fid| folder_names.get(fid).cloned())
        .unwrap_or_else(|| "All".to_string());
    let rage_fields = user_keys
        .and_then(|uk| uk.extract_rage_fields(c).ok())
        .unwrap_or_default();
    let rage_blob = rage_fields.blob;
    let rage = rage_blob.is_some();
    let protected_fields = if rage {
        rage_fields.protected_fields
    } else {
        Vec::new()
    };
    let open = |name: &str, v: Option<String>| -> Option<String> {
        v.filter(|s| {
            s != core_sync::RAGE_MARKER_NOTE && !protected_fields.iter().any(|p| p == name)
        })
    };
    let (username, plain_password, totp_seed) = if let Some(login) = &c.login {
        let u = login.username.as_ref().and_then(dec_str).unwrap_or_default();
        let p = if rage {
            String::new()
        } else {
            login.password.as_ref().and_then(dec_str).unwrap_or_default()
        };
        let t = login.totp.as_ref().and_then(dec_str);
        (u, p, open("totp", t))
    } else {
        (String::new(), String::new(), None)
    };
    let site = c
        .login
        .as_ref()
        .and_then(|l| l.uris.as_ref())
        .and_then(|uris| uris.first())
        .and_then(|u| dec_str(&u.uri))
        .unwrap_or_default();
    let mut notes = open("notes", c.notes.as_ref().and_then(dec_str));
    if notes.is_none() && name == core_sync::RECIPIENTS_META_CIPHER_NAME {
        if let Some(fields) = &c.fields {
            for f in fields {
                if dec_str(&f.name).as_deref() == Some(core_sync::META_DOC_FIELD_NAME) {
                    if let Some(val) = f.value.as_ref().and_then(dec_str) {
                        notes = Some(val);
                        break;
                    }
                }
            }
        }
    }
    let recipients = match &rage_blob {
        Some(armored) => rage_recipient_descriptors(armored),
        None => Vec::new(),
    };
    let dec = |t: &Option<ragewarden_core::Type2EncString>| -> Option<String> {
        t.as_ref().and_then(dec_str)
    };
    let card = c.card.as_ref().map(|cc| CardDto {
        cardholder_name: open("cardholderName", dec(&cc.cardholder_name)),
        brand: open("brand", dec(&cc.brand)),
        number: open("number", dec(&cc.number)),
        exp_month: open("expMonth", dec(&cc.exp_month)),
        exp_year: open("expYear", dec(&cc.exp_year)),
        code: open("code", dec(&cc.code)),
    });
    let identity = c.identity.as_ref().map(|ci| IdentityDto {
        first_name: open("firstName", dec(&ci.first_name)),
        middle_name: open("middleName", dec(&ci.middle_name)),
        last_name: open("lastName", dec(&ci.last_name)),
        address1: open("address1", dec(&ci.address1)),
        address2: open("address2", dec(&ci.address2)),
        address3: open("address3", dec(&ci.address3)),
        city: open("city", dec(&ci.city)),
        state: open("state", dec(&ci.state)),
        postal_code: open("postalCode", dec(&ci.postal_code)),
        country: open("country", dec(&ci.country)),
        phone: open("phone", dec(&ci.phone)),
        email: open("email", dec(&ci.email)),
        ssn: open("ssn", dec(&ci.ssn)),
        passport_number: open("passportNumber", dec(&ci.passport_number)),
        dob: open("dob", dec(&ci.dob)),
    });
    let ssh = c.ssh_key.as_ref().map(|sk| SshDto {
        key_type: open("keyType", dec(&sk.key_type)),
        fingerprint: open(
            "keyFingerprint",
            dec(&sk.key_fingerprint).or_else(|| dec(&sk.fingerprint)),
        ),
        public_key: open("publicKey", dec(&sk.public_key)),
        private_key: open("privateKey", dec(&sk.private_key)),
        comment: open("comment", dec(&sk.comment)),
        passphrase: open("passphrase", dec(&sk.passphrase)),
    });
    VaultItemDto {
        id,
        name,
        username,
        site,
        folder,
        folder_id: c.folder_id.clone(),
        rage,
        recipients,
        last_used: String::new(),
        history: 0,
        rage_blob,
        plain_password,
        totp_seed,
        notes,
        favorite: c.favorite,
        cipher_type: c.cipher_type,
        card,
        identity,
        ssh,
        protected_fields,
        revision: c.revision_date.clone(),
    }
}

/// Shapes a single raw server `Cipher` JSON (returned by create/update/setFolder)
/// into a `VaultItemDto` JSON so Kotlin can patch its in-memory snapshot in place
/// without a full `/sync` roundtrip.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_shapeCipher<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    cipher_json: JByteArray<'local>,
    folder_name: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((_server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let Some(bytes) = jbyte_array_to_vec(env, &cipher_json) else {
            return std::ptr::null_mut();
        };
        let cipher: core_sync::Cipher =
            or_throw!(env, serde_json::from_slice(&bytes), "parse cipher");
        let folder_override = or_throw!(
            env,
            optional_jstring(env, &folder_name),
            "get_string(folderName)"
        );
        let mut folders = std::collections::BTreeMap::new();
        if let (Some(fid), Some(fname)) = (cipher.folder_id.as_ref(), folder_override) {
            folders.insert(fid.clone(), fname);
        }
        let user_keys = core_sync::ItemKeys::user(&session).ok();
        let dto = shape_cipher(user_keys.as_ref(), &cipher, &folders);
        json_out(env, &dto, "VaultItemDto")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_extractRageBlob<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    cipher_json: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((_server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let cipher_str: String = or_throw!(
            env,
            cipher_json.try_to_string(env),
            "get_string(cipherJson)"
        );
        let cipher: core_sync::Cipher =
            or_throw!(env, serde_json::from_str(&cipher_str), "parse cipher");
        match extract_rage_blob(&session, &cipher) {
            Ok(Some(blob)) => vec_to_jbyte_array(env, blob.as_bytes()),
            Ok(None) => std::ptr::null_mut(),
            Err(e) => throw_runtime(env, format!("extract_rage_blob: {e}")),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_buildRageCipher<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    name: JString<'local>,
    armored_blob: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((_server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let name_s: String = or_throw!(env, name.try_to_string(env), "get_string(name)");
        let armored: String = or_throw!(
            env,
            armored_blob.try_to_string(env),
            "get_string(armoredBlob)"
        );
        let cipher_in = or_throw!(
            env,
            build_rage_cipher(&session, &name_s, &armored),
            "build_rage_cipher"
        );
        json_out(env, &cipher_in, "CipherIn")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_buildRageCipherInFolder<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    name: JString<'local>,
    armored_blob: JString<'local>,
    folder_id: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((_server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let name_s: String = or_throw!(env, name.try_to_string(env), "get_string(name)");
        let armored: String = or_throw!(
            env,
            armored_blob.try_to_string(env),
            "get_string(armoredBlob)"
        );
        let folder_str: Option<String> = if folder_id.is_null() {
            None
        } else {
            match folder_id.try_to_string(env) {
                Ok(s) => {
                    let v: String = s;
                    if v.is_empty() { None } else { Some(v) }
                }
                Err(e) => return throw_runtime(env, format!("get_string(folderId): {e}")),
            }
        };
        let cipher_in =
            match build_rage_cipher_in_folder(&session, &name_s, &armored, folder_str.as_deref()) {
                Ok(c) => c,
                Err(e) => return throw_runtime(env, format!("build_rage_cipher_in_folder: {e}")),
            };
        json_out(env, &cipher_in, "CipherIn")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_buildMetaCipher<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    name: JString<'local>,
    notes: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((_server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let name_s: String = or_throw!(env, name.try_to_string(env), "get_string(name)");
        let notes_s: String = or_throw!(env, notes.try_to_string(env), "get_string(notes)");
        let cipher_in = or_throw!(
            env,
            build_meta_cipher(&session, &name_s, &notes_s),
            "build_meta_cipher"
        );
        json_out(env, &cipher_in, "CipherIn")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_createCipher<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    cipher_in_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let Some(bytes) = jbyte_array_to_vec(env, &cipher_in_json) else {
            return std::ptr::null_mut();
        };
        let cipher_in = or_throw!(env, cipher_in_from_json(&bytes), "parse CipherIn");
        let client = or_throw!(env, shared_client(), "http client");
        let res = run_async(async { create_cipher(&client, &server, &session, &cipher_in).await });
        let saved = or_throw!(env, res, "create_cipher");
        json_out(env, &saved, "Cipher")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_updateCipher<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    cipher_id: JString<'local>,
    cipher_in_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let id: String = or_throw!(env, cipher_id.try_to_string(env), "get_string(cipherId)");
        let Some(bytes) = jbyte_array_to_vec(env, &cipher_in_json) else {
            return std::ptr::null_mut();
        };
        let cipher_in = or_throw!(env, cipher_in_from_json(&bytes), "parse CipherIn");
        let client = or_throw!(env, shared_client(), "http client");
        let res = run_async(async {
            let existing = core_sync::get_cipher(&client, &server, &session, &id).await?;
            let merged = core_sync::overlay_preserving(&session, &existing, &cipher_in)?;
            update_cipher(&client, &server, &session, &id, &merged).await
        });
        let saved = or_throw!(env, res, "update_cipher");
        json_out(env, &saved, "Cipher")
    })
}

fn optional_jstring(env: &mut Env<'_>, s: &JString<'_>) -> Result<Option<String>, String> {
    if s.is_null() {
        return Ok(None);
    }
    s.try_to_string(env)
        .map(|v: String| Some(v))
        .map_err(|e| e.to_string())
}

/// A new item from a JSON [`core_sync::CipherDraft`]; `armoredBlob` null builds
/// an unprotected item.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_buildCipher<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    draft_json: JByteArray<'local>,
    armored_blob: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((_server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let Some(bytes) = jbyte_array_to_vec(env, &draft_json) else {
            return std::ptr::null_mut();
        };
        let draft: core_sync::CipherDraft =
            or_throw!(env, serde_json::from_slice(&bytes), "parse CipherDraft");
        let armored = or_throw!(
            env,
            optional_jstring(env, &armored_blob),
            "get_string(armoredBlob)"
        );
        let cipher_in = or_throw!(
            env,
            core_sync::build_cipher(&session, &draft, armored.as_deref()),
            "build_cipher"
        );
        json_out(env, &cipher_in, "CipherIn")
    })
}

/// Read-modify-write of one server cipher: applies a JSON
/// [`core_sync::CipherEdit`] and, when `armoredBlob` is non-null, sets its rage
/// blob, keeping every other field the server holds.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_updateCipherPreserving<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    cipher_id: JString<'local>,
    armored_blob: JString<'local>,
    edit_json: JByteArray<'local>,
    expected_revision: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let id: String = or_throw!(env, cipher_id.try_to_string(env), "get_string(cipherId)");
        let armored = or_throw!(
            env,
            optional_jstring(env, &armored_blob),
            "get_string(armoredBlob)"
        );
        let expected = or_throw!(
            env,
            optional_jstring(env, &expected_revision),
            "get_string(expectedRevision)"
        );
        let Some(bytes) = jbyte_array_to_vec(env, &edit_json) else {
            return std::ptr::null_mut();
        };
        let edit: core_sync::CipherEdit =
            or_throw!(env, serde_json::from_slice(&bytes), "parse CipherEdit");
        let client = or_throw!(env, shared_client(), "http client");
        let res = run_async(async {
            core_sync::update_preserving_at(
                &client,
                &server,
                &session,
                &id,
                armored.as_deref(),
                &edit,
                expected.as_deref(),
            )
            .await
        });
        let saved = or_throw!(env, res, "update_preserving");
        json_out(env, &saved, "Cipher")
    })
}

/// Moves a cipher to `folderId` (null clears it) without touching any encrypted
/// field.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_setFolder<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    cipher_id: JString<'local>,
    folder_id: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let id: String = or_throw!(env, cipher_id.try_to_string(env), "get_string(cipherId)");
        let folder = or_throw!(
            env,
            optional_jstring(env, &folder_id),
            "get_string(folderId)"
        );
        let client = or_throw!(env, shared_client(), "http client");
        let res = run_async(async {
            core_sync::set_folder_on(&client, &server, &session, &id, folder.as_deref()).await
        });
        let saved = or_throw!(env, res, "set_folder");
        json_out(env, &saved, "Cipher")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_unwrapStanza<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    stanza_tag: JString<'local>,
    stanza_args: JObjectArray<'local, JString<'local>>,
    stanza_body: JByteArray<'local>,
    secret: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        unwrap_stanza_jni(env, &stanza_tag, &stanza_args, &stanza_body, &secret, None)
    })
}

/// `unwrapStanza` for the stanzas that bind the recipient's own public key
/// into their body key (`piv-x25519-v2` and `age-plugin-yubikey`'s P-256
/// `piv-p256`): `recipientPublicKey` is the device key's public key (32 raw
/// bytes for X25519, 33 compressed SEC1 bytes for P-256).
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_unwrapStanzaForRecipient<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    stanza_tag: JString<'local>,
    stanza_args: JObjectArray<'local, JString<'local>>,
    stanza_body: JByteArray<'local>,
    secret: JByteArray<'local>,
    recipient_public_key: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some(recipient) = jbyte_array_to_vec(env, &recipient_public_key) else {
            return std::ptr::null_mut();
        };
        unwrap_stanza_jni(
            env,
            &stanza_tag,
            &stanza_args,
            &stanza_body,
            &secret,
            Some(recipient),
        )
    })
}

fn unwrap_stanza_jni(
    env: &mut Env<'_>,
    stanza_tag: &JString<'_>,
    stanza_args: &JObjectArray<'_, JString<'_>>,
    stanza_body: &JByteArray<'_>,
    secret: &JByteArray<'_>,
    recipient_public_key: Option<Vec<u8>>,
) -> jbyteArray {
    let tag: String = or_throw!(env, stanza_tag.try_to_string(env), "stanzaTag");
    let Some(args) = jstring_array_to_vec(env, stanza_args) else {
        return std::ptr::null_mut();
    };
    let Some(body) = jbyte_array_to_vec(env, stanza_body) else {
        return std::ptr::null_mut();
    };
    let Some(secret_bytes) = jbyte_array_to_fixed::<32>(env, secret, "secret") else {
        return std::ptr::null_mut();
    };
    let stanza = ragewarden_core::Stanza {
        tag: tag.clone(),
        args,
        body,
    };
    match unwrap_with_secret(&stanza, &secret_bytes, recipient_public_key.as_deref()) {
        Ok(fk) => vec_to_jbyte_array(env, fk.as_ref()),
        Err((kind, msg)) => throw_kind(env, kind, format!("{tag} unwrap: {msg}")),
    }
}

/// The stanza-format half of `unwrapStanza`: the device has already produced
/// `secret` (an ECDH share or a PRF output); this picks the derivation by tag
/// and shape.
fn unwrap_with_secret(
    stanza: &ragewarden_core::Stanza,
    secret: &[u8; 32],
    recipient_public_key: Option<&[u8]>,
) -> Result<ragewarden_core::FileKey, (ExKind, String)> {
    use ragewarden_core::stanza_format::{
        StanzaFormatError, decrypt_fido2_hmac_with_prf, decrypt_piv_ec_p256_with_ecdh_share,
        decrypt_piv_x25519_with_ecdh_share, decrypt_webauthn_prf_with_prf,
    };
    let malformed = |m: String| (ExKind::MalformedStanza, m);
    let result = match stanza.tag.as_str() {
        TAG_PIV_P256 | TAG_PIV_X25519_V2 => match piv_stanza_kind(stanza) {
            Some(PivStanzaKind::P256) => {
                let recipient = recipient_public_key.ok_or_else(|| {
                    malformed("a P-256 piv-p256 stanza needs the slot public key".into())
                })?;
                decrypt_piv_ec_p256_with_ecdh_share(stanza, secret, recipient)
            }
            Some(PivStanzaKind::X25519V2) => {
                let raw = recipient_public_key.ok_or_else(|| {
                    malformed("piv-x25519-v2 stanza needs the 32-byte slot public key".into())
                })?;
                let recipient: [u8; 32] = raw.try_into().map_err(|_| {
                    malformed(format!(
                        "X25519 slot public key must be 32 bytes, got {}",
                        raw.len()
                    ))
                })?;
                decrypt_piv_x25519_with_ecdh_share(stanza, secret, &recipient)
            }
            None => return Err(malformed("not a PIV stanza shape this build reads".into())),
        },
        TAG_WEBAUTHN_PRF_V1 => decrypt_webauthn_prf_with_prf(stanza, secret),
        TAG_FIDO2_HMAC => decrypt_fido2_hmac_with_prf(stanza, secret),
        other => return Err(malformed(format!("unknown stanza tag: {other}"))),
    };
    result.map_err(|e| {
        let kind = match e {
            StanzaFormatError::AeadFailed => ExKind::AeadFailure,
            StanzaFormatError::Shape(_)
            | StanzaFormatError::Base64(_)
            | StanzaFormatError::BodyLength { .. } => ExKind::MalformedStanza,
        };
        (kind, e.to_string())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_x25519Diffie<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    private_key: JByteArray<'local>,
    public_key: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        use x25519_dalek::{PublicKey, StaticSecret};
        let Some(priv_arr) = jbyte_array_to_fixed::<32>(env, &private_key, "privateKey") else {
            return std::ptr::null_mut();
        };
        let Some(pub_arr) = jbyte_array_to_fixed::<32>(env, &public_key, "publicKey") else {
            return std::ptr::null_mut();
        };
        let secret = StaticSecret::from(priv_arr);
        let public = PublicKey::from(pub_arr);
        let shared = secret.diffie_hellman(&public);
        vec_to_jbyte_array(env, shared.as_bytes())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_generateRecoveryMnemonic<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let generated = or_throw!(
            env,
            ragewarden_core::recovery::generate(),
            "recovery::generate"
        );
        let dto = serde_json::json!({
            "mnemonic": generated.mnemonic.to_string(),
            "armoredPubkey": generated.armored_pubkey.as_str(),
            "armoredSecret": generated.armored_secret.expose_secret(),
        });
        json_out(env, &dto, "GeneratedRecovery")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_recoveryFromPhrase<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    phrase: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let phrase: String = or_throw!(env, phrase.try_to_string(env), "get_string(phrase)");
        let identity = or_throw!(
            env,
            ragewarden_core::recovery::from_phrase(phrase.trim()),
            "recovery::from_phrase"
        );
        let armored = identity.to_armored_secret().expose_secret().to_string();
        vec_to_jbyte_array(env, armored.as_bytes())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_x25519PublicFromPrivate<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    private_key: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        use x25519_dalek::{PublicKey, StaticSecret};
        let Some(priv_arr) = jbyte_array_to_fixed::<32>(env, &private_key, "privateKey") else {
            return std::ptr::null_mut();
        };
        let secret = StaticSecret::from(priv_arr);
        let public = PublicKey::from(&secret);
        vec_to_jbyte_array(env, public.as_bytes())
    })
}

fn jstring_array_to_vec(
    env: &mut Env<'_>,
    arr: &JObjectArray<'_, JString<'_>>,
) -> Option<Vec<String>> {
    let n = match arr.len(env) {
        Ok(n) => n,
        Err(e) => {
            let _ = env.throw_new(
                jni_str!("java/lang/RuntimeException"),
                JNIString::from(format!("array length: {e}")),
            );
            return None;
        }
    };
    let mut out = Vec::with_capacity(n as usize);
    for i in 0..n {
        let s = match arr.get_element(env, i) {
            Ok(o) => o,
            Err(e) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/RuntimeException"),
                    JNIString::from(format!("array element {i}: {e}")),
                );
                return None;
            }
        };
        let val: String = match s.try_to_string(env) {
            Ok(v) => v,
            Err(e) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/RuntimeException"),
                    JNIString::from(format!("get_string element {i}: {e}")),
                );
                return None;
            }
        };
        out.push(val);
    }
    Some(out)
}

fn jbyte_array_to_fixed<const N: usize>(
    env: &mut Env<'_>,
    arr: &JByteArray<'_>,
    name: &str,
) -> Option<[u8; N]> {
    let v = zeroize::Zeroizing::new(jbyte_array_to_vec(env, arr)?);
    if v.len() != N {
        let _ = env.throw_new(
            jni_str!("java/lang/RuntimeException"),
            JNIString::from(format!("{name} must be {N} bytes, got {}", v.len())),
        );
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Some(out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_decryptWithIdentities<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    blob: JByteArray<'local>,
    identities: JObjectArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some(blob_bytes) = jbyte_array_to_vec(env, &blob) else {
            return std::ptr::null_mut();
        };

        let n = or_throw!(env, identities.len(env), "identity array length");
        let mut wrapped: Vec<Box<dyn Identity>> = Vec::with_capacity(n as usize);
        for i in 0..n {
            let obj = match identities.get_element(env, i) {
                Ok(o) => o,
                Err(e) => return throw_runtime(env, format!("identity array element {i}: {e}")),
            };
            match JniIdentity::from_jobject(env, &obj, format!("KotlinIdentity#{i}")) {
                Ok(jid) => wrapped.push(Box::new(jid)),
                Err(e) => return throw_runtime(env, format!("wrap identity {i}: {e}")),
            }
        }

        let blob = AgeBlob::from_bytes(blob_bytes);
        let plaintext = or_throw!(env, decrypt(&blob, &wrapped), "decrypt");
        vec_to_jbyte_array(env, &plaintext)
    })
}

#[allow(dead_code)]
fn _force_use_jobject(_o: JObject<'_>, _r: jobject) {}

#[derive(serde::Serialize)]
struct FolderJniDto {
    id: String,
    name: String,
}

fn folder_to_dto(session: &Session, folder: &core_sync::Folder) -> FolderJniDto {
    let name = core_sync::decrypt_string(session, &folder.name).unwrap_or_default();
    FolderJniDto {
        id: folder.id.clone(),
        name,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_createFolder<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    name: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let name_s: String = or_throw!(env, name.try_to_string(env), "get_string(name)");
        let client = or_throw!(env, shared_client(), "http client");
        let res = run_async(async {
            core_sync::create_folder(&client, &server, &session, &name_s).await
        });
        let folder = or_throw!(env, res, "create_folder");
        let dto = folder_to_dto(&session, &folder);
        json_out(env, &dto, "Folder")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_updateFolder<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    folder_id: JString<'local>,
    name: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let id: String = or_throw!(env, folder_id.try_to_string(env), "get_string(folderId)");
        let name_s: String = or_throw!(env, name.try_to_string(env), "get_string(name)");
        let client = or_throw!(env, shared_client(), "http client");
        let res = run_async(async {
            core_sync::update_folder(&client, &server, &session, &id, &name_s).await
        });
        let folder = or_throw!(env, res, "update_folder");
        let dto = folder_to_dto(&session, &folder);
        json_out(env, &dto, "Folder")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_deleteFolder<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    folder_id: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let id: String = or_throw!(env, folder_id.try_to_string(env), "get_string(folderId)");
        let client = or_throw!(env, shared_client(), "http client");
        let res =
            run_async(async { core_sync::delete_folder(&client, &server, &session, &id).await });
        match res {
            Ok(()) => vec_to_jbyte_array(env, &[]),
            Err(e) => throw_runtime(env, format!("delete_folder: {e}")),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_listFolders<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let client = or_throw!(env, shared_client(), "http client");
        let res = run_async(async { fetch_vault(&client, &server, &session).await });
        let vault = or_throw!(env, res, "fetch_vault");
        let dtos: Vec<FolderJniDto> = vault
            .folders
            .iter()
            .map(|f| folder_to_dto(&session, f))
            .collect();
        json_out(env, &dtos, "Folders")
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_deleteCipher<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    cipher_id: JString<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let id: String = or_throw!(env, cipher_id.try_to_string(env), "get_string(cipherId)");
        let client = or_throw!(env, shared_client(), "http client");
        let res =
            run_async(async { core_sync::delete_cipher(&client, &server, &session, &id).await });
        match res {
            Ok(()) => vec_to_jbyte_array(env, &[]),
            Err(e) => throw_runtime(env, format!("delete_cipher: {e}")),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_round_trip_via_helpers() {
        let secret = ragewarden_core::HybridPqIdentity::generate();
        let secret_armored = secret.to_armored_secret();
        let pubkey_armored = secret.armored_pubkey();

        let plaintext = b"hello ragedroid";
        let blob = ragewarden_core::encrypt(
            plaintext,
            &[Recipient::SoftwarePassphrase {
                armored_pubkey: pubkey_armored,
            }],
        )
        .expect("encrypt");

        let identity =
            ragewarden_core::software_passphrase_identity(&secret_armored).expect("parse identity");
        let identities: Vec<Box<dyn Identity>> = vec![Box::new(identity)];
        let recovered = ragewarden_core::decrypt(&blob, &identities).expect("decrypt");
        assert_eq!(&recovered[..], plaintext);
    }

    fn pq_recipient(seed_byte: u8) -> (Recipient, String) {
        let id = ragewarden_core::HybridPqIdentity::from_seed([seed_byte; 32]);
        let desc = id.to_public().descriptor();
        let recip = Recipient::SoftwarePassphrase {
            armored_pubkey: id.armored_pubkey(),
        };
        (recip, desc)
    }

    const KOTLIN_CONFORMANCE_TEST: &str = include_str!(
        "../../app/src/test/kotlin/ragewarden/ragedroid/data/RecipientDescriptorsTest.kt"
    );

    fn assert_kotlin_goldens_agree(descriptors: &[String]) {
        for d in descriptors {
            assert!(
                KOTLIN_CONFORMANCE_TEST.contains(&format!("\"{d}\"")),
                "descriptor {d:?} appears in no Kotlin golden vector; \
                 RecipientDescriptorsTest.kt must be updated in the same commit",
            );
        }
    }

    #[test]
    fn grease_stanza_is_not_a_recipient() {
        let fk = ragewarden_core::container::generate_file_key();
        let id = ragewarden_core::HybridPqIdentity::from_seed([0x01u8; 32]);
        let pq_stanza = id.to_public().encrypt_stanza(&fk).expect("pq stanza");
        let grease_stanza = ragewarden_core::Stanza {
            tag: "6-grease".to_string(),
            args: vec!["ignored".to_string()],
            body: vec![0x42u8; 16],
        };
        let blob = ragewarden_core::container::seal(b"x", &[pq_stanza, grease_stanza], &fk)
            .expect("seal");
        let armored = blob.as_str().expect("armor is UTF-8");
        assert!(
            armored.contains("-----BEGIN RAGEWARDEN ENCRYPTED FILE-----"),
            "expected RAGEWARDEN armor header",
        );
        assert!(
            armored_header_has_grease(armored),
            "test fixture must contain a grease stanza",
        );
        let descriptors = rage_recipient_descriptors(armored);
        assert_eq!(descriptors, vec![id.to_public().descriptor()], "{descriptors:?}");
    }

    fn armored_header_has_grease(armored: &str) -> bool {
        use base64::engine::general_purpose::STANDARD as B64_PAD;

        let b64: String = armored
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("-----"))
            .collect();
        let raw = B64_PAD.decode(b64.as_bytes()).expect("armor is base64");
        String::from_utf8_lossy(&raw).contains("-grease")
    }

    #[test]
    fn two_pq_recipients_are_two_descriptors() {
        let (r1, d1) = pq_recipient(0x01);
        let (r2, d2) = pq_recipient(0x02);
        let blob = ragewarden_core::encrypt(b"x", &[r1, r2]).expect("encrypt");
        let descriptors = rage_recipient_descriptors(blob.as_str().expect("armor is UTF-8"));
        assert_eq!(descriptors, vec![d1, d2], "{descriptors:?}");
        assert_kotlin_goldens_agree(&descriptors);
    }

    #[test]
    fn recipient_descriptors_name_the_real_recipients() {
        let credential_id = b"test-credential";
        let salt = [0x44u8; 32];
        let prf = [0x55u8; 32];
        let (pq, pq_desc) = pq_recipient(0x01);
        let blob = ragewarden_core::encrypt_with_prf(
            b"secret",
            &[
                pq,
                Recipient::PasskeyPrf {
                    credential_id: credential_id.to_vec(),
                    salt,
                    rp_id: "ragewarden".to_string(),
                    label: "test".to_string(),
                },
            ],
            &[ragewarden_core::PrfEntry {
                rp_id: "ragewarden",
                credential_id,
                salt: &salt,
                prf_output: &prf,
            }],
        )
        .expect("encrypt");

        let descriptors = rage_recipient_descriptors(blob.as_str().expect("armor is UTF-8"));
        let expected_cred = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(credential_id);
        assert_eq!(
            descriptors,
            vec![
                pq_desc,
                format!("{TAG_WEBAUTHN_PRF_V1}:{expected_cred}"),
            ],
            "{descriptors:?}",
        );
        assert_kotlin_goldens_agree(&descriptors);
    }

    #[test]
    fn recipient_descriptors_are_stable_for_fixed_inputs() {
        let piv_pubkey = [0x07u8; 32];
        let (pq1, d1) = pq_recipient(0x01);
        let (pq2, d2) = pq_recipient(0x02);
        let blob = ragewarden_core::encrypt(
            b"x",
            &[
                pq1,
                pq2,
                Recipient::YubiKeyPiv {
                    public_key: piv_pubkey,
                    serial: 1,
                    slot: 0x9a,
                },
            ],
        )
        .expect("encrypt");

        let descriptors = rage_recipient_descriptors(blob.as_str().expect("armor is UTF-8"));
        assert_eq!(
            descriptors,
            vec![d1, d2, "piv-x25519-v2:S7Bvjg".to_string()],
            "descriptor contract drifted: {descriptors:?}",
        );
        assert_kotlin_goldens_agree(&descriptors);
    }

    #[test]
    fn unwrap_with_secret_reads_every_supported_stanza_given_the_recipient_key() {
        use p256::elliptic_curve::{Generate, sec1::ToSec1Point};
        use ragewarden_core::stanza_format::{
            encrypt_piv_ec_p256_stanza, encrypt_piv_x25519_stanza, piv_ec_p256_ephemeral_pub,
            piv_x25519_ephemeral_pub,
        };
        let fk = [0x5au8; 32];
        let p256_share = |sk: &p256::SecretKey, peer: &[u8]| -> [u8; 32] {
            let peer = p256::PublicKey::from_sec1_bytes(peer).unwrap();
            let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine());
            shared.raw_secret_bytes().as_slice().try_into().unwrap()
        };

        let x = x25519_dalek::StaticSecret::from([0x19u8; 32]);
        let x_pub = *x25519_dalek::PublicKey::from(&x).as_bytes();
        let stanza = encrypt_piv_x25519_stanza(&fk, &x_pub);
        let eph = x25519_dalek::PublicKey::from(piv_x25519_ephemeral_pub(&stanza).unwrap());
        let share = *x.diffie_hellman(&eph).as_bytes();
        assert_eq!(
            *unwrap_with_secret(&stanza, &share, Some(&x_pub)).unwrap(),
            fk
        );
        assert!(matches!(
            unwrap_with_secret(&stanza, &share, None),
            Err((ExKind::MalformedStanza, _))
        ));

        let sk = p256::SecretKey::generate_from_rng(&mut rand::rng());
        let pk = sk.public_key().to_sec1_point(true).as_bytes().to_vec();
        let stanza = encrypt_piv_ec_p256_stanza(&fk, &pk).unwrap();
        let share = p256_share(&sk, &piv_ec_p256_ephemeral_pub(&stanza).unwrap());
        assert_eq!(*unwrap_with_secret(&stanza, &share, Some(&pk)).unwrap(), fk);
        assert!(matches!(
            unwrap_with_secret(&stanza, &share, None),
            Err((ExKind::MalformedStanza, _))
        ));
    }

    #[test]
    fn recipient_descriptors_on_garbage_are_empty_not_fabricated() {
        assert!(rage_recipient_descriptors("not a ragewarden blob").is_empty());
        assert!(rage_recipient_descriptors("").is_empty());
    }

    #[test]
    fn mock_webauthn_prf_round_trip_via_decrypt() {
        use ragewarden_core::{
            FileKey, Identity as IdentityTrait, IdentityError, stanza::Stanza as OurStanza,
        };
        let credential_id = b"test-credential";
        let salt = [0x11u8; 32];
        let prf = [0x33u8; 32];
        let plaintext = b"phase3 mock identity round-trip";
        let prf_entry = ragewarden_core::PrfEntry {
            rp_id: "ragewarden",
            credential_id,
            salt: &salt,
            prf_output: &prf,
        };
        let recipient = Recipient::PasskeyPrf {
            credential_id: credential_id.to_vec(),
            salt,
            rp_id: "ragewarden".to_string(),
            label: "test".to_string(),
        };
        let blob = ragewarden_core::encrypt_with_prf(plaintext, &[recipient], &[prf_entry])
            .expect("encrypt webauthn-prf");

        struct MockPrfIdentity {
            prf: [u8; 32],
        }
        impl IdentityTrait for MockPrfIdentity {
            fn try_unwrap_stanza(
                &self,
                stanza: &OurStanza,
            ) -> Result<Option<FileKey>, IdentityError> {
                if stanza.tag != TAG_WEBAUTHN_PRF_V1 {
                    return Ok(None);
                }
                let fk = ragewarden_core::stanza_format::decrypt_webauthn_prf_with_prf(
                    stanza, &self.prf,
                )
                .map_err(|e| IdentityError::Crypto(e.to_string()))?;
                Ok(Some(fk))
            }
            fn display(&self) -> &str {
                "mock-prf"
            }
        }
        let identities: Vec<Box<dyn IdentityTrait>> = vec![Box::new(MockPrfIdentity { prf })];
        let recovered = ragewarden_core::decrypt(&blob, &identities).expect("decrypt");
        assert_eq!(&recovered[..], plaintext);
    }

    #[test]
    fn recipient_selection_matches_the_core_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../core/tests/vectors/recipient_policy_v1.json"
        ))
        .unwrap();
        for (registry, ids, expected) in [
            ("registry", "", "no_local_authenticator"),
            ("registry", r#"["e-fido2"]"#, "holds_fido2"),
            (
                "browser_passkey_registry",
                "",
                "browser_passkey_no_local_authenticator",
            ),
            (
                "browser_passkey_registry",
                r#"["e-browser-passkey"]"#,
                "browser_passkey_holds_prf",
            ),
        ] {
            let reg = serde_json::to_vec(&vectors[registry]).unwrap();
            let sel = select_encrypt_recipients(&reg, b"", ids.as_bytes()).unwrap();
            let wire: serde_json::Value =
                serde_json::from_slice(&serde_json::to_vec(&sel).unwrap()).unwrap();
            assert_eq!(wire, vectors[expected], "{expected}");
        }
    }

    #[test]
    fn cipher_in_json_round_trip() {
        use ragewarden_core::Type2EncString;
        use ragewarden_core::sync::{CipherIn, CipherLogin, CipherUri, SecureNote};
        let t = |s: &str| Type2EncString::from_trusted(s.to_string());
        let original = CipherIn {
            cipher_type: 1,
            name: t("encName"),
            notes: Some(t("encNotes")),
            login: Some(CipherLogin {
                username: Some(t("encUser")),
                password: Some(t("encPw")),
                totp: None,
                uris: Some(vec![CipherUri {
                    uri: t("encUri"),
                    match_type: None,
                    extra: Default::default(),
                }]),
                extra: Default::default(),
            }),
            secure_note: Some(SecureNote { note_type: 0 }),
            ..CipherIn::default()
        };
        let bytes = serde_json::to_vec(&original).unwrap();
        let parsed = cipher_in_from_json(&bytes).expect("parse");
        let bytes2 = serde_json::to_vec(&parsed).unwrap();
        assert_eq!(bytes, bytes2);
    }

    #[test]
    fn hybrid_pq_bech32_decode_round_trips() {
        let secret = ragewarden_core::HybridPqIdentity::generate();
        let pubkey_armored = secret.armored_pubkey();
        let parsed = ragewarden_core::HybridPqRecipient::from_armored(pubkey_armored.as_str())
            .expect("decode back to hybrid pq recipient");

        let blob = ragewarden_core::encrypt(
            b"round-trip",
            &[Recipient::SoftwarePassphrase {
                armored_pubkey: parsed.to_armored(),
            }],
        )
        .expect("encrypt to decoded recipient");
        let secret_armored = secret.to_armored_secret();
        let identity =
            ragewarden_core::software_passphrase_identity(&secret_armored).expect("parse identity");
        let identities: Vec<Box<dyn Identity>> = vec![Box::new(identity)];
        let recovered = ragewarden_core::decrypt(&blob, &identities).expect("decrypt");
        assert_eq!(&recovered[..], b"round-trip");
    }

    #[test]
    fn bench_header_scan_50_items() {
        use std::time::Instant;

        let (r1, _) = pq_recipient(0x11);
        let (r2, _) = pq_recipient(0x22);
        let (r3, _) = pq_recipient(0x33);
        let recipients = [r1, r2, r3];
        let blobs: Vec<String> = (0..50)
            .map(|i| {
                ragewarden_core::encrypt(format!("item-{i}").as_bytes(), &recipients)
                    .expect("encrypt")
                    .as_str()
                    .expect("utf8")
                    .to_owned()
            })
            .collect();

        let iters = 20usize;
        let t0 = Instant::now();
        let mut old_total = 0usize;
        for _ in 0..iters {
            for armored in &blobs {
                let stanzas = ragewarden_core::parse_header_stanzas_bytes(armored.as_bytes())
                    .expect("parse");
                let descs: Vec<String> = stanzas
                    .iter()
                    .filter_map(ragewarden_core::stanza_format::stanza_descriptor)
                    .collect();
                old_total += descs.len();
            }
        }
        let old_us = t0.elapsed().as_micros() / iters as u128;

        let t1 = Instant::now();
        let mut new_total = 0usize;
        for _ in 0..iters {
            for armored in &blobs {
                let descs = rage_recipient_descriptors(armored);
                new_total += descs.len();
            }
        }
        let new_us = t1.elapsed().as_micros() / iters as u128;

        assert_eq!(old_total, new_total);
        assert_eq!(old_total, 50 * 3 * iters);
        let speedup = old_us as f64 / (new_us.max(1) as f64);
        println!(
            "BENCH_HEADER_SCAN_50_ITEMS: parse_header_stanzas={}us, visit_header_stanzas={}us, speedup={:.2}x",
            old_us, new_us, speedup
        );
    }
}
