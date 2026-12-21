use std::collections::BTreeMap;
use std::fs;
use std::io;

use chrono::{DateTime, Utc};
use ragewarden_core::Recipient;
use ragewarden_core::policy;
use ragewarden_core::registry::WireEntry;
use ragewarden_core::registry::WireDocument;
use ragewarden_core::sync::{self, Cipher, Session, Vault, fetch_vault};
use ragewarden_core::trust::{self, PendingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config;
use crate::http::ReqwestClient;
use crate::vault as vault_cache;

pub const RECIPIENT_LIST_NAME: &str = "Ragewarden Recipients (do not edit)";

#[derive(Debug, Error)]
pub enum RecipientListError {
    #[error("recipients io: {0}")]
    Io(#[from] io::Error),

    #[error("recipients parse: {0}")]
    Parse(#[from] serde_json::Error),

    #[error("sync: {0}")]
    Sync(#[from] sync::SyncError),

    #[error("vault cache: {0}")]
    VaultCache(#[from] crate::vault::VaultCacheError),

    #[error("http: {0}")]
    Http(String),

    #[error(
        "`{0}` was revoked from this account (`rageterm recipients remove` or another \
         device); it is not published again and this machine forgot it"
    )]
    Revoked(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientEntry {
    pub id: String,

    pub label: String,

    pub created: DateTime<Utc>,

    pub last_used: Option<DateTime<Utc>>,

    pub recipient: Recipient,

    /// Whether new writes wrap to this entry. The registry copy wins when both
    /// exist, since the registry is where every client toggles it.
    #[serde(default = "default_true")]
    pub default_encrypt: bool,

    /// Enrolled with the software stand-in: only a machine running with the
    /// stand-ins enabled may wrap to it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mock: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecipientList {
    #[serde(default = "default_version")]
    pub version: u32,

    pub entries: BTreeMap<String, RecipientEntry>,
}

fn default_version() -> u32 {
    1
}

impl RecipientList {
    pub fn iter_chronological(&self) -> impl Iterator<Item = &RecipientEntry> {
        let mut v: Vec<&RecipientEntry> = self.entries.values().collect();
        v.sort_by_key(|e| e.created);
        v.into_iter()
    }

    #[cfg(test)]
    pub fn recipients(&self) -> Vec<Recipient> {
        self.iter_chronological()
            .map(|e| e.recipient.clone())
            .collect()
    }
}

pub async fn load() -> Result<RecipientList, RecipientListError> {
    if let Some(open) = crate::session::load()
        .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?
    {
        if let Some(cached) = vault_cache::load()? {
            if let Some(list) = extract_from_vault(&open.session, &cached)? {
                return Ok(list);
            }
        }

        let client = ReqwestClient::new().map_err(|e| RecipientListError::Http(e.to_string()))?;
        let vault = fetch_vault(&client, &open.server, &open.session).await?;
        vault_cache::save(&vault)?;
        Ok(extract_from_vault(&open.session, &vault)?.unwrap_or_default())
    } else {
        load_local()
    }
}

pub async fn save(list: &RecipientList) -> Result<(), RecipientListError> {
    if let Some(open) = crate::session::load()
        .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?
    {
        let serialized = serde_json::to_string_pretty(list)?;

        let client = ReqwestClient::new().map_err(|e| RecipientListError::Http(e.to_string()))?;

        let cached = vault_cache::load()?;
        let existing = cached
            .as_ref()
            .and_then(|v| find_recipient_cipher(&open.session, v));

        let cipher_in = build_recipients_cipher(&open.session, &serialized)?;
        // Named revision: a list another terminal changed since this one read
        // it is refused (SyncError::Conflict) instead of overwritten.
        let saved = match existing {
            Some(c) => {
                let id = c.id.clone().unwrap_or_default();
                sync::update_cipher_if(
                    &client,
                    &open.server,
                    &open.session,
                    &id,
                    &cipher_in,
                    c.revision_date.as_deref(),
                )
                .await?
            }
            None => sync::create_cipher(&client, &open.server, &open.session, &cipher_in).await?,
        };

        let mut vault = cached.unwrap_or_default();
        vault.upsert_cipher(saved);
        vault_cache::save(&vault)?;
        Ok(())
    } else {
        save_local(list)
    }
}

pub async fn add(entry: RecipientEntry) -> Result<(), RecipientListError> {
    if let Some((open, _client, vault)) = open_with_fresh_vault().await? {
        let mut list = extract_from_vault(&open.session, &vault)?.unwrap_or_default();
        list.entries.insert(entry.id.clone(), entry);
        save(&list).await
    } else {
        let mut list = load_local()?;
        list.entries.insert(entry.id.clone(), entry);
        save_local(&list)
    }
}

/// Open the session, build a client, and fetch a FRESH vault (saving it to the
/// cache). Returns `None` when no session is open, so callers no-op.
///
/// Fetch fresh before every registry read-modify-write. The marker is ONE
/// cipher every client edits; a remote device (ragedroid, the browser) may
/// have appended its recipient since this machine last synced, and the
/// on-disk cache is not invalidated when it does. `update_cipher` is
/// last-write-wins with no revision merge, so building the new document from
/// a stale cache and writing it back SILENTLY DELETES the sibling's entry --
/// and that device then loses access to every secret created afterward.
/// ragedroid (BitwardenVaultRepository.pushRecipientRegistry) and the wasm
/// client both sync-then-read-modify-write for exactly this reason; this is
/// rageterm joining them. Never read the registry doc from a cache a remote
/// device can stale.
async fn open_with_fresh_vault()
-> Result<Option<(crate::session::OpenSession, ReqwestClient, Vault)>, RecipientListError> {
    let Some(open) = crate::session::load()
        .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?
    else {
        return Ok(None);
    };
    let client = ReqwestClient::new().map_err(|e| RecipientListError::Http(e.to_string()))?;
    let vault = fetch_vault(&client, &open.server, &open.session).await?;
    vault_cache::save(&vault)?;
    Ok(Some((open, client, vault)))
}

/// Re-reads the vault after a registry write so the cache holds what the
/// server now has.
async fn refresh_cache(
    client: &ReqwestClient,
    open: &crate::session::OpenSession,
) -> Result<(), RecipientListError> {
    let vault = fetch_vault(client, &open.server, &open.session).await?;
    vault_cache::save(&vault)?;
    Ok(())
}

/// The registry ids and attestation keys of this machine's real devices that
/// can sign native-host proofs: P-256 PIV slots and FIDO2 credentials whose
/// public key is known.
fn local_attestation_keys() -> Result<Vec<(String, String)>, RecipientListError> {
    use crate::identities::{Identities, IdentityKind, fido_public_key};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
    let ids =
        Identities::load().map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?;
    Ok(ids
        .items
        .values()
        .filter_map(|e| match &e.kind {
            IdentityKind::YubiKeyPiv {
                public_key_hex,
                serial,
                slot,
                mock: false,
            } if public_key_hex.len() == 66 => Some((
                stable_piv_recipient_id(*serial, *slot),
                crate::native_proof::attestation_key(&hex::decode(public_key_hex).ok()?)?,
            )),
            IdentityKind::Fido2HmacSecret {
                credential_id_b64,
                rp_id,
                mock: false,
                public_key_hex,
                ..
            } => Some((
                stable_fido2_recipient_id(rp_id, &B64URL.decode(credential_id_b64).ok()?),
                crate::native_proof::attestation_key(&fido_public_key(public_key_hex)?)?,
            )),
            _ => None,
        })
        .collect())
}

/// Write the attestation key into each of this machine's published registry
/// entries that lacks it -- an entry published before the key was known, or
/// rewritten by a client that dropped the field. Entries keep every other
/// field. Returns how many changed.
pub async fn publish_missing_attestation_keys() -> Result<usize, RecipientListError> {
    let wanted = local_attestation_keys()?;
    if wanted.is_empty() {
        return Ok(0);
    }
    let Some((open, client, vault)) = open_with_fresh_vault().await? else {
        return Ok(0);
    };
    let mut changed = 0;
    ragewarden_core::registry::update_document(
        &client,
        &open.server,
        &open.session,
        Some(vault),
        |doc| {
            changed = 0;
            for e in doc.entries.iter_mut() {
                if let Some((_, key)) = wanted.iter().find(|(id, _)| *id == e.id) {
                    if e.attestation_public_key.as_deref() != Some(key.as_str()) {
                        e.attestation_public_key = Some(key.clone());
                        changed += 1;
                    }
                }
            }
            changed > 0
        },
    )
    .await?;
    if changed > 0 {
        refresh_cache(&client, &open).await?;
    }
    Ok(changed)
}

/// Publishes one of this machine's keys (upsert by id) through the shared
/// revision-checked read-modify-write, and trusts it here. A key the account
/// revoked is not published again: it is dropped from the account-wide
/// recipient list and reported as [`RecipientListError::Revoked`].
pub async fn publish_wire_entry_to_registry(entry: WireEntry) -> Result<(), RecipientListError> {
    let Some((open, client, vault)) = open_with_fresh_vault().await? else {
        return Ok(());
    };
    let mut refused = Vec::new();
    let mut changed = false;
    ragewarden_core::registry::update_document(
        &client,
        &open.server,
        &open.session,
        Some(vault),
        |doc| {
            let (c, r) = doc.publish(std::slice::from_ref(&entry));
            changed = c;
            refused = r;
            c
        },
    )
    .await?;
    let account = crate::trust_store::account_key(&open.server, &open.session);
    if !refused.is_empty() {
        crate::trust_store::distrust(&account, &entry.fingerprint())?;
        forget_from_list(&entry.id).await?;
        return Err(RecipientListError::Revoked(entry.display_name.clone()));
    }
    crate::trust_store::trust(&account, &entry.fingerprint())?;
    if changed {
        refresh_cache(&client, &open).await?;
    }
    Ok(())
}

/// Removes `entry_id` from the registry and records its revocation, so no
/// client -- the device holding the key included -- publishes or wraps to it
/// again. Also forgets it here and in the account-wide recipient list.
pub async fn unpublish_from_registry(entry_id: &str) -> Result<(), RecipientListError> {
    let Some((open, client, vault)) = open_with_fresh_vault().await? else {
        return Ok(());
    };
    let now = chrono::Utc::now().timestamp_millis();
    let mut revoked_fp: Option<String> = None;
    ragewarden_core::registry::update_document(
        &client,
        &open.server,
        &open.session,
        Some(vault),
        |doc| {
            revoked_fp = doc
                .entries
                .iter()
                .find(|e| e.id == entry_id)
                .map(|e| e.fingerprint());
            doc.revoke(entry_id, now)
        },
    )
    .await?;
    if let Some(fp) = revoked_fp {
        let account = crate::trust_store::account_key(&open.server, &open.session);
        crate::trust_store::distrust(&account, &fp)?;
        refresh_cache(&client, &open).await?;
    }
    Ok(())
}

/// Drops every account-wide recipient-list entry that is, or publishes as,
/// registry id `wire_id`.
async fn forget_from_list(wire_id: &str) -> Result<(), RecipientListError> {
    let mut list = load().await?;
    let before = list.entries.len();
    list.entries
        .retain(|k, e| k != wire_id && local_entry_as_wire(e).id != wire_id);
    if list.entries.len() != before {
        save(&list).await?;
    }
    Ok(())
}

pub async fn publish_local_identity_to_registry() -> Result<(), RecipientListError> {
    let id_path = config::identity_path()?;
    if !id_path.exists() {
        return Ok(());
    }
    let armored = crate::idfile::read_public_key_armored(&id_path)
        .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?;
    publish_wire_entry_to_registry(software_wire_entry(&armored, "Terminal")).await
}

fn wire_entry(id: String, kind: &str, display_name: &str) -> WireEntry {
    WireEntry {
        id,
        kind: kind.into(),
        display_name: display_name.into(),
        device_label: format!("rageterm@{}", hostname_or_unknown()),
        created_at: chrono::Utc::now().timestamp_millis(),
        default_encrypt: true,
        piv_pubkey: None,
        piv_serial: None,
        piv_slot: None,
        fido2_credential_id: None,
        fido2_rp_id: None,
        fido2_salt: None,
        recovery_armored_pubkey: None,
        attestation_public_key: None,
    }
}

pub fn software_wire_entry(armored_pubkey: &str, display_name: &str) -> WireEntry {
    WireEntry {
        recovery_armored_pubkey: Some(armored_pubkey.to_string()),
        ..wire_entry(
            stable_software_recipient_id(armored_pubkey),
            ragewarden_core::registry::kinds::SOFTWARE,
            display_name,
        )
    }
}

/// A P-256 slot's SPKI, which the native host signs unwrap proofs with; an
/// X25519 slot (32 bytes) cannot sign and has none.
fn piv_attestation_key(public_key: &[u8]) -> Option<String> {
    (public_key.len() == 33)
        .then(|| crate::native_proof::attestation_key(public_key))
        .flatten()
}

pub fn piv_wire_entry(public_key: &[u8], serial: u32, slot: u8, display_name: &str) -> WireEntry {
    WireEntry {
        piv_pubkey: Some(hex::encode(public_key)),
        piv_serial: Some(serial as i32),
        piv_slot: Some(slot as i32),
        attestation_public_key: piv_attestation_key(public_key),
        ..wire_entry(
            stable_piv_recipient_id(serial, slot),
            ragewarden_core::registry::kinds::YUBIKEY,
            display_name,
        )
    }
}

pub fn fido2_wire_entry(
    credential_id: &[u8],
    salt: &[u8; 32],
    rp_id: &str,
    display_name: &str,
    public_key: Option<&[u8]>,
) -> WireEntry {
    WireEntry {
        fido2_credential_id: Some(hex::encode(credential_id)),
        fido2_rp_id: Some(rp_id.to_string()),
        fido2_salt: Some(hex::encode(salt)),
        attestation_public_key: public_key.and_then(crate::native_proof::attestation_key),
        ..wire_entry(
            stable_fido2_recipient_id(rp_id, credential_id),
            ragewarden_core::registry::kinds::FIDO2,
            display_name,
        )
    }
}

pub fn recovery_wire_entry(armored_pubkey: &str, display_name: &str) -> WireEntry {
    WireEntry {
        recovery_armored_pubkey: Some(armored_pubkey.to_string()),
        ..wire_entry(
            stable_recovery_recipient_id(armored_pubkey),
            ragewarden_core::registry::kinds::RECOVERY,
            display_name,
        )
    }
}

pub fn registry_id_for_enrolled_identity(kind: &crate::identities::IdentityKind) -> Option<String> {
    use crate::identities::IdentityKind;
    match kind {
        IdentityKind::YubiKeyPiv { serial, slot, .. } => {
            Some(stable_piv_recipient_id(*serial, *slot))
        }
        IdentityKind::Fido2HmacSecret {
            credential_id_b64,
            rp_id,
            ..
        } => {
            use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
            let credential_id = B64URL.decode(credential_id_b64.as_bytes()).ok()?;
            Some(stable_fido2_recipient_id(rp_id, &credential_id))
        }
        IdentityKind::OsKeyring { armored_pubkey, .. } => {
            Some(stable_software_recipient_id(armored_pubkey.as_str()))
        }
        IdentityKind::PaperRecovery { armored_pubkey } => {
            Some(stable_recovery_recipient_id(armored_pubkey.as_str()))
        }
    }
}

fn stable_software_recipient_id(armored_pubkey: &str) -> String {
    stable_id("rageterm-software-v1", armored_pubkey.as_bytes())
}

fn stable_piv_recipient_id(serial: u32, slot: u8) -> String {
    let mut buf = Vec::with_capacity(5);
    buf.extend_from_slice(&serial.to_be_bytes());
    buf.push(slot);
    stable_id("rageterm-piv-v1", &buf)
}

fn stable_fido2_recipient_id(rp_id: &str, credential_id: &[u8]) -> String {
    let mut buf = Vec::with_capacity(rp_id.len() + 1 + credential_id.len());
    buf.extend_from_slice(rp_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(credential_id);
    stable_id("rageterm-fido2-v1", &buf)
}

fn stable_recovery_recipient_id(armored_pubkey: &str) -> String {
    stable_id("rageterm-recovery-v1", armored_pubkey.as_bytes())
}

fn stable_id(domain: &'static str, material: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(material);
    let digest = h.finalize();
    let prefix = domain.strip_prefix("rageterm-").unwrap_or(domain);
    let prefix = prefix.strip_suffix("-v1").unwrap_or(prefix);
    format!("rageterm-{prefix}-{}", hex::encode(&digest[..16]))
}

fn hostname_or_unknown() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown-host".to_string())
}

/// A locally-stored [`RecipientEntry`] rendered as a registry [`WireEntry`] so
/// that it goes through the same canonical policy as the cross-device registry
/// instead of being appended unfiltered.
///
/// The id is the *stable* registry id for the key material, not the local
/// random one, so a locally-enrolled key and its registry publication collapse
/// to a single recipient rather than being wrapped twice.
pub fn local_entry_as_wire(entry: &RecipientEntry) -> WireEntry {
    use ragewarden_core::registry::kinds;

    let mut wire = WireEntry {
        created_at: entry.created.timestamp_millis(),
        default_encrypt: entry.default_encrypt,
        ..wire_entry(entry.id.clone(), "Unmapped", &entry.label)
    };

    match &entry.recipient {
        Recipient::YubiKeyPiv {
            public_key,
            serial,
            slot,
        } => {
            wire.id = stable_piv_recipient_id(*serial, *slot);
            wire.kind = kinds::YUBIKEY.into();
            wire.piv_pubkey = Some(hex::encode(public_key));
            wire.piv_serial = Some(*serial as i32);
            wire.piv_slot = Some(*slot as i32);
        }
        Recipient::YubiKeyPivP256 {
            public_key,
            serial,
            slot,
        } => {
            wire.id = stable_piv_recipient_id(*serial, *slot);
            wire.kind = kinds::YUBIKEY.into();
            wire.piv_pubkey = Some(hex::encode(public_key));
            wire.piv_serial = Some(*serial as i32);
            wire.piv_slot = Some(*slot as i32);
            wire.attestation_public_key = piv_attestation_key(public_key);
        }
        Recipient::Fido2HmacSecret {
            credential_id,
            salt,
            rp_id,
        } => {
            wire.id = stable_fido2_recipient_id(rp_id, credential_id);
            wire.kind = kinds::FIDO2.into();
            wire.fido2_credential_id = Some(hex::encode(credential_id));
            wire.fido2_salt = Some(hex::encode(salt));
            wire.fido2_rp_id = Some(rp_id.clone());
        }
        Recipient::PasskeyPrf {
            credential_id,
            salt,
            rp_id,
            label,
        } => {
            wire.id = stable_fido2_recipient_id(rp_id, credential_id);
            wire.kind = kinds::PASSKEY_PRF.into();
            wire.display_name = label.clone();
            wire.fido2_credential_id = Some(hex::encode(credential_id));
            wire.fido2_salt = Some(hex::encode(salt));
            wire.fido2_rp_id = Some(rp_id.clone());
        }
        Recipient::SoftwarePassphrase { armored_pubkey } => {
            wire.id = stable_software_recipient_id(armored_pubkey.as_str());
            wire.kind = kinds::SOFTWARE.into();
            wire.recovery_armored_pubkey = Some(armored_pubkey.as_str().to_string());
        }
    }

    wire
}

/// A [`policy::SkippedEntry`] resolved into something a human can act on. The
/// policy only knows ids, and an id is a hash of key material -- useless in a
/// warning -- so the name is looked back up from the entry the id came out of.
#[derive(Debug, Clone)]
pub struct SkipNote {
    pub kind: String,

    pub reason: policy::SkipReason,

    /// Display name, plus the device that enrolled it when the registry says.
    pub who: String,
}

impl SkipNote {
    pub fn describe(&self) -> String {
        format!(
            "{} [{}] -- {}",
            self.who,
            self.kind,
            skip_reason_str(self.reason)
        )
    }
}

/// What a write from this machine will wrap to, plus the named holes in it.
#[derive(Debug, Clone)]
pub struct EncryptPlan {
    pub selection: policy::Selection,

    pub skips: Vec<SkipNote>,

    /// Keys on the account this machine has not approved; never wrapped to.
    pub pending: Vec<PendingKey>,

    /// Every key considered (registry and account-wide list, this machine's
    /// own winning) with the registry's revocations: what a re-wrap's lost
    /// recipients are named and excused against.
    pub doc: WireDocument,

    /// [`crate::trust_store::account_key`], when logged in.
    pub account: Option<String>,
}

/// The coverage holes and the keys waiting for approval. Call once per
/// command, like [`warn_about_skips`].
pub fn warn_about_plan(plan: &EncryptPlan) {
    warn_about_skips(&plan.skips);
    warn_about_pending(&plan.pending);
}

pub fn warn_about_pending(pending: &[PendingKey]) {
    if pending.is_empty() {
        return;
    }
    eprintln!(
        "rageterm: {} key(s) were added to this account since this machine last approved its \
         key list; they are not encrypted to. Review: rageterm recipients pending",
        pending.len()
    );
}

/// Names the recipients `lost` (descriptors from [`trust::lost_recipients`]).
pub fn describe_lost(lost: &[String], doc: &WireDocument) -> String {
    lost.iter()
        .map(|d| trust::describe_lost(d, doc))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn skip_reason_str(reason: policy::SkipReason) -> &'static str {
    match reason {
        policy::SkipReason::DefaultEncryptOff => "its owner turned it off for new writes",
        policy::SkipReason::UnknownKind => "this rageterm build does not know that kind",
        policy::SkipReason::MalformedKeyMaterial => "its key material is unusable",
        policy::SkipReason::NoLocalAuthenticator => {
            "its authenticator is not attached to this machine"
        }
    }
}

/// Print the coverage holes. Silent when there are none.
///
/// Call this once per command, from the command itself -- never from an accessor
/// that a write path might go through twice. `set` loads the encrypt set for the
/// write *and* for the prior revision it folds into history, and warning from
/// inside the accessor printed the same block back to back.
pub fn warn_about_skips(skips: &[SkipNote]) {
    let holes: Vec<&SkipNote> = skips
        .iter()
        .filter(|s| s.reason != policy::SkipReason::DefaultEncryptOff)
        .collect();
    if holes.is_empty() {
        return;
    }
    eprintln!(
        "rageterm: {} recipient(s) will NOT be able to open what this machine writes:",
        holes.len(),
    );
    for s in &holes {
        eprintln!("  {}", s.describe());
    }
    if holes
        .iter()
        .any(|s| s.reason == policy::SkipReason::NoLocalAuthenticator)
    {
        eprintln!(
            "rageterm: their holders must open the item with another recipient of theirs, or the \
             write has to be repeated from the machine that holds the authenticator."
        );
    }
}

/// The FIDO2 authenticators *this* machine can evaluate a PRF on during a wrap.
///
/// The authority is `identities.json`, which is per-device, and deliberately
/// not the recipient list: that list round-trips through the vault, so it is
/// account-wide. Deriving this from it declared every FIDO2 key *any* terminal
/// on the account had ever enrolled to be locally tappable, `policy` therefore
/// never emitted `NoLocalAuthenticator`, and every write from a second terminal
/// died at PRF derivation time because the attached device does not hold that
/// credential.
///
/// Only `Fido2HmacSecret` qualifies: it is the sole PRF-bearing variant of
/// `IdentityKind`. A WebAuthn-PRF passkey is never enrolled through rageterm
/// (it cannot evaluate one -- see `commands::build_prf_outputs_for`), so leaving
/// it unclaimed here is correct rather than an omission.
/// The registry entries whose PRF authenticator this machine holds: the
/// stable id of each enrolled FIDO2 credential, and any registry entry that
/// names one of those credentials under another id (a client that publishes
/// its own ids, as the cross-client vectors do).
fn local_prf_authenticators(
    registry: &[WireEntry],
) -> Result<policy::LocalAuthenticators, RecipientListError> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
    let enrolled = crate::identities::Identities::load()
        .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?;
    let held: Vec<(String, String)> = enrolled
        .items
        .values()
        .filter_map(|e| match &e.kind {
            crate::identities::IdentityKind::Fido2HmacSecret {
                credential_id_b64,
                rp_id,
                ..
            } => Some((
                hex::encode(B64URL.decode(credential_id_b64).ok()?),
                rp_id.clone(),
            )),
            _ => None,
        })
        .collect();
    let stable = enrolled.items.values().filter_map(|e| {
        matches!(
            e.kind,
            crate::identities::IdentityKind::Fido2HmacSecret { .. }
        )
        .then(|| registry_id_for_enrolled_identity(&e.kind))
        .flatten()
    });
    let named = registry.iter().filter_map(|w| {
        let cred = w.fido2_credential_id.as_deref()?.to_lowercase();
        let rp = w.fido2_rp_id.as_deref()?;
        held.iter()
            .any(|(c, r)| *c == cred && r == rp)
            .then(|| w.id.clone())
    });
    Ok(policy::LocalAuthenticators::from_ids(stable.chain(named)))
}

fn describe_skips(
    skipped: &[policy::SkippedEntry],
    registry: &[WireEntry],
    local: &[WireEntry],
) -> Vec<SkipNote> {
    skipped
        .iter()
        .map(|s| {
            let who = registry
                .iter()
                .find(|w| w.id == s.id)
                .map(|w| format!("{} ({})", w.display_name, w.device_label))
                .or_else(|| {
                    local
                        .iter()
                        .find(|w| w.id == s.id)
                        .map(|w| w.display_name.clone())
                })
                .unwrap_or_else(|| s.id.clone());
            SkipNote {
                kind: s.kind.clone(),
                reason: s.reason,
                who,
            }
        })
        .collect()
}

/// Runs the one canonical policy (`ragewarden_core::policy`) that ragedroid and
/// ragemanifest also run, over the keys this machine trusts
/// (`ragewarden_core::trust`). Reads the registry fresh from the server: a
/// write never wraps to a copy older than the server's.
///
/// Returns the skips and pending keys as well, so callers can warn.
pub async fn load_encrypt_plan() -> Result<EncryptPlan, RecipientListError> {
    validate_encrypt_plan(select_plan(true).await?)
}

/// Like [`load_encrypt_plan`], reusing a freshly fetched `vault` instead of
/// issuing a second `/api/sync` round trip.
pub fn load_encrypt_plan_from_vault(
    open: &crate::session::OpenSession,
    vault: &Vault,
) -> Result<EncryptPlan, RecipientListError> {
    let local = extract_from_vault(&open.session, vault)?.unwrap_or_default();
    let doc = ragewarden_core::registry::extract_document(&open.session, vault)?
        .unwrap_or_default();
    let account = crate::trust_store::account_key(&open.server, &open.session);
    let plan = select_plan_from_inputs(local, doc, Some(account))?;
    validate_encrypt_plan(plan)
}

fn validate_encrypt_plan(plan: EncryptPlan) -> Result<EncryptPlan, RecipientListError> {
    if plan.selection.recipients.is_empty() {
        return Err(RecipientListError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "no recipient is enabled for new writes -- run `rageterm \
             enroll-software-identity` or enroll a device",
        )));
    }
    if !any_readable_on_this_machine(&plan.selection.recipients)? {
        return Err(RecipientListError::Io(io::Error::other(
            "none of the recipients enabled for new writes can be opened on this machine \
             (is this terminal's key turned off for new writes in the registry?); refusing \
             to write an item this terminal could not read back",
        )));
    }
    Ok(plan)
}

/// This machine's own keys as registry entries, from per-device state only --
/// `identities.json` and `identity.age`. Never from the account-wide
/// recipient list: that is a vault item anyone with the master password can
/// edit, so it is reviewed like the registry.
pub fn own_entries() -> Result<Vec<WireEntry>, RecipientListError> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};

    use crate::identities::{Identities, IdentityKind, fido_public_key};
    let mocks = crate::hw::mock_enabled();
    let ids =
        Identities::load().map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?;
    let mut out = Vec::new();
    for e in ids.items.values() {
        match &e.kind {
            IdentityKind::YubiKeyPiv {
                public_key_hex,
                serial,
                slot,
                mock,
            } => {
                if *mock && !mocks {
                    continue;
                }
                if let Ok(pk) = hex::decode(public_key_hex) {
                    out.push(piv_wire_entry(&pk, *serial, *slot, &e.label));
                }
            }
            IdentityKind::Fido2HmacSecret {
                credential_id_b64,
                salt_hex,
                rp_id,
                mock,
                public_key_hex,
                ..
            } => {
                if *mock && !mocks {
                    continue;
                }
                let (Ok(cred), Some(salt)) = (
                    B64URL.decode(credential_id_b64),
                    hex::decode(salt_hex)
                        .ok()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok()),
                ) else {
                    continue;
                };
                let pk = fido_public_key(public_key_hex);
                out.push(fido2_wire_entry(
                    &cred,
                    &salt,
                    rp_id,
                    &e.label,
                    pk.as_ref().map(|k| &k[..]),
                ));
            }
            IdentityKind::OsKeyring { armored_pubkey, .. } => {
                out.push(software_wire_entry(armored_pubkey.as_str(), &e.label));
            }
            IdentityKind::PaperRecovery { armored_pubkey } => {
                out.push(recovery_wire_entry(armored_pubkey.as_str(), &e.label));
            }
        }
    }
    let id_path = config::identity_path()?;
    if id_path.exists() {
        let own = crate::idfile::read_public_key_armored(&id_path)
            .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?;
        let w = software_wire_entry(&own, "Terminal");
        if !out.iter().any(|e| e.id == w.id) {
            out.push(w);
        }
    }
    Ok(out)
}

/// The registry and account-wide recipient list merged, this machine's own
/// keys winning, with the registry's `default_encrypt` applied.
pub fn considered_entries(
    registry: &[WireEntry],
    local: &[WireEntry],
    own: &[WireEntry],
) -> Vec<WireEntry> {
    let mut mine: Vec<WireEntry> = local.to_vec();
    for o in own {
        match mine.iter_mut().find(|m| m.id == o.id) {
            Some(slot) => {
                let default_encrypt = slot.default_encrypt;
                *slot = WireEntry {
                    default_encrypt,
                    ..o.clone()
                };
            }
            None => mine.push(o.clone()),
        }
    }
    for e in &mut mine {
        if let Some(r) = registry.iter().find(|r| r.id == e.id) {
            e.default_encrypt = r.default_encrypt;
        }
    }
    policy::merge_entries(registry, &mine)
}

/// The recipients a write from this machine goes to by the shared policy,
/// from the keys it trusts: its own, the ones it saw when it first read this
/// account, and the ones approved with `rageterm recipients approve`.
/// `fresh` reads the vault from the server (every write); otherwise the
/// cached copy serves (display). [`load_encrypt_plan`] adds the guards that
/// refuse an unusable plan.
pub async fn select_plan(fresh: bool) -> Result<EncryptPlan, RecipientListError> {
    let open = crate::session::load()
        .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?;
    let (local, registry_doc, account) = if let Some(open) = open {
        let cached = if fresh { None } else { vault_cache::load()? };
        let vault = match cached {
            Some(v) => v,
            None => {
                let client =
                    ReqwestClient::new().map_err(|e| RecipientListError::Http(e.to_string()))?;
                let v = fetch_vault(&client, &open.server, &open.session).await?;
                vault_cache::save(&v)?;
                v
            }
        };
        let local = extract_from_vault(&open.session, &vault)?.unwrap_or_default();
        let doc = ragewarden_core::registry::extract_document(&open.session, &vault)?
            .unwrap_or_default();
        (
            local,
            doc,
            Some(crate::trust_store::account_key(&open.server, &open.session)),
        )
    } else {
        (load_local()?, WireDocument::default(), None)
    };

    select_plan_from_inputs(local, registry_doc, account)
}

fn select_plan_from_inputs(
    local: RecipientList,
    registry_doc: WireDocument,
    account: Option<String>,
) -> Result<EncryptPlan, RecipientListError> {
    let id_path = config::identity_path()?;
    let own_software = if id_path.exists() {
        Some(
            crate::idfile::read_public_key_armored(&id_path)
                .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?,
        )
    } else {
        None
    };
    let paper = paper_recovery_pubkeys()?;
    let registry_entries = registry_doc.live_entries();
    let local_entries = policy_inputs(
        local.iter_chronological(),
        own_software.as_deref(),
        &paper,
        &registry_entries,
        crate::hw::mock_enabled(),
    );
    let own = own_entries()?;
    let doc = WireDocument {
        entries: considered_entries(&registry_entries, &local_entries, &own),
        revoked: registry_doc.revoked.clone(),
        ..WireDocument::default()
    };

    // Logged out there is no account to be attacked through: the local list
    // is this machine's own file, so all of it counts as trusted.
    let review = match &account {
        Some(acct) => {
            let state = crate::trust_store::load(acct)?;
            let r = trust::review(&doc, &own, &state);
            crate::trust_store::save(acct, &r.state)?;
            r
        }
        None => trust::Review {
            trusted: doc.live_entries(),
            ..trust::Review::default()
        },
    };

    let local_auth = local_prf_authenticators(&doc.entries)?;
    let selection = policy::select_encrypt_recipients(&review.trusted, &local_auth);

    let skips = describe_skips(&selection.skipped, &registry_entries, &local_entries);
    Ok(EncryptPlan {
        selection,
        skips,
        pending: review.pending,
        doc,
        account,
    })
}

/// Trusts the pending key named by `which` (its registry id, or at least 8
/// leading hex digits of its fingerprint). Returns it.
pub async fn approve(which: &str) -> Result<PendingKey, RecipientListError> {
    let plan = select_plan(true).await?;
    let account = plan.account.clone().ok_or_else(|| {
        RecipientListError::Io(io::Error::other("not logged in: nothing to approve"))
    })?;
    let key = find_pending(&plan.pending, which)?;
    crate::trust_store::trust(&account, &key.fingerprint)?;
    Ok(key)
}

/// Revokes the pending key `which` from the registry and drops it from the
/// account-wide recipient list ("not mine"). Returns it.
pub async fn reject(which: &str) -> Result<PendingKey, RecipientListError> {
    let plan = select_plan(true).await?;
    let key = find_pending(&plan.pending, which)?;
    unpublish_from_registry(&key.id).await?;
    forget_from_list(&key.id).await?;
    if let Some(account) = &plan.account {
        crate::trust_store::distrust(account, &key.fingerprint)?;
    }
    Ok(key)
}

/// The one pending key `which` names: an exact id, or a fingerprint prefix of
/// at least 8 hex digits (spaces ignored, as `short_fingerprint` prints it).
pub fn find_pending(pending: &[PendingKey], which: &str) -> Result<PendingKey, RecipientListError> {
    let want: String = which.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
    let hits: Vec<&PendingKey> = pending
        .iter()
        .filter(|p| {
            p.id == which || (want.len() >= 8 && p.fingerprint.starts_with(&want))
        })
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(RecipientListError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no pending key `{which}`; `rageterm recipients pending` lists them"),
        ))),
        _ => Err(RecipientListError::Io(io::Error::other(format!(
            "`{which}` matches {} pending keys; give more of the fingerprint",
            hits.len()
        )))),
    }
}

/// The armored public keys of this machine's enrolled paper recovery identities.
fn paper_recovery_pubkeys() -> Result<Vec<String>, RecipientListError> {
    let ids = crate::identities::Identities::load()
        .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?;
    Ok(ids
        .items
        .values()
        .filter_map(|e| match &e.kind {
            crate::identities::IdentityKind::PaperRecovery { armored_pubkey } => {
                Some(armored_pubkey.as_str().to_string())
            }
            _ => None,
        })
        .collect())
}

/// This machine's recipients as policy entries: the account-wide local list
/// plus this terminal's own `identity.age`, with the registry's
/// `default_encrypt` overriding the local copy, paper recovery entries keyed as
/// RECOVERY so they collapse with their registry publication, and stand-in
/// enrollments only where stand-ins work. Nothing is added after the policy.
pub fn policy_inputs<'a>(
    local: impl Iterator<Item = &'a RecipientEntry>,
    own_software: Option<&str>,
    paper_pubkeys: &[String],
    registry: &[WireEntry],
    mocks_usable: bool,
) -> Vec<WireEntry> {
    let mut out: Vec<WireEntry> = local
        .filter(|e| !e.mock || mocks_usable)
        .map(|e| match &e.recipient {
            Recipient::SoftwarePassphrase { armored_pubkey }
                if paper_pubkeys.iter().any(|p| p == armored_pubkey.as_str()) =>
            {
                WireEntry {
                    default_encrypt: e.default_encrypt,
                    created_at: e.created.timestamp_millis(),
                    ..recovery_wire_entry(armored_pubkey.as_str(), &e.label)
                }
            }
            _ => local_entry_as_wire(e),
        })
        .collect();
    if let Some(own) = own_software {
        let w = software_wire_entry(own, "Terminal");
        if !out.iter().any(|e| e.id == w.id) {
            out.push(w);
        }
    }
    for e in &mut out {
        if let Some(r) = registry.iter().find(|r| r.id == e.id) {
            e.default_encrypt = r.default_encrypt;
        }
    }
    out
}

/// Whether this machine still holds the private half of at least one of `set`.
///
/// The authority is per-device -- `identities.json` plus `identity.age` -- and
/// deliberately not the recipient list, which round-trips through the vault and
/// is therefore account-wide. Answering from that list is how
/// `rotate --to <another device's id>` re-wrapped an item to a key this terminal
/// cannot open and then reported success; the old wrap is gone by then.
///
/// `PaperRecovery` does not count: the registry keeps its public half, but the
/// private half is 24 words on paper, not on this disk. Neither does a
/// `mock: true` enrollment in a build with no stand-ins compiled in, where it
/// cannot decrypt at all.
pub fn any_readable_on_this_machine(set: &[Recipient]) -> Result<bool, RecipientListError> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};

    use crate::identities::IdentityKind;

    let enrolled = crate::identities::Identities::load()
        .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?;
    let mocks_usable = crate::hw::mock_enabled();

    let id_path = config::identity_path()?;
    let own_software: Option<String> = if id_path.exists() {
        Some(
            crate::idfile::read_public_key_armored(&id_path)
                .map_err(|e| RecipientListError::Io(io::Error::other(e.to_string())))?,
        )
    } else {
        None
    };

    Ok(set.iter().any(|r| match r {
        Recipient::YubiKeyPiv { .. } | Recipient::YubiKeyPivP256 { .. } => {
            let want = match r {
                Recipient::YubiKeyPiv { public_key, .. } => hex::encode(public_key),
                Recipient::YubiKeyPivP256 { public_key, .. } => hex::encode(public_key),
                _ => unreachable!("matched above"),
            };
            enrolled.items.values().any(|e| match &e.kind {
                IdentityKind::YubiKeyPiv {
                    public_key_hex,
                    mock,
                    ..
                } => (!*mock || mocks_usable) && public_key_hex.eq_ignore_ascii_case(&want),
                _ => false,
            })
        }
        Recipient::Fido2HmacSecret { credential_id, .. } => {
            enrolled.items.values().any(|e| match &e.kind {
                IdentityKind::Fido2HmacSecret {
                    credential_id_b64,
                    mock,
                    ..
                } => {
                    (!*mock || mocks_usable)
                        && B64URL
                            .decode(credential_id_b64)
                            .map(|got| got == *credential_id)
                            .unwrap_or(false)
                }
                _ => false,
            })
        }
        Recipient::SoftwarePassphrase { armored_pubkey } => {
            own_software.as_deref() == Some(armored_pubkey.as_str())
                || enrolled.items.values().any(|e| match &e.kind {
                    IdentityKind::OsKeyring {
                        armored_pubkey: keyring_pub,
                        ..
                    } => keyring_pub.as_str() == armored_pubkey.as_str(),
                    _ => false,
                })
        }
        Recipient::PasskeyPrf { .. } => false,
    }))
}

pub async fn remove(id: &str) -> Result<Option<RecipientEntry>, RecipientListError> {
    if let Some((open, _client, vault)) = open_with_fresh_vault().await? {
        let mut list = extract_from_vault(&open.session, &vault)?.unwrap_or_default();
        let removed = list.entries.remove(id);
        if removed.is_some() {
            save(&list).await?;
        }
        Ok(removed)
    } else {
        let mut list = load_local()?;
        let removed = list.entries.remove(id);
        if removed.is_some() {
            save_local(&list)?;
        }
        Ok(removed)
    }
}

fn build_recipients_cipher(
    session: &Session,
    serialized: &str,
) -> Result<sync::CipherIn, RecipientListError> {
    Ok(sync::build_meta_cipher(session, RECIPIENT_LIST_NAME, serialized)?)
}

fn find_recipient_cipher<'a>(session: &Session, vault: &'a Vault) -> Option<&'a Cipher> {
    vault.ciphers.iter().find(|c| {
        sync::cipher_name(session, c)
            .map(|n| n == RECIPIENT_LIST_NAME)
            .unwrap_or(false)
    })
}

pub(crate) fn extract_from_vault(
    session: &Session,
    vault: &Vault,
) -> Result<Option<RecipientList>, RecipientListError> {
    let Some(cipher) = find_recipient_cipher(session, vault) else {
        return Ok(None);
    };
    let Some(plaintext) = sync::extract_meta_payload(session, cipher)? else {
        return Ok(None);
    };
    let list: RecipientList = serde_json::from_str(&plaintext)?;
    Ok(Some(list))
}

fn load_local() -> Result<RecipientList, RecipientListError> {
    let path = config::config_dir()?.join("recipients.json");
    match fs::read(&path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RecipientList::default()),
        Err(e) => Err(e.into()),
    }
}

fn save_local(list: &RecipientList) -> Result<(), RecipientListError> {
    let path = config::config_dir()?.join("recipients.json");
    config::ensure_config_dir()?;
    let bytes = serde_json::to_vec_pretty(list)?;
    config::write_private(&path, &bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_for(recipient: Recipient) -> RecipientEntry {
        RecipientEntry {
            id: "local-random-id".into(),
            label: "l".into(),
            created: Utc::now(),
            last_used: None,
            recipient,
            default_encrypt: true,
            mock: false,
        }
    }

    fn software(pubkey: &str) -> Recipient {
        Recipient::SoftwarePassphrase {
            armored_pubkey: ragewarden_core::ArmoredAgeRecipient::from_trusted(pubkey.into()),
        }
    }

    fn pq_pubkey(seed: u8) -> String {
        ragewarden_core::HybridPqIdentity::from_seed([seed; 32])
            .armored_pubkey()
            .into_inner()
    }

    #[test]
    fn this_terminals_key_goes_through_the_policy_and_respects_default_encrypt_off() {
        let own = pq_pubkey(1);
        let mut reg = software_wire_entry(&own, "Terminal");
        reg.default_encrypt = false;
        let inputs = policy_inputs(std::iter::empty(), Some(&own), &[], &[reg.clone()], false);
        assert_eq!(inputs.len(), 1);
        assert!(!inputs[0].default_encrypt);
        let sel = policy::select_for_encrypt(&[reg], &inputs, &Default::default());
        assert!(!sel.recipients.contains(&software(&own)));
        let alone = policy_inputs(std::iter::empty(), Some(&own), &[], &[], false);
        let sel = policy::select_for_encrypt(&[], &alone, &Default::default());
        assert_eq!(
            sel.recipients
                .iter()
                .filter(|r| **r == software(&own))
                .count(),
            1
        );
    }

    #[test]
    fn a_p256_slot_publishes_its_spki_as_the_attestation_key_and_x25519_does_not() {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        use p256::pkcs8::DecodePublicKey;
        let secret = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let compressed: [u8; 33] = {
            use p256::elliptic_curve::sec1::ToSec1Point;
            secret
                .public_key()
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .unwrap()
        };
        let wire = piv_wire_entry(&compressed, 7, 0x83, "p256");
        let der = B64
            .decode(wire.attestation_public_key.as_deref().unwrap())
            .unwrap();
        assert_eq!(
            p256::PublicKey::from_public_key_der(&der).unwrap(),
            secret.public_key()
        );
        let local = local_entry_as_wire(&entry_for(Recipient::YubiKeyPivP256 {
            public_key: compressed.to_vec(),
            serial: 7,
            slot: 0x83,
        }));
        assert_eq!(local.attestation_public_key, wire.attestation_public_key);
        assert_eq!(
            piv_wire_entry(&[5u8; 32], 7, 0x82, "x").attestation_public_key,
            None
        );
    }

    #[test]
    fn the_registry_default_encrypt_wins_over_the_local_copy() {
        let fido = Recipient::Fido2HmacSecret {
            credential_id: b"cred".to_vec(),
            salt: [7u8; 32],
            rp_id: "ragewarden".into(),
        };
        let local = entry_for(fido.clone());
        let mut reg = local_entry_as_wire(&local);
        reg.default_encrypt = false;
        let inputs = policy_inputs([&local].into_iter(), None, &[], &[reg], false);
        assert!(!inputs[0].default_encrypt);
    }

    #[test]
    fn a_paper_recovery_entry_collapses_with_its_registry_publication() {
        let local = entry_for(software("age1paper"));
        let inputs = policy_inputs(
            [&local].into_iter(),
            None,
            &["age1paper".to_string()],
            &[],
            false,
        );
        assert_eq!(inputs[0].id, recovery_wire_entry("age1paper", "x").id);
    }

    #[test]
    fn a_stand_in_enrollment_is_not_wrapped_to_where_stand_ins_do_not_work() {
        let mut local = entry_for(software("age1mock"));
        local.mock = true;
        assert!(policy_inputs([&local].into_iter(), None, &[], &[], false).is_empty());
        assert_eq!(
            policy_inputs([&local].into_iter(), None, &[], &[], true).len(),
            1
        );
    }

    /// The local list used to be appended to the encrypt set unfiltered while
    /// registry entries went through a different filter. Both now go through
    /// `ragewarden_core::policy`, which requires local entries to be expressible
    /// as registry entries.
    #[test]
    fn local_entries_map_onto_registry_kinds() {
        use ragewarden_core::registry::kinds;

        let sw_pk = pq_pubkey(2);
        let cases = [
            (
                Recipient::SoftwarePassphrase {
                    armored_pubkey: ragewarden_core::ArmoredAgeRecipient::from_trusted(sw_pk),
                },
                kinds::SOFTWARE,
            ),
            (
                Recipient::YubiKeyPiv {
                    public_key: [1u8; 32],
                    serial: 7,
                    slot: 0x95,
                },
                kinds::YUBIKEY,
            ),
            (
                Recipient::Fido2HmacSecret {
                    credential_id: vec![1, 2, 3],
                    salt: [0u8; 32],
                    rp_id: "ragewarden".into(),
                },
                kinds::FIDO2,
            ),
            (
                Recipient::PasskeyPrf {
                    credential_id: vec![1, 2, 3],
                    salt: [0u8; 32],
                    rp_id: "ragewarden".into(),
                    label: "p".into(),
                },
                kinds::PASSKEY_PRF,
            ),
        ];

        for (recipient, expected_kind) in cases {
            let wire = local_entry_as_wire(&entry_for(recipient.clone()));
            assert_eq!(wire.kind, expected_kind, "for {recipient:?}");
            assert_eq!(
                wire.to_recipient_if_active(),
                Some(recipient.clone()),
                "wire round trip lost {recipient:?}",
            );
        }
    }

    /// A locally-enrolled FIDO2 key is reachable from this machine, so the
    /// policy keeps it; the identical entry arriving only from the registry
    /// (some other device's passkey) is dropped with a named reason rather than
    /// silently.
    #[test]
    fn local_fido2_is_wrappable_but_a_foreign_one_is_reported() {
        let local = local_entry_as_wire(&entry_for(Recipient::Fido2HmacSecret {
            credential_id: vec![9, 9, 9],
            salt: [3u8; 32],
            rp_id: "ragewarden".into(),
        }));

        let held = policy::LocalAuthenticators::from_ids([local.id.clone()]);
        let with_key = policy::select_for_encrypt(&[], std::slice::from_ref(&local), &held);
        assert_eq!(with_key.recipients.len(), 1);
        assert!(with_key.skipped.is_empty());

        let without =
            policy::select_for_encrypt(&[local], &[], &policy::LocalAuthenticators::none());
        assert!(without.recipients.is_empty());
        assert_eq!(
            without.skipped.first().map(|s| s.reason),
            Some(policy::SkipReason::NoLocalAuthenticator),
        );
    }

    /// The local copy of a key and its registry publication used to be wrapped
    /// twice because the local list keyed on a random id.
    #[test]
    fn local_entry_id_matches_the_registry_publication_id() {
        let piv = entry_for(Recipient::YubiKeyPiv {
            public_key: [5u8; 32],
            serial: 4242,
            slot: 0x95,
        });
        assert_eq!(
            local_entry_as_wire(&piv).id,
            piv_wire_entry(&[5u8; 32], 4242, 0x95, "x").id,
        );

        let sw = entry_for(Recipient::SoftwarePassphrase {
            armored_pubkey: ragewarden_core::ArmoredAgeRecipient::from_trusted("age1abc".into()),
        });
        assert_eq!(
            local_entry_as_wire(&sw).id,
            software_wire_entry("age1abc", "x").id,
        );
    }

    #[test]
    fn stable_ids_are_deterministic_and_kind_specific() {
        let s1 = stable_software_recipient_id("age1abc");
        let s2 = stable_software_recipient_id("age1abc");
        assert_eq!(s1, s2);
        assert_ne!(s1, stable_software_recipient_id("age1def"));

        let p1 = stable_piv_recipient_id(0x12345678, 0x95);
        let p2 = stable_piv_recipient_id(0x12345678, 0x95);
        assert_eq!(p1, p2);
        assert_ne!(p1, stable_piv_recipient_id(0x12345678, 0x82));

        let f1 = stable_fido2_recipient_id("ragewarden", b"cred-1");
        let f2 = stable_fido2_recipient_id("ragewarden", b"cred-1");
        assert_eq!(f1, f2);
        assert_ne!(f1, stable_fido2_recipient_id("ragewarden", b"cred-2"));

        assert_ne!(
            stable_software_recipient_id("age1abc"),
            stable_recovery_recipient_id("age1abc"),
        );
    }

    #[test]
    fn wire_entries_have_correct_kinds_and_payloads() {
        use ragewarden_core::registry::kinds;

        let sw = software_wire_entry("age1xx", "Terminal");
        assert_eq!(sw.kind, kinds::SOFTWARE);
        assert_eq!(sw.recovery_armored_pubkey.as_deref(), Some("age1xx"));

        let piv = piv_wire_entry(&[7u8; 32], 0xdead_beef, 0x95, "yk-95");
        assert_eq!(piv.kind, kinds::YUBIKEY);
        assert_eq!(piv.piv_serial, Some(0xdead_beef_u32 as i32));
        assert_eq!(piv.piv_slot, Some(0x95));
        assert_eq!(
            piv.piv_pubkey.as_deref(),
            Some(hex::encode([7u8; 32]).as_str())
        );

        let fido = fido2_wire_entry(b"cred", &[1u8; 32], "ragewarden", "fido", None);
        assert_eq!(fido.kind, kinds::FIDO2);
        assert_eq!(
            fido.fido2_credential_id.as_deref(),
            Some(hex::encode(b"cred").as_str())
        );
        assert_eq!(fido.fido2_rp_id.as_deref(), Some("ragewarden"));

        let rec = recovery_wire_entry("age1rec", "paper");
        assert_eq!(rec.kind, kinds::RECOVERY);
        assert_eq!(rec.recovery_armored_pubkey.as_deref(), Some("age1rec"));
    }

    #[test]
    fn registry_id_for_enrolled_identity_matches_publish_path() {
        use crate::identities::IdentityKind;

        let piv_kind = IdentityKind::YubiKeyPiv {
            public_key_hex: hex::encode([3u8; 32]),
            serial: 1234,
            slot: 0x95,
            mock: false,
        };
        let publish_id = piv_wire_entry(&[3u8; 32], 1234, 0x95, "x").id;
        assert_eq!(
            registry_id_for_enrolled_identity(&piv_kind),
            Some(publish_id),
        );

        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
        let fido_kind = IdentityKind::Fido2HmacSecret {
            credential_id_b64: B64URL.encode(b"abc"),
            salt_hex: hex::encode([0u8; 32]),
            rp_id: "ragewarden".into(),
            mock: false,
            uv: None,
            public_key_hex: None,
        };
        let publish_id = fido2_wire_entry(b"abc", &[0u8; 32], "ragewarden", "x", None).id;
        assert_eq!(
            registry_id_for_enrolled_identity(&fido_kind),
            Some(publish_id),
        );

        let kr_kind = IdentityKind::OsKeyring {
            public_key_hex: hex::encode([0u8; 32]),
            armored_pubkey: ragewarden_core::ArmoredAgeRecipient::from_trusted("age1k".into()),
            keyring_service: "s".into(),
            keyring_user: "u".into(),
        };
        assert_eq!(
            registry_id_for_enrolled_identity(&kr_kind),
            Some(software_wire_entry("age1k", "x").id),
        );

        let rec_kind = IdentityKind::PaperRecovery {
            armored_pubkey: ragewarden_core::ArmoredAgeRecipient::from_trusted("age1r".into()),
        };
        assert_eq!(
            registry_id_for_enrolled_identity(&rec_kind),
            Some(recovery_wire_entry("age1r", "x").id),
        );
    }

    /// Machine B. The recipient list lives in the vault, so it also carries the
    /// FIDO2 key machine A enrolled; `identities.json` does not. Claiming A's
    /// key as locally tappable is what made every `set`/`rotate` from a second
    /// terminal die at PRF derivation with no policy skip to explain it.
    #[test]
    fn local_authenticators_come_from_this_machines_enrollments_only() {
        use crate::identities::{EnrolledIdentity, Identities, IdentityKind};
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};

        let _env = crate::tests_lock::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::TempDir::new().expect("tempdir");
        let prev = std::env::var_os("RAGEWARDEN_CONFIG_DIR");
        crate::tests_lock::set_var("RAGEWARDEN_CONFIG_DIR", dir.path());

        let mut ids = Identities::default();
        ids.insert(EnrolledIdentity {
            id: "ours".into(),
            kind: IdentityKind::Fido2HmacSecret {
                credential_id_b64: B64URL.encode(b"ours"),
                salt_hex: hex::encode([1u8; 32]),
                rp_id: "ragewarden".into(),
                mock: false,
                uv: None,
                public_key_hex: None,
            },
            label: "our key".into(),
            created: Utc::now(),
            last_used: None,
        });
        ids.insert(EnrolledIdentity {
            id: "piv".into(),
            kind: IdentityKind::YubiKeyPiv {
                public_key_hex: hex::encode([8u8; 32]),
                serial: 11,
                slot: 0x95,
                mock: false,
            },
            label: "card".into(),
            created: Utc::now(),
            last_used: None,
        });
        let saved = ids.save();
        let auth = local_prf_authenticators(&[]);

        match prev {
            Some(p) => crate::tests_lock::set_var("RAGEWARDEN_CONFIG_DIR", p),
            None => crate::tests_lock::remove_var("RAGEWARDEN_CONFIG_DIR"),
        }

        saved.expect("save identities");
        let auth = auth.expect("local authenticators");
        assert_eq!(
            auth.prf_entry_ids,
            vec![stable_fido2_recipient_id("ragewarden", b"ours")],
        );

        let ours = local_entry_as_wire(&entry_for(Recipient::Fido2HmacSecret {
            credential_id: b"ours".to_vec(),
            salt: [1u8; 32],
            rp_id: "ragewarden".into(),
        }));
        let theirs = local_entry_as_wire(&entry_for(Recipient::Fido2HmacSecret {
            credential_id: b"theirs".to_vec(),
            salt: [2u8; 32],
            rp_id: "ragewarden".into(),
        }));
        let sel = policy::select_for_encrypt(&[], &[ours, theirs.clone()], &auth);
        assert_eq!(sel.recipients.len(), 1, "{sel:?}");
        assert_eq!(
            sel.skipped
                .iter()
                .map(|s| (s.id.as_str(), s.reason))
                .collect::<Vec<_>>(),
            vec![(theirs.id.as_str(), policy::SkipReason::NoLocalAuthenticator)],
        );

        let notes = describe_skips(&sel.skipped, &[], &[theirs]);
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].describe().contains("not attached to this machine"),
            "{}",
            notes[0].describe(),
        );
    }

    #[test]
    fn round_trip_serialize_recipient_list() {
        let mut list = RecipientList::default();
        list.entries.insert(
            "abc".into(),
            RecipientEntry {
                id: "abc".into(),
                label: "test".into(),
                created: Utc::now(),
                last_used: None,
                recipient: Recipient::SoftwarePassphrase {
                    armored_pubkey: ragewarden_core::ArmoredAgeRecipient::from_trusted(
                        "age1xx".into(),
                    ),
                },
                default_encrypt: true,
                mock: false,
            },
        );
        let serialized = serde_json::to_string(&list).unwrap();
        let parsed: RecipientList = serde_json::from_str(&serialized).unwrap();
        assert_eq!(parsed.entries.len(), 1);
    }
}

#[cfg(test)]
mod vector_tests {
    //! rageterm's own route into the recipient policy -- the registry in a
    //! synced vault, this machine's state on disk, `select_plan` -- against the
    //! vectors core pins in core/tests/vectors/recipient_policy_v1.json, which
    //! ragedroid's JNI and Kotlin and the browser's recipient_select also read.

    use super::*;
    use crate::identities::{EnrolledIdentity, Identities, IdentityKind};
    use ragewarden_core::registry::MARKER_NAME;
    use ragewarden_core::sync::{KdfParams, Server, Session, build_meta_cipher};
    use serde_json::Value;

    const VECTORS: &str = include_str!("../../core/tests/vectors/recipient_policy_v1.json");

    fn session() -> Session {
        Session {
            access_token: ragewarden_core::BearerToken::from_trusted("t".into()),
            refresh_token: ragewarden_core::RefreshToken::from_trusted("r".into()),
            user_id: "u".into(),
            email: "a@example.com".into(),
            user_enc_key: vec![0x11; 32].into(),
            user_mac_key: vec![0x22; 32].into(),
            kdf: KdfParams::default(),
            device_id: "d".into(),
        }
    }

    /// The synced vault: the registry, and this account's (empty) local
    /// recipient list.
    fn vault_with_registry(session: &Session, registry: &Value) -> Vault {
        let meta = |name: &str, payload: &str, id: &str| {
            let body = build_meta_cipher(session, name, payload).unwrap();
            let mut cipher: Cipher =
                serde_json::from_value(serde_json::to_value(&body).unwrap()).unwrap();
            cipher.id = Some(id.into());
            cipher
        };
        let empty = serde_json::to_string(&RecipientList::default()).unwrap();
        Vault {
            ciphers: vec![
                meta(MARKER_NAME, &registry.to_string(), "registry"),
                meta(RECIPIENT_LIST_NAME, &empty, "recipients"),
            ],
            ..Vault::default()
        }
    }

    /// Run `select_plan` in a fresh config dir holding a session, the vault with
    /// `registry_key`'s registry, and (`hold`) the FIDO2 credential of the
    /// registry entry with that id.
    fn plan(registry_key: &str, hold: Option<&str>) -> Value {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
        let vectors: Value = serde_json::from_str(VECTORS).unwrap();
        let _env = crate::tests_lock::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let prev = std::env::var_os("RAGEWARDEN_CONFIG_DIR");
        crate::tests_lock::set_var("RAGEWARDEN_CONFIG_DIR", dir.path());

        let s = session();
        crate::session::save(&Server::self_hosted("https://vault.test"), &s).unwrap();
        vault_cache::save(&vault_with_registry(&s, &vectors[registry_key])).unwrap();
        if let Some(id) = hold {
            let entry = vectors[registry_key]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["id"] == id)
                .unwrap();
            let credential = hex::decode(entry["fido2CredentialId"].as_str().unwrap()).unwrap();
            let mut ids = Identities::default();
            ids.insert(EnrolledIdentity {
                id: "held".into(),
                kind: IdentityKind::Fido2HmacSecret {
                    credential_id_b64: B64URL.encode(credential),
                    salt_hex: entry["fido2Salt"].as_str().unwrap().into(),
                    rp_id: entry["fido2RpId"].as_str().unwrap().into(),
                    mock: false,
                    uv: None,
                    public_key_hex: None,
                },
                label: "held key".into(),
                created: Utc::now(),
                last_used: None,
            });
            ids.save().unwrap();
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let plan = rt.block_on(select_plan(false));

        match prev {
            Some(p) => crate::tests_lock::set_var("RAGEWARDEN_CONFIG_DIR", p),
            None => crate::tests_lock::remove_var("RAGEWARDEN_CONFIG_DIR"),
        }
        serde_json::to_value(plan.unwrap().selection).unwrap()
    }

    fn expected(key: &str) -> Value {
        serde_json::from_str::<Value>(VECTORS).unwrap()[key].clone()
    }

    #[test]
    fn no_local_authenticator() {
        assert_eq!(plan("registry", None), expected("no_local_authenticator"));
    }

    #[test]
    fn holding_the_fido2_key() {
        assert_eq!(plan("registry", Some("e-fido2")), expected("holds_fido2"));
    }

    #[test]
    fn browser_passkey_registry_without_the_passkey() {
        assert_eq!(
            plan("browser_passkey_registry", None),
            expected("browser_passkey_no_local_authenticator")
        );
    }
}

#[cfg(test)]
mod trust_tests {
    use ragewarden_core::registry::kinds;
    use ragewarden_core::trust::{self, TrustedKeys};

    use super::*;

    fn sw(armored: &str, name: &str) -> WireEntry {
        software_wire_entry(armored, name)
    }

    #[test]
    fn a_key_slipped_into_the_account_wide_list_or_registry_is_pending() {
        let pq = |seed: u8| {
            ragewarden_core::HybridPqIdentity::from_seed([seed; 32])
                .armored_pubkey()
                .into_inner()
        };
        let mine = sw(&pq(10), "Terminal");
        let phone = WireEntry {
            kind: kinds::DEVICE_PQ.into(),
            ..sw(&pq(11), "Pixel")
        };
        let first = WireDocument {
            entries: considered_entries(std::slice::from_ref(&phone), &[], std::slice::from_ref(&mine)),
            ..WireDocument::default()
        };
        let state = trust::review(&first, std::slice::from_ref(&mine), &TrustedKeys::default()).state;

        let reg_intruder = sw(&pq(12), "Pixel 10 · DevicePq");
        let list_intruder = sw(&pq(13), "Terminal (laptop)");
        let doc = WireDocument {
            entries: considered_entries(
                &[phone.clone(), reg_intruder.clone()],
                std::slice::from_ref(&list_intruder),
                std::slice::from_ref(&mine),
            ),
            ..WireDocument::default()
        };
        let r = trust::review(&doc, std::slice::from_ref(&mine), &state);
        let trusted: Vec<_> = r.trusted.iter().map(|e| e.id.clone()).collect();
        assert!(trusted.contains(&phone.id) && trusted.contains(&mine.id));
        let pending: Vec<_> = r.pending.iter().map(|p| p.id.clone()).collect();
        assert_eq!(pending.len(), 2, "{pending:?}");
        assert!(pending.contains(&reg_intruder.id) && pending.contains(&list_intruder.id));
    }

    #[test]
    fn this_machines_own_key_wins_over_a_swapped_copy_under_its_id() {
        let mine = sw("age1mine", "Terminal");
        let swapped = WireEntry {
            recovery_armored_pubkey: Some("age1evil".into()),
            default_encrypt: false,
            ..mine.clone()
        };
        let merged = considered_entries(std::slice::from_ref(&swapped), &[], std::slice::from_ref(&mine));
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].recovery_armored_pubkey.as_deref(), Some("age1mine"));
        assert!(!merged[0].default_encrypt, "the registry's on/off switch still applies");
    }

    fn pending(id: &str, fp: &str) -> PendingKey {
        PendingKey {
            id: id.into(),
            kind: kinds::SOFTWARE.into(),
            display_name: id.into(),
            device_label: "d".into(),
            created_at: 0,
            fingerprint: fp.into(),
        }
    }

    #[test]
    fn a_pending_key_is_named_by_id_or_a_long_enough_fingerprint_prefix() {
        let list = [pending("a", "abcdef0123456789"), pending("b", "abcdef9999999999")];
        assert_eq!(find_pending(&list, "b").unwrap().id, "b");
        assert_eq!(find_pending(&list, "ABCD EF01").unwrap().id, "a");
        assert!(find_pending(&list, "abcdef").is_err(), "too short to name one");
        assert!(find_pending(&list, "abcdef01x").is_err());
        let ambiguous = [pending("a", "abcdef0100"), pending("b", "abcdef0199")];
        assert!(find_pending(&ambiguous, "abcdef01").is_err());
    }
}
