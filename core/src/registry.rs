use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};

use crate::sync::{
    Cipher, HttpClient, Server, Session, SyncError, Vault, build_meta_cipher, cipher_name,
    create_cipher, extract_meta_payload, fetch_vault, is_conflict, overlay_preserving,
    update_cipher_if,
};
use crate::{ArmoredAgeRecipient, Recipient};

pub const MARKER_NAME: &str = crate::sync::RECIPIENTS_META_CIPHER_NAME;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireDocument {
    #[serde(default = "default_schema")]
    pub schema: u32,
    pub entries: Vec<WireEntry>,
    /// Keys removed from the account. A revoked key is never published again
    /// (the device holding it drops it instead of re-adding it) and never
    /// encrypted to, even if an older copy of this document still lists it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<Revocation>,
    /// Ephemeral HMAC-SHA512 reverse-pairing acknowledgments for 1-scan
    /// bidirectional QR pairing (bounded to `MAX_PAIR_ACKS`, auto-pruned).
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "pairAcks")]
    pub pair_acks: Vec<crate::pairing::PairingAck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Revocation {
    pub id: String,
    /// [`WireEntry::fingerprint`] of the revoked key.
    pub fingerprint: String,
    pub kind: String,
    #[serde(rename = "revokedAt")]
    pub revoked_at: i64,
    /// [`WireEntry::descriptors`] of the revoked key, so a re-wrap that drops
    /// it is recognised as intended.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub descriptors: Vec<String>,
}

impl WireDocument {
    pub fn is_revoked(&self, entry: &WireEntry) -> bool {
        let fp = entry.fingerprint();
        self.revoked.iter().any(|r| r.fingerprint == fp)
    }

    /// The entries that are not revoked.
    pub fn live_entries(&self) -> Vec<WireEntry> {
        self.entries
            .iter()
            .filter(|e| !self.is_revoked(e))
            .cloned()
            .collect()
    }

    /// True if `entries` contains two entries with the same `id`.
    pub fn has_duplicate_ids(&self) -> bool {
        let mut seen = std::collections::HashSet::with_capacity(self.entries.len());
        for e in &self.entries {
            if !seen.insert(e.id.as_str()) {
                return true;
            }
        }
        false
    }

    pub fn is_revoked_fp(&self, fp: &str) -> bool {
        let lower = fp.trim().to_ascii_lowercase();
        self.revoked.iter().any(|r| r.fingerprint == lower)
    }

    /// Removes entry `id` and records its revocation, purging any `pair_acks`
    /// referencing the revoked entry or fingerprint. False when it is not listed.
    pub fn revoke(&mut self, id: &str, now: i64) -> bool {
        let Some(pos) = self.entries.iter().position(|e| e.id == id) else {
            return false;
        };
        let e = self.entries.remove(pos);
        let fingerprint = e.fingerprint();
        self.pair_acks.retain(|a| {
            a.target_id != id
                && a.scanner_id != id
                && !a.target_fp.eq_ignore_ascii_case(&fingerprint)
                && !a.scanner_fp.eq_ignore_ascii_case(&fingerprint)
        });
        if !self.revoked.iter().any(|r| r.fingerprint == fingerprint) {
            let descriptors = e.descriptors();
            self.revoked.push(Revocation {
                id: e.id,
                fingerprint,
                kind: e.kind,
                revoked_at: now,
                descriptors,
            });
        }
        true
    }

    /// Prune expired, orphaned, revoked, duplicate, or over-cap `pair_acks`.
    pub fn prune_pair_acks(&mut self, now_ms: u64) -> bool {
        let before = self.pair_acks.clone();
        let entry_fps: Vec<(&str, String)> = self
            .entries
            .iter()
            .map(|e| (e.id.as_str(), e.fingerprint()))
            .collect();
        let revoked_fps: Vec<String> = self.revoked.iter().map(|r| r.fingerprint.clone()).collect();
        let revoked_ids: Vec<&str> = self.revoked.iter().map(|r| r.id.as_str()).collect();

        let mut kept: Vec<crate::pairing::PairingAck> = self
            .pair_acks
            .iter()
            .filter(|a| {
                let tfp = a.target_fp.trim().to_ascii_lowercase();
                let sfp = a.scanner_fp.trim().to_ascii_lowercase();
                if a.target_id == a.scanner_id || tfp == sfp {
                    return false;
                }
                if now_ms > a.created_at.saturating_add(crate::pairing::PAIR_ACK_ORPHAN_TTL_MS) {
                    return false;
                }
                if revoked_fps.iter().any(|r| r == &tfp || r == &sfp)
                    || revoked_ids.iter().any(|id| *id == a.target_id || *id == a.scanner_id)
                {
                    return false;
                }
                let target_live = entry_fps
                    .iter()
                    .any(|(id, fp)| *id == a.target_id && fp == &tfp);
                let scanner_live = entry_fps
                    .iter()
                    .any(|(id, fp)| *id == a.scanner_id && fp == &sfp);
                target_live && scanner_live
            })
            .cloned()
            .collect();

        // Deduplicate by (target_id, target_fp, scanner_id, scanner_fp), keeping newest.
        kept.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        let mut deduped: Vec<crate::pairing::PairingAck> = Vec::with_capacity(kept.len());
        for ack in kept {
            let dup = deduped.iter().any(|k| {
                k.target_id == ack.target_id
                    && k.target_fp.eq_ignore_ascii_case(&ack.target_fp)
                    && k.scanner_id == ack.scanner_id
                    && k.scanner_fp.eq_ignore_ascii_case(&ack.scanner_fp)
            });
            if !dup {
                deduped.push(ack);
            }
        }
        // Evict future-skewed outliers first if over cap, then truncate oldest beyond MAX_PAIR_ACKS.
        if deduped.len() > crate::pairing::MAX_PAIR_ACKS {
            let max_reasonable = now_ms.saturating_add(86_400_000);
            deduped.sort_by(|a, b| {
                let a_far = a.created_at > max_reasonable;
                let b_far = b.created_at > max_reasonable;
                a_far
                    .cmp(&b_far)
                    .then_with(|| b.created_at.cmp(&a.created_at))
            });
            deduped.truncate(crate::pairing::MAX_PAIR_ACKS);
        }
        self.pair_acks = deduped;
        self.pair_acks != before
    }

    /// Add a `PairingAck` if and only if `!has_duplicate_ids()` and both target
    /// and scanner entries are live, unique, and unrevoked in this document.
    pub fn add_pair_ack(&mut self, ack: crate::pairing::PairingAck, now_ms: u64) -> bool {
        if self.has_duplicate_ids() {
            return false;
        }
        let tfp = ack.target_fp.trim().to_ascii_lowercase();
        let sfp = ack.scanner_fp.trim().to_ascii_lowercase();
        if ack.target_id == ack.scanner_id || tfp == sfp {
            return false;
        }
        if self.is_revoked_fp(&tfp) || self.is_revoked_fp(&sfp) {
            return false;
        }
        let target_ok = self
            .entries
            .iter()
            .any(|e| e.id == ack.target_id && e.fingerprint() == tfp && !self.is_revoked(e));
        let scanner_ok = self
            .entries
            .iter()
            .any(|e| e.id == ack.scanner_id && e.fingerprint() == sfp && !self.is_revoked(e));
        if !target_ok || !scanner_ok {
            return false;
        }
        self.pair_acks.push(ack);
        self.prune_pair_acks(now_ms);
        true
    }

    /// Remove any `pair_acks` addressed to `(target_id, target_fp)` after Device B
    /// consumes its pairing session.
    pub fn consume_pair_acks_for(&mut self, target_id: &str, target_fp: &str) -> bool {
        let tfp = target_fp.trim().to_ascii_lowercase();
        let before = self.pair_acks.len();
        self.pair_acks
            .retain(|a| !(a.target_id == target_id && a.target_fp.eq_ignore_ascii_case(&tfp)));
        self.pair_acks.len() != before
    }

    /// Adds or replaces (by id) `own` entries, the publishing device's keys.
    /// A key that was revoked is not published again; its id comes back so
    /// the device can forget it. Returns `(changed, refused_ids)`.
    pub fn publish(&mut self, own: &[WireEntry]) -> (bool, Vec<String>) {
        let mut changed = false;
        let mut refused = Vec::new();
        for e in own {
            if self.is_revoked(e) {
                refused.push(e.id.clone());
                continue;
            }
            match self.entries.iter_mut().find(|x| x.id == e.id) {
                Some(slot) if slot == e => {}
                Some(slot) => {
                    *slot = e.clone();
                    changed = true;
                }
                None => {
                    self.entries.push(e.clone());
                    changed = true;
                }
            }
        }
        let before = self.entries.len();
        let revoked = self.revoked.clone();
        self.entries
            .retain(|e| !revoked.iter().any(|r| r.fingerprint == e.fingerprint()));
        let acks_before = self.pair_acks.len();
        self.pair_acks.retain(|a| {
            !revoked.iter().any(|r| {
                r.fingerprint.eq_ignore_ascii_case(&a.target_fp)
                    || r.fingerprint.eq_ignore_ascii_case(&a.scanner_fp)
                    || r.id == a.target_id
                    || r.id == a.scanner_id
            })
        });
        (
            changed || before != self.entries.len() || acks_before != self.pair_acks.len(),
            refused,
        )
    }
}

fn default_schema() -> u32 {
    SCHEMA_VERSION
}

impl Default for WireDocument {
    fn default() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            entries: Vec::new(),
            revoked: Vec::new(),
            pair_acks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireEntry {
    pub id: String,

    pub kind: String,

    #[serde(rename = "displayName")]
    pub display_name: String,

    #[serde(rename = "deviceLabel")]
    pub device_label: String,

    #[serde(rename = "createdAt")]
    pub created_at: i64,

    #[serde(default = "default_true", rename = "defaultEncrypt")]
    pub default_encrypt: bool,

    #[serde(rename = "pivPubkey", default, skip_serializing_if = "Option::is_none")]
    pub piv_pubkey: Option<String>,
    #[serde(rename = "pivSerial", default, skip_serializing_if = "Option::is_none")]
    pub piv_serial: Option<i32>,
    #[serde(rename = "pivSlot", default, skip_serializing_if = "Option::is_none")]
    pub piv_slot: Option<i32>,

    #[serde(
        rename = "fido2CredentialId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub fido2_credential_id: Option<String>,
    #[serde(rename = "fido2RpId", default, skip_serializing_if = "Option::is_none")]
    pub fido2_rp_id: Option<String>,
    #[serde(rename = "fido2Salt", default, skip_serializing_if = "Option::is_none")]
    pub fido2_salt: Option<String>,

    /// Armored `age1mlkem1024x255191...` public key used by [`kinds::DEVICE_PQ`],
    /// [`kinds::RECOVERY`], and [`kinds::SOFTWARE`].
    #[serde(
        rename = "recoveryArmoredPubkey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub recovery_armored_pubkey: Option<String>,

    /// Base64 SPKI DER of a P-256 key the device holds (a PIV slot's own key)
    /// that signs native-host unwrap proofs for this recipient.
    #[serde(
        rename = "attestationPublicKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub attestation_public_key: Option<String>,
}

fn default_true() -> bool {
    true
}

pub mod kinds {
    /// Hardware-sealed `mlkem1024x25519-sha512` device key (e.g. Android
    /// Keystore AES-256-GCM-sealed PQ seed). Publishes a standard
    /// `age1mlkem1024x255191...` public key in `recoveryArmoredPubkey` and
    /// wraps via `Recipient::SoftwarePassphrase` on every client.
    pub const DEVICE_PQ: &str = "DevicePq";
    pub const YUBIKEY: &str = "YubiKey";
    pub const FIDO2: &str = "Fido2";
    pub const RECOVERY: &str = "Recovery";
    pub const SOFTWARE: &str = "Software";

    /// A WebAuthn-PRF passkey (`webauthn-prf-v1`).
    pub const PASSKEY_PRF: &str = "PasskeyPrf";
}

impl WireEntry {
    /// Identifies the key itself: a SHA-256 digest of the kind and every piece
    /// of material a secret is wrapped to, and nothing a device may rename or
    /// add later (labels, flags, dates). A device trusts keys by fingerprint,
    /// so an entry whose material is swapped under a familiar id or name is a
    /// new, untrusted key.
    pub fn fingerprint(&self) -> String {
        fn norm_hex(s: &Option<String>) -> String {
            s.as_deref().unwrap_or("").trim().to_ascii_lowercase()
        }
        let canonical = serde_json::json!({
            "kind": self.kind,
            "pivPubkey": norm_hex(&self.piv_pubkey),
            "pivSerial": self.piv_serial,
            "pivSlot": self.piv_slot,
            "fido2CredentialId": norm_hex(&self.fido2_credential_id),
            "fido2RpId": self.fido2_rp_id.as_deref().unwrap_or(""),
            "fido2Salt": norm_hex(&self.fido2_salt),
            "recoveryArmoredPubkey": self.recovery_armored_pubkey.as_deref().unwrap_or("").trim(),
        });
        let digest = Sha256::digest(canonical.to_string().as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The header descriptors (see [`crate::stanza_format::stanza_descriptor`])
    /// an item wrapped to this key carries.
    pub fn descriptors(&self) -> Vec<String> {
        use crate::stanza_format as sf;
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD_NO_PAD;
        let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut out = Vec::new();
        match self.kind.as_str() {
            kinds::YUBIKEY => {
                if let Some(pk) = self.piv_pubkey.as_deref().and_then(hex_decode) {
                    if sf::is_valid_p256_sec1_compressed(&pk) {
                        out.push(format!(
                            "{}:{}",
                            sf::TAG_PIV_P256,
                            b64.encode(sf::piv_recipient_tag(&pk))
                        ));
                    } else if pk.len() == 32 {
                        out.push(format!(
                            "{}:{}",
                            sf::TAG_PIV_X25519_V2,
                            b64.encode(sf::piv_recipient_tag(&pk))
                        ));
                    }
                }
            }
            kinds::FIDO2 => {
                if let Some(id) = self.fido2_credential_id.as_deref().and_then(hex_decode) {
                    out.push(format!("{}:{}", sf::TAG_FIDO2_HMAC, b64url.encode(id)));
                }
            }
            kinds::PASSKEY_PRF => {
                if let Some(pk) = self.recovery_armored_pubkey.as_deref()
                    && let Ok(hybrid) = crate::hybrid_pq::HybridPqRecipient::from_armored(pk)
                {
                    out.push(hybrid.descriptor());
                } else if let Some(id) = self.fido2_credential_id.as_deref().and_then(hex_decode) {
                    out.push(format!(
                        "{}:{}",
                        sf::TAG_WEBAUTHN_PRF_V1,
                        b64url.encode(id)
                    ));
                }
            }
            kinds::SOFTWARE | kinds::RECOVERY | kinds::DEVICE_PQ => {
                if let Some(pk) = self.recovery_armored_pubkey.as_deref()
                    && let Ok(hybrid) = crate::hybrid_pq::HybridPqRecipient::from_armored(pk)
                {
                    out.push(hybrid.descriptor());
                }
            }
            _ => {}
        }
        out
    }

    pub fn to_recipient_if_active(&self) -> Option<Recipient> {
        if !self.default_encrypt {
            return None;
        }
        self.to_recipient()
    }

    /// Key material -> recipient, ignoring `default_encrypt`. Callers that need
    /// to tell "owner turned it off" apart from "key material is unusable"
    /// (see `crate::policy`) check the flag themselves.
    pub fn to_recipient(&self) -> Option<Recipient> {
        match self.kind.as_str() {
            kinds::YUBIKEY => {
                let hex = self.piv_pubkey.as_ref()?;
                let bytes = hex_decode(hex)?;
                let serial = self.piv_serial.unwrap_or(0).max(0) as u32;
                let slot = self.piv_slot.unwrap_or(0).max(0) as u8;
                if crate::stanza_format::is_valid_p256_sec1_compressed(&bytes) {
                    return Some(Recipient::YubiKeyPivP256 {
                        public_key: bytes,
                        serial,
                        slot,
                    });
                }
                let public_key: [u8; 32] = bytes.try_into().ok()?;
                Some(Recipient::YubiKeyPiv {
                    public_key,
                    serial,
                    slot,
                })
            }
            kinds::FIDO2 => {
                let credential_id = hex_decode(self.fido2_credential_id.as_ref()?)?;
                let salt_bytes = hex_decode(self.fido2_salt.as_ref()?)?;
                let salt: [u8; 32] = salt_bytes.try_into().ok()?;
                let rp_id = self.fido2_rp_id.clone()?;
                Some(Recipient::Fido2HmacSecret {
                    credential_id,
                    salt,
                    rp_id,
                })
            }
            kinds::PASSKEY_PRF => {
                if let Some(armored) = self.recovery_armored_pubkey.as_ref() {
                    crate::hybrid_pq::HybridPqRecipient::from_armored(armored).ok()?;
                    return Some(Recipient::SoftwarePassphrase {
                        armored_pubkey: ArmoredAgeRecipient::from_trusted(armored.clone()),
                    });
                }
                let credential_id = hex_decode(self.fido2_credential_id.as_ref()?)?;
                let salt_bytes = hex_decode(self.fido2_salt.as_ref()?)?;
                let salt: [u8; 32] = salt_bytes.try_into().ok()?;
                let rp_id = self.fido2_rp_id.clone()?;
                Some(Recipient::PasskeyPrf {
                    credential_id,
                    salt,
                    rp_id,
                    label: self.display_name.clone(),
                })
            }
            kinds::RECOVERY | kinds::SOFTWARE | kinds::DEVICE_PQ => {
                let armored = self.recovery_armored_pubkey.clone()?;
                crate::hybrid_pq::HybridPqRecipient::from_armored(&armored).ok()?;
                Some(Recipient::SoftwarePassphrase {
                    armored_pubkey: ArmoredAgeRecipient::from_trusted(armored),
                })
            }
            _ => None,
        }
    }
}

/// The registry cipher. Two of them is an error, not a choice: each client
/// would read whichever the server lists first, and a write to one leaves the
/// other alive, so nothing reads or writes until the extra one is removed.
pub fn find_marker_cipher<'a>(
    session: &Session,
    vault: &'a Vault,
) -> Result<Option<&'a Cipher>, SyncError> {
    let mut found = vault.ciphers.iter().filter(|c| {
        c.organization_id.is_none()
            && cipher_name(session, c)
                .map(|n| n == MARKER_NAME)
                .unwrap_or(false)
    });
    let first = found.next();
    let extra = found.count();
    if extra > 0 {
        return Err(SyncError::State(format!(
            "{} recipient registries ({MARKER_NAME}) are in this vault; delete the extra one, \
             keeping the one that lists every device's keys",
            extra + 1
        )));
    }
    Ok(first)
}

fn document_of(session: &Session, cipher: &Cipher) -> Result<WireDocument, SyncError> {
    let Some(plaintext) = extract_meta_payload(session, cipher)? else {
        return Err(SyncError::Parse("registry cipher has no notes".into()));
    };
    serde_json::from_str(&plaintext).map_err(|e| SyncError::Parse(format!("registry payload: {e}")))
}

pub fn extract_document(
    session: &Session,
    vault: &Vault,
) -> Result<Option<WireDocument>, SyncError> {
    find_marker_cipher(session, vault)?
        .map(|c| document_of(session, c))
        .transpose()
}

pub fn marker_cipher_id<'a>(
    session: &Session,
    vault: &'a Vault,
) -> Result<Option<&'a str>, SyncError> {
    Ok(find_marker_cipher(session, vault)?.and_then(|c| c.id.as_deref()))
}

/// Read-modify-write of the registry. `mutate` changes the document and says
/// whether it changed; nothing is written when it did not. The write names
/// the revision it read, and when another device wrote in between, the
/// change is redone on a fresh copy instead of overwriting theirs.
/// `vault` is a copy fetched just before, used for the first attempt.
pub async fn update_document<F>(
    client: &dyn HttpClient,
    server: &Server,
    session: &Session,
    vault: Option<Vault>,
    mut mutate: F,
) -> Result<WireDocument, SyncError>
where
    F: FnMut(&mut WireDocument) -> bool,
{
    let mut vault = match vault {
        Some(v) => v,
        None => fetch_vault(client, server, session).await?,
    };
    let mut attempt = 0;
    loop {
        let marker = find_marker_cipher(session, &vault)?;
        let mut doc = match marker {
            Some(c) => document_of(session, c)?,
            None => WireDocument::default(),
        };
        if !mutate(&mut doc) {
            return Ok(doc);
        }
        let json = serde_json::to_string(&doc).map_err(|e| SyncError::Parse(e.to_string()))?;
        let cipher_in = build_meta_cipher(session, MARKER_NAME, &json)?;
        let res = match marker {
            Some(c) => {
                let id = c.id.clone().unwrap_or_default();
                let merged = overlay_preserving(session, c, &cipher_in)?;
                update_cipher_if(
                    client,
                    server,
                    session,
                    &id,
                    &merged,
                    c.revision_date.as_deref(),
                )
                .await
                .map(|_| ())
            }
            None => create_cipher(client, server, session, &cipher_in)
                .await
                .map(|_| ()),
        };
        match res {
            Ok(()) => return Ok(doc),
            Err(e) if is_conflict(&e) && attempt < 3 => {
                attempt += 1;
                vault = fetch_vault(client, server, session).await?;
            }
            Err(e) => return Err(e),
        }
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HybridPqIdentity;

    fn pq_pubkey(seed: u8) -> String {
        HybridPqIdentity::from_seed([seed; 32])
            .armored_pubkey()
            .into_inner()
    }

    fn wire(id: &str, kind: &str, display_name: &str, device_label: &str) -> WireEntry {
        WireEntry {
            id: id.into(),
            kind: kind.into(),
            display_name: display_name.into(),
            device_label: device_label.into(),
            created_at: 1,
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

    #[test]
    fn deserializes_android_device_pq_and_recovery_payload() {
        let dev_pk = pq_pubkey(1);
        let rec_pk = pq_pubkey(2);
        let json = format!(
            r#"{{
            "schema": 1,
            "entries": [
                {{
                    "id": "abc-123",
                    "kind": "DevicePq",
                    "displayName": "This phone",
                    "deviceLabel": "Pixel 10 Pro",
                    "createdAt": 1715000000000,
                    "defaultEncrypt": true,
                    "recoveryArmoredPubkey": "{dev_pk}"
                }},
                {{
                    "id": "rec-1",
                    "kind": "Recovery",
                    "displayName": "Paper recovery",
                    "deviceLabel": "Pixel 10 Pro",
                    "createdAt": 1715000001000,
                    "recoveryArmoredPubkey": "{rec_pk}"
                }}
            ]
        }}"#
        );
        let doc: WireDocument = serde_json::from_str(&json).expect("parse");
        assert_eq!(doc.schema, 1);
        assert_eq!(doc.entries.len(), 2);
        let device_pq = &doc.entries[0];
        assert_eq!(device_pq.kind, kinds::DEVICE_PQ);
        assert!(device_pq.default_encrypt);
        assert!(matches!(
            device_pq.to_recipient_if_active(),
            Some(Recipient::SoftwarePassphrase { .. })
        ));

        let recovery = &doc.entries[1];
        assert_eq!(recovery.kind, kinds::RECOVERY);
        assert!(recovery.default_encrypt);
        assert!(matches!(
            recovery.to_recipient_if_active(),
            Some(Recipient::SoftwarePassphrase { .. })
        ));
    }

    #[test]
    fn to_recipient_rejects_classical_x25519_and_mlkem768_pubkeys() {
        for bad in [
            "age1nukguzqzgkpd087j2ju3v54x9rdhzfq6gwms9cw35lvdwq3chpuq6xz32k",
            "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqq",
            "not-a-key",
        ] {
            let entry = WireEntry {
                recovery_armored_pubkey: Some(bad.into()),
                ..wire("bad", kinds::SOFTWARE, "Bad", "host")
            };
            assert!(
                entry.to_recipient_if_active().is_none(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn to_recipient_software_and_device_pq_yield_software_passphrase() {
        let pk = pq_pubkey(3);
        for kind in [kinds::SOFTWARE, kinds::RECOVERY, kinds::DEVICE_PQ] {
            let entry = WireEntry {
                created_at: 0,
                recovery_armored_pubkey: Some(pk.clone()),
                ..wire("id-1", kind, "Key", "host")
            };
            match entry.to_recipient_if_active() {
                Some(Recipient::SoftwarePassphrase { armored_pubkey }) => {
                    assert_eq!(armored_pubkey.as_str(), pk);
                }
                other => panic!("expected SoftwarePassphrase for {kind}, got {other:?}"),
            }
        }
    }

    #[test]
    fn to_recipient_default_encrypt_false_returns_none() {
        let mut entry = WireEntry {
            created_at: 0,
            default_encrypt: false,
            recovery_armored_pubkey: Some(pq_pubkey(4)),
            ..wire("id", kinds::RECOVERY, "Recovery", "Pixel")
        };
        assert!(entry.to_recipient_if_active().is_none());
        entry.default_encrypt = true;
        assert!(entry.to_recipient_if_active().is_some());
    }

    #[test]
    fn retired_strongbox_kind_yields_none() {
        let entry = wire("legacy", "StrongBox", "Old phone", "Pixel 9");
        assert!(entry.to_recipient_if_active().is_none());
    }
}
