//! Which of the account's keys this device encrypts to.
//!
//! The registry is a vault item, so anyone holding the master password (or
//! the server) can add an entry to it. Encrypting to every listed key would
//! hand them each secret the next time it is written. Instead each device
//! keeps, out of the server's reach, the fingerprints of the keys it trusts:
//! its own, the ones it saw when it first joined the account, and the ones
//! its user approved since. A key added later is *pending* until approved on
//! this device and is never encrypted to before then.
//!
//! A re-wrap must not quietly drop a recipient the item had, either: a key
//! this device does not trust yet, or a passkey only another device can
//! reach, would lose access. [`lost_recipients`] names what a re-wrap would
//! drop, other than keys the account revoked.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::registry::{WireDocument, WireEntry};

/// What this device decided about the account's keys. Stored on the device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeys {
    /// False until the device has seen the account's key list once.
    #[serde(default)]
    pub initialized: bool,
    /// Fingerprints ([`WireEntry::fingerprint`]) of trusted keys.
    #[serde(default)]
    pub trusted: BTreeSet<String>,
    /// Monotonic local set of revoked key fingerprints seen by this device, so
    /// a malicious server replaying a stale pre-revocation registry can never
    /// resurface a previously revoked key as trusted or pending.
    #[serde(default)]
    pub revoked: BTreeSet<String>,
}

/// A key on the account this device does not encrypt to yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingKey {
    pub id: String,
    pub kind: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "deviceLabel")]
    pub device_label: String,
    #[serde(rename = "createdAt")]
    pub created_at: i64,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    /// Registry entries this device encrypts to.
    pub trusted: Vec<WireEntry>,
    /// Entries waiting for this device's approval.
    pub pending: Vec<PendingKey>,
    /// The state to store back.
    pub state: TrustedKeys,
}

/// Sorts the registry's live entries into trusted and pending for a device
/// holding `own` keys. The first review on a device trusts every key listed
/// then; own keys are always trusted; a revoked key is forgotten, so if it is
/// ever listed again it is pending.
pub fn review(doc: &WireDocument, own: &[WireEntry], state: &TrustedKeys) -> Review {
    let mut next = state.clone();
    let live = doc.live_entries();
    for r in &doc.revoked {
        next.revoked.insert(r.fingerprint.clone());
    }
    for fp in &next.revoked {
        next.trusted.remove(fp);
    }
    for e in own.iter().filter(|e| !doc.is_revoked(e)) {
        let fp = e.fingerprint();
        if !next.revoked.contains(&fp) {
            next.trusted.insert(fp);
        }
    }
    if !next.initialized {
        for e in &live {
            let fp = e.fingerprint();
            if !next.revoked.contains(&fp) {
                next.trusted.insert(fp);
            }
        }
        next.initialized = true;
    }
    let mut out = Review {
        state: next,
        ..Review::default()
    };
    for e in live {
        let fingerprint = e.fingerprint();
        if out.state.revoked.contains(&fingerprint) {
            continue;
        }
        if out.state.trusted.contains(&fingerprint) {
            out.trusted.push(e);
        } else {
            out.pending.push(PendingKey {
                id: e.id.clone(),
                kind: e.kind.clone(),
                display_name: e.display_name.clone(),
                device_label: e.device_label.clone(),
                created_at: e.created_at,
                fingerprint,
            });
        }
    }
    out
}

/// A fingerprint as people compare it: the first 20 hex digits in groups of 4.
pub fn short_fingerprint(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .take(20)
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Recipients `old` had that `new` lacks, as descriptors, leaving out the
/// keys `doc` records as revoked (dropping those is the point of a re-wrap
/// after a revocation).
pub fn lost_between(old: &[String], new: &[String], doc: &WireDocument) -> Vec<String> {
    let mut left: BTreeMap<&str, i64> = BTreeMap::new();
    for d in old {
        *left.entry(d.as_str()).or_default() += 1;
    }
    for d in new {
        *left.entry(d.as_str()).or_default() -= 1;
    }
    let mut allowed: BTreeMap<String, i64> = BTreeMap::new();
    for r in &doc.revoked {
        for d in &r.descriptors {
            *allowed.entry(d.clone()).or_default() += 1;
        }
    }
    let mut lost = Vec::new();
    for (d, n) in left {
        let n = n - allowed.get(d).copied().unwrap_or(0);
        for _ in 0..n.max(0) {
            lost.push(d.to_string());
        }
    }
    lost
}

/// [`lost_between`] for two armored blobs.
pub fn lost_recipients(old_armored: &str, new_armored: &str, doc: &WireDocument) -> Vec<String> {
    lost_between(
        &crate::recipient_descriptors(old_armored),
        &crate::recipient_descriptors(new_armored),
        doc,
    )
}

/// A lost descriptor as a person reads it.
pub fn describe_lost(descriptor: &str, doc: &WireDocument) -> String {
    if let Some(entry) = doc
        .entries
        .iter()
        .find(|e| e.descriptors().iter().any(|d| d == descriptor))
    {
        return format!("{} ({})", entry.display_name, entry.device_label);
    }
    if descriptor
        .strip_prefix(crate::stanza_format::TAG_MLKEM1024_X25519_SHA512)
        .is_some_and(|rest| rest.starts_with(':'))
    {
        return "a software, device, or paper key".to_string();
    }
    descriptor.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HybridPqIdentity;
    use crate::registry::{Revocation, kinds};

    fn entry(id: &str, kind: &str, seed: u8) -> WireEntry {
        WireEntry {
            id: id.into(),
            kind: kind.into(),
            display_name: format!("{id} name"),
            device_label: "dev".into(),
            created_at: 1,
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

    fn doc(entries: Vec<WireEntry>) -> WireDocument {
        WireDocument {
            entries,
            ..WireDocument::default()
        }
    }

    #[test]
    fn a_fingerprint_follows_the_key_not_the_label() {
        let a = entry("a", kinds::SOFTWARE, 1);
        let mut renamed = a.clone();
        renamed.display_name = "Pixel 10 · DevicePQ".into();
        renamed.default_encrypt = false;
        renamed.attestation_public_key = Some("MFkw...".into());
        assert_eq!(a.fingerprint(), renamed.fingerprint());
        let mut swapped = a.clone();
        swapped.recovery_armored_pubkey = Some(
            HybridPqIdentity::from_seed([99; 32])
                .armored_pubkey()
                .into_inner(),
        );
        assert_ne!(a.fingerprint(), swapped.fingerprint());
        let mut upper = a.clone();
        upper.piv_pubkey = Some("AB".into());
        let mut lower = a.clone();
        lower.piv_pubkey = Some("ab".into());
        assert_eq!(upper.fingerprint(), lower.fingerprint());
    }

    #[test]
    fn a_new_device_trusts_what_it_finds_and_a_later_key_waits_for_approval() {
        let a = entry("a", kinds::SOFTWARE, 1);
        let first = review(&doc(vec![a.clone()]), &[], &TrustedKeys::default());
        assert!(first.state.initialized);
        assert_eq!(first.trusted, vec![a.clone()]);
        assert!(first.pending.is_empty());

        let intruder = entry("x", kinds::SOFTWARE, 2);
        let later = review(&doc(vec![a.clone(), intruder.clone()]), &[], &first.state);
        assert_eq!(later.trusted, vec![a]);
        assert_eq!(later.pending.len(), 1);
        assert_eq!(later.pending[0].fingerprint, intruder.fingerprint());
    }

    #[test]
    fn a_familiar_id_with_new_key_material_is_pending() {
        let a = entry("a", kinds::SOFTWARE, 1);
        let state = review(&doc(vec![a.clone()]), &[], &TrustedKeys::default()).state;
        let mut swapped = a;
        swapped.recovery_armored_pubkey = Some(
            HybridPqIdentity::from_seed([99; 32])
                .armored_pubkey()
                .into_inner(),
        );
        let r = review(&doc(vec![swapped]), &[], &state);
        assert!(r.trusted.is_empty());
        assert_eq!(r.pending.len(), 1);
    }

    #[test]
    fn own_keys_are_trusted_and_revoked_ones_are_forgotten() {
        let own = entry("me", kinds::DEVICE_PQ, 10);
        let old = entry("old", kinds::SOFTWARE, 11);
        let mut d = doc(vec![own.clone(), old.clone()]);
        let state = TrustedKeys {
            initialized: true,
            trusted: [old.fingerprint()].into(),
            revoked: Default::default(),
        };
        let r = review(&d, std::slice::from_ref(&own), &state);
        assert_eq!(r.trusted.len(), 2);

        assert!(d.revoke("old", 5));
        let r2 = review(&d, &[own], &r.state);
        assert!(!r2.state.trusted.contains(&old.fingerprint()));
        assert!(r2.state.revoked.contains(&old.fingerprint()));
        // An older rolled-back copy of the registry that still lists `old`
        // cannot resurface it as trusted OR pending once revoked locally.
        let rolled_back = doc(vec![old.clone()]);
        let r3 = review(&rolled_back, &[], &r2.state);
        assert!(r3.trusted.is_empty());
        assert!(r3.pending.is_empty());
        assert!(r3.state.revoked.contains(&old.fingerprint()));
    }

    #[test]
    fn a_revoked_key_is_not_published_again() {
        let mine = entry("p", kinds::RECOVERY, 20);
        let mut d = doc(vec![mine.clone()]);
        d.revoke("p", 9);
        let (changed, refused) = d.publish(std::slice::from_ref(&mine));
        assert!(!changed);
        assert_eq!(refused, vec!["p".to_string()]);
        assert!(d.entries.is_empty());
        assert_eq!(d.revoked.len(), 1);
        let json = serde_json::to_string(&d).unwrap();
        let back: WireDocument = serde_json::from_str(&json).unwrap();
        assert_eq!(back, d);
        let legacy: WireDocument = serde_json::from_str(r#"{"schema":1,"entries":[]}"#).unwrap();
        assert!(legacy.revoked.is_empty());
    }

    #[test]
    fn a_rewrap_that_drops_a_key_says_so_unless_the_key_was_revoked() {
        let prf = "webauthn-prf-v1:abc".to_string();
        let pq = format!("{}:AAAA", crate::TAG_MLKEM1024_X25519_SHA512);
        let old = vec![prf.clone(), pq.clone(), pq.clone()];
        let empty = doc(vec![]);
        assert_eq!(lost_between(&old, &old, &empty), Vec::<String>::new());
        assert_eq!(
            lost_between(&old, &[pq.clone(), pq.clone()], &empty),
            vec![prf.clone()]
        );
        assert_eq!(
            lost_between(&old, &[prf.clone(), pq.clone()], &empty),
            vec![pq.clone()]
        );
        let mut with_revoked = doc(vec![]);
        with_revoked.revoked.push(Revocation {
            id: "s".into(),
            fingerprint: "f".into(),
            kind: kinds::SOFTWARE.into(),
            revoked_at: 1,
            descriptors: vec![pq.clone()],
        });
        assert!(lost_between(&old, &[prf, pq], &with_revoked).is_empty());
    }

    #[test]
    fn real_headers_name_their_recipients_like_the_registry_does() {
        let id = crate::recovery::generate().unwrap();
        let pubkey = id.armored_pubkey.clone();
        let mut sw = entry("sw", kinds::SOFTWARE, 1);
        sw.recovery_armored_pubkey = Some(pubkey.to_string());
        let r = sw.to_recipient().unwrap();
        let blob = crate::encrypt(b"secret", &[r.clone(), r]).unwrap();
        let armored = String::from_utf8(blob.as_bytes().to_vec()).unwrap();
        let expected = sw.descriptors();
        assert_eq!(expected.len(), 1);
        assert!(expected[0].starts_with(&format!("{}:", crate::TAG_MLKEM1024_X25519_SHA512)));
        assert_eq!(
            crate::recipient_descriptors(&armored),
            vec![expected[0].clone(); 2]
        );
    }
}
