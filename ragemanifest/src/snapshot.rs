use base64::{
    Engine,
    engine::general_purpose::{
        STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD, URL_SAFE_NO_PAD as B64URL,
    },
};
use ragewarden_core::stanza_format::{
    TAG_FIDO2_HMAC, TAG_PIV_P256, TAG_PIV_X25519_V2, TAG_WEBAUTHN_PRF_V1, piv_recipient_tag,
};
use ragewarden_core::sync::{Cipher, ItemKeys, Server, Session, Vault};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSnapshot {
    pub ciphers: Vec<DisplayCipher>,

    pub folders: Vec<DisplayFolder>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayCipher {
    pub id: String,

    pub name: String,

    pub username: Option<String>,

    pub site: Option<String>,

    pub kind: String,

    pub rage: bool,

    /// Whether an identity available on THIS device can open the item.
    /// Non-rage items are always openable (session key). Rage items are
    /// trial-matched against the caller's [`LocalIdentityInventory`] at
    /// snapshot time; with no inventory this is false for every rage item
    /// (fail closed). The UI must not offer a decrypt attempt when false.
    #[serde(default)]
    pub decryptable: bool,

    /// Number of recipient stanzas in the rage header (0 for non-rage items
    /// and for blobs whose header does not parse).
    #[serde(default)]
    pub recipient_count: usize,

    /// Registry/history bookkeeping items (`__...__`-style names and the legacy
    /// rageterm recipients list). The UI hides these from the item list.
    #[serde(default)]
    pub internal: bool,

    pub favorite: bool,

    pub folder_id: Option<String>,

    /// Field names sealed in the item's `rage:v1` blob, read without a tap.
    #[serde(default)]
    pub protected_fields: Vec<String>,

    pub raw: Cipher,
}

/// The identities this browser profile can actually bring to bear, as known
/// by the JS glue. Every field is optional; an absent/empty inventory means
/// "nothing available" and marks every rage item undecryptable.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalIdentityInventory {
    /// `age1mlkem1024x255191...` recipient strings of hybrid PQ identities
    /// (`Software`, `Recovery`, or `DevicePq`) whose secret this profile can
    /// unwrap, matched on the 4-byte `mlkem1024x25519-sha512` recipient tag.
    #[serde(default)]
    pub software_armored_pubkeys: Vec<String>,

    /// Credential ids (base64, standard or url-safe) of WebAuthn-PRF
    /// passkeys enrolled in this profile (`webauthn-prf-v1` stanzas).
    #[serde(default)]
    pub passkey_credential_ids_b64: Vec<String>,

    /// Credential ids (base64) of FIDO2 hmac-secret authenticators reachable
    /// from here via the native host (`fido2-hmac` stanzas).
    #[serde(default)]
    pub fido2_credential_ids_b64: Vec<String>,

    /// PIV pubkeys (32-byte X25519 or 33-byte compressed P-256), hex-encoded
    /// exactly as the registry's `pivPubkey`, for YubiKeys reachable via the
    /// native host (`piv-p256` / `piv-x25519-v2` stanzas, matched on the
    /// header's recipient tag).
    #[serde(default)]
    pub piv_pubkeys_hex: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RageHeaderAssessment {
    pub recipient_count: usize,

    pub decryptable: bool,
}

/// Pre-decoded form of [`LocalIdentityInventory`] so a snapshot pass over N
/// ciphers does not re-decode base64 credential IDs or re-hash PIV pubkeys on
/// every stanza.
pub struct PreparedInventory {
    hybrid_pq_tags: Vec<[u8; 4]>,
    passkey_cred_ids: Vec<Vec<u8>>,
    fido2_cred_ids: Vec<Vec<u8>>,
    piv_tags: Vec<[u8; 4]>,
}

impl PreparedInventory {
    pub fn from_inventory(inv: &LocalIdentityInventory) -> Self {
        let decode_ids = |list: &[String]| -> Vec<Vec<u8>> {
            list.iter()
                .filter_map(|s| {
                    B64.decode(s.as_bytes())
                        .ok()
                        .or_else(|| B64URL.decode(s.as_bytes()).ok())
                })
                .collect()
        };
        let piv_tags = inv
            .piv_pubkeys_hex
            .iter()
            .filter_map(|h| hex_bytes(h))
            .map(|pk| piv_recipient_tag(&pk))
            .collect();
        let hybrid_pq_tags = inv
            .software_armored_pubkeys
            .iter()
            .filter_map(|pk| ragewarden_core::HybridPqRecipient::from_armored(pk).ok())
            .map(|recip| recip.recipient_tag())
            .collect();
        Self {
            hybrid_pq_tags,
            passkey_cred_ids: decode_ids(&inv.passkey_credential_ids_b64),
            fido2_cred_ids: decode_ids(&inv.fido2_credential_ids_b64),
            piv_tags,
        }
    }
}

/// Header-only trial match: parse the armored header and report whether
/// any stanza names an identity in `inventory`. No stanza is unwrapped, no
/// payload touched, no hardware tapped. Unparseable blobs fail closed.
pub fn assess_rage_header(
    armored: &str,
    inventory: &LocalIdentityInventory,
) -> RageHeaderAssessment {
    let prepared = PreparedInventory::from_inventory(inventory);
    assess_rage_header_prepared(armored, &prepared)
}

const B64_LEN_4: usize = 6;
const B64_LEN_32: usize = 43;
const B64_LEN_33: usize = 44;

pub fn assess_rage_header_prepared(
    armored: &str,
    inventory: &PreparedInventory,
) -> RageHeaderAssessment {
    let mut recipient_count = 0usize;
    let mut decryptable = false;
    let res = ragewarden_core::visit_header_stanzas_bytes(armored.as_bytes(), |tag, args| {
        if tag.ends_with("-grease") {
            return true;
        }
        recipient_count += 1;
        if !decryptable && stanza_matches_prepared_args(tag, args, inventory) {
            decryptable = true;
        }
        true
    });
    if res.is_err() {
        return RageHeaderAssessment {
            recipient_count: 0,
            decryptable: false,
        };
    }
    RageHeaderAssessment {
        recipient_count,
        decryptable,
    }
}

fn decode_tag4(arg: &str) -> Option<[u8; 4]> {
    if arg.len() != B64_LEN_4 {
        return None;
    }
    let mut buf = [0u8; 6];
    let n = B64_NO_PAD.decode_slice(arg.as_bytes(), &mut buf).ok()?;
    if n != 4 {
        return None;
    }
    Some([buf[0], buf[1], buf[2], buf[3]])
}

fn credential_id_matches(arg: &str, known: &[Vec<u8>]) -> bool {
    if known.is_empty() {
        return false;
    }
    if arg.len() <= 340 {
        let mut buf = [0u8; 258];
        if let Ok(n) = B64URL.decode_slice(arg.as_bytes(), &mut buf) {
            let id = &buf[..n];
            return known.iter().any(|k| k.as_slice() == id);
        }
        return false;
    }
    B64URL
        .decode(arg.as_bytes())
        .map(|id| known.iter().any(|k| k.as_slice() == id.as_slice()))
        .unwrap_or(false)
}

fn stanza_matches_prepared_args(tag: &str, args: &[&str], inv: &PreparedInventory) -> bool {
    if ragewarden_core::hybrid_pq::is_forbidden_mlkem768_tag(tag) {
        return false;
    }
    match tag {
        ragewarden_core::TAG_MLKEM1024_X25519_SHA512 => {
            args.len() == 2 && decode_tag4(args[1]).is_some_and(|t| inv.hybrid_pq_tags.contains(&t))
        }
        TAG_WEBAUTHN_PRF_V1 => {
            args.len() == 4 && credential_id_matches(args[0], &inv.passkey_cred_ids)
        }
        TAG_FIDO2_HMAC => args.len() == 4 && credential_id_matches(args[0], &inv.fido2_cred_ids),
        TAG_PIV_X25519_V2 => {
            args.len() == 2
                && args[0].len() == B64_LEN_32
                && decode_tag4(args[1]).is_some_and(|t| inv.piv_tags.contains(&t))
        }
        TAG_PIV_P256 => {
            args.len() == 2
                && args[1].len() == B64_LEN_33
                && decode_tag4(args[0]).is_some_and(|t| inv.piv_tags.contains(&t))
        }
        _ => false,
    }
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|c| Some((hex_nibble(c[0])? << 4) | hex_nibble(c[1])?))
        .collect()
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// rageterm's `RECIPIENT_LIST_NAME`; predates the `__...__` convention.
pub const LEGACY_RECIPIENTS_CIPHER_NAME: &str = "Ragewarden Recipients (do not edit)";

/// Registry/history bookkeeping names: `__ragedroid_recipients_v1__`,
/// `__ragewarden_history_v1__:<cipher-id>`, and the legacy rageterm list.
pub fn is_internal_cipher_name(name: &str) -> bool {
    if name == LEGACY_RECIPIENTS_CIPHER_NAME {
        return true;
    }
    name.starts_with("__") && name[2..].contains("__")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayFolder {
    pub id: String,

    pub name: String,
}

/// [`build_snapshot_with_identities`] with an empty inventory: every rage
/// item comes back `decryptable: false`. Callers that can enumerate local
/// identities must use the richer entry point.
pub fn build_snapshot(session: &Session, vault: &Vault) -> VaultSnapshot {
    build_snapshot_with_identities(session, vault, &LocalIdentityInventory::default())
}

pub fn build_display_cipher(
    user_keys: Option<&ItemKeys>,
    c: &Cipher,
    prepared: &PreparedInventory,
) -> DisplayCipher {
    let id = c.id.clone().unwrap_or_default();
    let owned_cipher_keys;
    let cipher_keys = match (user_keys, c.key.as_ref()) {
        (Some(uk), Some(_)) => {
            owned_cipher_keys = uk.resolve_cipher_key(c.key.as_ref()).ok();
            owned_cipher_keys.as_ref()
        }
        (Some(uk), None) => Some(uk),
        (None, _) => None,
    };
    let name = cipher_keys
        .and_then(|k| k.decrypt(&c.name).ok())
        .unwrap_or_else(|| "(undecryptable)".to_string());
    let rage_fields = user_keys
        .and_then(|uk| uk.extract_rage_fields(c).ok())
        .unwrap_or_default();
    let rage = rage_fields.blob.is_some();
    let (decryptable, recipient_count) = match &rage_fields.blob {
        Some(armored) => {
            let a = assess_rage_header_prepared(armored, prepared);
            (a.decryptable, a.recipient_count)
        }
        None => (true, 0),
    };
    let (username, site) = match (&c.login, cipher_keys) {
        (Some(l), Some(k)) => {
            let u = l
                .username
                .as_ref()
                .and_then(|s| k.decrypt(s).ok().or_else(|| user_keys.and_then(|uk| uk.decrypt(s).ok())));
            let s = l
                .uris
                .as_ref()
                .and_then(|uris| uris.first())
                .and_then(|first| k.decrypt(&first.uri).ok().or_else(|| user_keys.and_then(|uk| uk.decrypt(&first.uri).ok())));
            (u, s)
        }
        _ => (None, None),
    };
    let kind = match c.cipher_type {
        1 => "login",
        2 => "note",
        3 => "card",
        4 => "identity",
        5 => "ssh_key",
        _ => "other",
    };
    let internal = is_internal_cipher_name(&name);
    DisplayCipher {
        id,
        name,
        username,
        site,
        kind: kind.into(),
        rage,
        decryptable,
        recipient_count,
        internal,
        favorite: c.favorite,
        folder_id: c.folder_id.clone(),
        protected_fields: rage_fields.protected_fields,
        raw: c.clone(),
    }
}

pub fn build_snapshot_with_identities(
    session: &Session,
    vault: &Vault,
    inventory: &LocalIdentityInventory,
) -> VaultSnapshot {
    let prepared = PreparedInventory::from_inventory(inventory);
    let user_keys = ItemKeys::user(session).ok();
    let mut ciphers = Vec::with_capacity(vault.ciphers.len());
    for c in &vault.ciphers {
        if c.id.is_none() {
            continue;
        }
        ciphers.push(build_display_cipher(user_keys.as_ref(), c, &prepared));
    }

    let mut folders = Vec::with_capacity(vault.folders.len());
    for f in &vault.folders {
        let name = user_keys
            .as_ref()
            .and_then(|k| k.decrypt(&f.name).ok())
            .unwrap_or_else(|| "(undecryptable)".into());
        folders.push(DisplayFolder {
            id: f.id.clone(),
            name,
        });
    }

    VaultSnapshot { ciphers, folders }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireSession {
    pub api_url: String,

    pub identity_url: String,

    pub email: String,

    pub user_id: String,

    pub access_token: ragewarden_core::BearerToken,

    pub refresh_token: ragewarden_core::RefreshToken,

    pub user_enc_key_b64: String,

    pub user_mac_key_b64: String,

    pub kdf_iterations: u32,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_type: Option<u32>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory_mib: Option<u32>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,

    #[serde(default)]
    pub device_id: String,
}

impl WireSession {
    pub fn from_runtime(server: &Server, session: &Session) -> Self {
        Self {
            api_url: server.api_url.clone(),
            identity_url: server.identity_url.clone(),
            email: session.email.clone(),
            user_id: session.user_id.clone(),
            access_token: session.access_token.clone(),
            refresh_token: session.refresh_token.clone(),
            user_enc_key_b64: B64.encode(&session.user_enc_key),
            user_mac_key_b64: B64.encode(&session.user_mac_key),
            kdf_iterations: session.kdf.iterations,
            kdf_type: Some(session.kdf.kdf),
            kdf_memory_mib: session.kdf.memory_mib,
            kdf_parallelism: session.kdf.parallelism,
            device_id: session.device_id.clone(),
        }
    }

    pub fn into_runtime(self) -> Result<(Server, Session), String> {
        let user_enc_key = B64
            .decode(self.user_enc_key_b64.as_bytes())
            .map_err(|e| format!("user_enc_key_b64: {e}"))?;
        let user_mac_key = B64
            .decode(self.user_mac_key_b64.as_bytes())
            .map_err(|e| format!("user_mac_key_b64: {e}"))?;
        let server = Server::new(self.api_url, self.identity_url);
        let session = Session {
            access_token: self.access_token,
            refresh_token: self.refresh_token,
            user_id: self.user_id,
            email: self.email,
            user_enc_key: user_enc_key.into(),
            user_mac_key: user_mac_key.into(),
            kdf: ragewarden_core::sync::KdfParams::from_parts(
                self.kdf_type,
                self.kdf_iterations,
                self.kdf_memory_mib,
                self.kdf_parallelism,
            ),
            device_id: self.device_id,
        };
        Ok((server, session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ragewarden_core::{
        HybridPqIdentity, PrfEntry, Recipient, encrypt as core_encrypt, encrypt_with_prf,
    };

    fn armor(recipients: &[Recipient]) -> String {
        let blob = core_encrypt(b"payload", recipients).expect("encrypt");
        String::from_utf8(blob.0).expect("armored blobs are utf-8")
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hybrid_pq_stanza_matches_only_matching_pubkey_tag() {
        let id = HybridPqIdentity::from_seed([7u8; 32]);
        let other = HybridPqIdentity::from_seed([8u8; 32]);
        let armored = armor(&[Recipient::SoftwarePassphrase {
            armored_pubkey: id.armored_pubkey(),
        }]);
        assert!(armored.contains("-----BEGIN RAGEWARDEN ENCRYPTED FILE-----"));

        let none = assess_rage_header(&armored, &LocalIdentityInventory::default());
        assert_eq!(none.recipient_count, 1);
        assert!(!none.decryptable, "no local identity must fail closed");

        let right = LocalIdentityInventory {
            software_armored_pubkeys: vec![id.armored_pubkey().into_inner()],
            ..Default::default()
        };
        let got = assess_rage_header(&armored, &right);
        assert_eq!(got.recipient_count, 1);
        assert!(got.decryptable);

        let wrong = LocalIdentityInventory {
            software_armored_pubkeys: vec![other.armored_pubkey().into_inner()],
            ..Default::default()
        };
        assert!(!assess_rage_header(&armored, &wrong).decryptable);
    }

    #[test]
    fn piv_stanza_matches_on_recipient_tag() {
        let pubkey = [9u8; 32];
        let armored = armor(&[Recipient::YubiKeyPiv {
            public_key: pubkey,
            serial: 11541777,
            slot: 0x9a,
        }]);

        let right = LocalIdentityInventory {
            piv_pubkeys_hex: vec![hex(&pubkey)],
            ..Default::default()
        };
        assert!(assess_rage_header(&armored, &right).decryptable);

        let wrong = LocalIdentityInventory {
            piv_pubkeys_hex: vec![hex(&[10u8; 32])],
            ..Default::default()
        };
        let got = assess_rage_header(&armored, &wrong);
        assert_eq!(got.recipient_count, 1);
        assert!(!got.decryptable, "another YubiKey's pubkey must not match");
    }

    #[test]
    fn v2_and_p256_piv_stanzas_match_their_registry_pubkeys() {
        let x_pub = [9u8; 32];
        let p256_generator = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
        let p_pub = hex_bytes(p256_generator).unwrap();
        for (recipient, pubkey) in [
            (
                Recipient::YubiKeyPiv {
                    public_key: x_pub,
                    serial: 1,
                    slot: 0x9a,
                },
                x_pub.to_vec(),
            ),
            (
                Recipient::YubiKeyPivP256 {
                    public_key: p_pub.clone(),
                    serial: 1,
                    slot: 0x9a,
                },
                p_pub.clone(),
            ),
        ] {
            let armored = armor(&[recipient]);
            let right = LocalIdentityInventory {
                piv_pubkeys_hex: vec![hex(&pubkey)],
                ..Default::default()
            };
            assert!(assess_rage_header(&armored, &right).decryptable);
            let wrong = LocalIdentityInventory {
                piv_pubkeys_hex: vec![hex(&[10u8; 32])],
                ..Default::default()
            };
            assert!(!assess_rage_header(&armored, &wrong).decryptable);
        }
    }

    #[test]
    fn malformed_three_arg_prf_stanza_is_not_decryptable() {
        let mac86 = "A".repeat(ragewarden_core::container::HEADER_MAC_B64_LEN);
        let cred = b"cred";
        let cred_url = B64URL.encode(cred);
        let inv = LocalIdentityInventory {
            passkey_credential_ids_b64: vec![B64.encode(cred)],
            fido2_credential_ids_b64: vec![B64.encode(cred)],
            ..Default::default()
        };
        for (name, tag, args) in [
            (
                "webauthn_prf_v1_legacy_3arg",
                TAG_WEBAUTHN_PRF_V1,
                format!("{cred_url} example.com AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            ),
            (
                "fido2_hmac_legacy_3arg",
                TAG_FIDO2_HMAC,
                format!("{cred_url} AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA example.com"),
            ),
        ] {
            let blob = format!("ragewarden.org/v2\n-> {tag} {args}\nBBBB\n--- {mac86}\nDDDD");
            let got = assess_rage_header(&blob, &inv);
            assert!(!got.decryptable, "{name} must not match");
        }
    }

    fn passkey_recipient(credential_id: &[u8]) -> Recipient {
        Recipient::PasskeyPrf {
            credential_id: credential_id.to_vec(),
            salt: [5u8; 32],
            rp_id: "ragewarden.decent.foundation".into(),
            label: "test passkey".into(),
        }
    }

    fn prf_for(recipient: &Recipient) -> PrfEntry<'_> {
        static PRF: [u8; 32] = [6u8; 32];
        match recipient {
            Recipient::PasskeyPrf {
                rp_id,
                credential_id,
                salt,
                ..
            } => PrfEntry {
                rp_id,
                credential_id: credential_id.as_slice(),
                salt,
                prf_output: &PRF,
            },
            _ => unreachable!("prf_for takes a passkey recipient"),
        }
    }

    #[test]
    fn passkey_stanza_matches_on_credential_id_in_either_base64_alphabet() {
        let credential_id = [0xfbu8, 0xef, 0x01, 0x02, 0x7f];
        let recipients = [passkey_recipient(&credential_id)];
        let blob =
            encrypt_with_prf(b"payload", &recipients, &[prf_for(&recipients[0])]).expect("encrypt");
        let armored = String::from_utf8(blob.0).unwrap();

        for encoded in [
            base64::engine::general_purpose::STANDARD.encode(credential_id),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(credential_id),
        ] {
            let inv = LocalIdentityInventory {
                passkey_credential_ids_b64: vec![encoded],
                ..Default::default()
            };
            assert!(assess_rage_header(&armored, &inv).decryptable);
        }

        let other = LocalIdentityInventory {
            passkey_credential_ids_b64: vec![B64.encode([1u8, 2, 3])],
            ..Default::default()
        };
        assert!(!assess_rage_header(&armored, &other).decryptable);
    }

    #[test]
    fn one_matching_stanza_among_many_is_enough_and_count_covers_all() {
        let credential_id = [1u8, 2, 3, 4];
        let recipients = [
            Recipient::YubiKeyPiv {
                public_key: [9u8; 32],
                serial: 1,
                slot: 0x9a,
            },
            passkey_recipient(&credential_id),
        ];
        let blob =
            encrypt_with_prf(b"payload", &recipients, &[prf_for(&recipients[1])]).expect("encrypt");
        let armored = String::from_utf8(blob.0).unwrap();

        let inv = LocalIdentityInventory {
            passkey_credential_ids_b64: vec![B64.encode(credential_id)],
            ..Default::default()
        };
        let got = assess_rage_header(&armored, &inv);
        assert_eq!(got.recipient_count, 2);
        assert!(got.decryptable);

        let stranger = LocalIdentityInventory {
            software_armored_pubkeys: vec![
                HybridPqIdentity::from_seed([1u8; 32])
                    .armored_pubkey()
                    .into_inner(),
            ],
            ..Default::default()
        };
        let got = assess_rage_header(&armored, &stranger);
        assert_eq!(got.recipient_count, 2);
        assert!(
            !got.decryptable,
            "a software identity must not match hardware-only stanzas"
        );
    }

    #[test]
    fn unparseable_blob_fails_closed() {
        let inv = LocalIdentityInventory {
            software_armored_pubkeys: vec![
                HybridPqIdentity::from_seed([1u8; 32])
                    .armored_pubkey()
                    .into_inner(),
            ],
            ..Default::default()
        };
        let got = assess_rage_header("armored age blob ----", &inv);
        assert_eq!(got.recipient_count, 0);
        assert!(!got.decryptable);
    }

    #[test]
    fn internal_names_cover_registry_history_and_legacy_list() {
        assert!(is_internal_cipher_name("__ragedroid_recipients_v1__"));
        assert!(is_internal_cipher_name(
            "__ragewarden_history_v1__:cipher-uuid"
        ));
        assert!(is_internal_cipher_name(LEGACY_RECIPIENTS_CIPHER_NAME));

        assert!(!is_internal_cipher_name("GitHub"));
        assert!(!is_internal_cipher_name(
            "__dunder prefix without closing pair"
        ));
        assert!(!is_internal_cipher_name("_single_underscore_"));
        assert!(!is_internal_cipher_name("Ragewarden Recipients"));
    }
}
