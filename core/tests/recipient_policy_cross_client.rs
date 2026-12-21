//! Cross-client recipient-policy conformance.
//!
//! DEFECT A: rageterm, ragedroid and ragemanifest each reimplemented "which
//! recipients does a new secret get wrapped to?" in a different language, and
//! the three answers disagreed. An item written on Android could be
//! cryptographically unopenable in the browser, and vice versa, with both
//! clients reporting success.
//!
//! This file is the guard. It
//!   1. reproduces the three legacy filters verbatim and asserts they diverge,
//!      so the test provably would have caught the bug;
//!   2. asserts the canonical `policy::select_encrypt_recipients` gives every
//!      client the same recipient set for the same registry, no matter which
//!      route the client takes into core, with exactly one sanctioned and
//!      *reported* difference (`SkipReason::NoLocalAuthenticator`);
//!   3. pins the wire encoding of that set into `tests/vectors/recipient_policy_v1.json`,
//!      which each client's own route reads back and must reproduce.

use std::collections::BTreeSet;

use ragewarden_core::policy::{self, LocalAuthenticators, Selection, SkipReason};
use ragewarden_core::registry::{WireDocument, WireEntry, kinds};
use ragewarden_core::{HybridPqIdentity, Recipient};

const VECTOR_PATH: &str = "tests/vectors/recipient_policy_v1.json";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn pq_pubkey(seed: u8) -> String {
    HybridPqIdentity::from_seed([seed; 32])
        .armored_pubkey()
        .into_inner()
}

fn blank(id: &str, kind: &str, created_at: i64) -> WireEntry {
    WireEntry {
        id: id.into(),
        kind: kind.into(),
        display_name: id.into(),
        device_label: "fixture".into(),
        created_at,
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

/// One registry containing every kind a real user can end up with: a terminal
/// software key, a paper recovery key, a YubiKey, an Android Keystore-sealed
/// `DevicePq` key, an `hmac-secret` authenticator, plus a disabled entry and a
/// malformed one.
fn fixture_registry() -> Vec<WireEntry> {
    let mut software = blank("e-software", kinds::SOFTWARE, 1_000);
    software.recovery_armored_pubkey = Some(pq_pubkey(1));

    let mut recovery = blank("e-recovery", kinds::RECOVERY, 2_000);
    recovery.recovery_armored_pubkey = Some(pq_pubkey(2));

    let mut yubikey = blank("e-yubikey", kinds::YUBIKEY, 3_000);
    yubikey.piv_pubkey = Some(hex(&[0x11u8; 32]));
    yubikey.piv_serial = Some(0x0012_3456);
    yubikey.piv_slot = Some(0x95);

    let mut device_pq = blank("e-device-pq", kinds::DEVICE_PQ, 4_000);
    device_pq.recovery_armored_pubkey = Some(pq_pubkey(4));

    let mut passkey = blank("e-fido2", kinds::FIDO2, 5_000);
    passkey.fido2_credential_id = Some(hex(b"fixture-credential"));
    passkey.fido2_salt = Some(hex(&[0x22u8; 32]));
    passkey.fido2_rp_id = Some("ragewarden".into());

    let mut disabled = blank("e-disabled", kinds::SOFTWARE, 6_000);
    disabled.default_encrypt = false;
    disabled.recovery_armored_pubkey = Some(pq_pubkey(6));

    let mut malformed = blank("e-malformed", kinds::DEVICE_PQ, 7_000);
    malformed.recovery_armored_pubkey =
        Some("age1nukguzqzgkpd087j2ju3v54x9rdhzfq6gwms9cw35lvdwq3chpuq6xz32k".into());

    vec![
        software, recovery, yubikey, device_pq, passkey, disabled, malformed,
    ]
}

fn browser_passkey_registry() -> Vec<WireEntry> {
    let mut hmac_secret = blank("e-fido2", kinds::FIDO2, 5_000);
    hmac_secret.fido2_credential_id = Some(hex(b"fixture-credential"));
    hmac_secret.fido2_salt = Some(hex(&[0x22u8; 32]));
    hmac_secret.fido2_rp_id = Some("ragewarden".into());

    let mut prf = blank("e-browser-passkey", kinds::PASSKEY_PRF, 8_000);
    prf.display_name = "Browser passkey".into();
    prf.device_label = "Browser extension".into();
    prf.fido2_credential_id = Some(hex(b"browser-credential"));
    prf.fido2_salt = Some(hex(&[0x33u8; 32]));
    prf.fido2_rp_id = Some("ragewarden".into());

    vec![hmac_secret, prf]
}

#[test]
fn browser_passkey_prf_is_a_different_recipient_than_fido2_hmac() {
    let registry = browser_passkey_registry();

    let hmac = registry[0].to_recipient().expect("Fido2 decodes");
    assert!(
        matches!(hmac, Recipient::Fido2HmacSecret { .. }),
        "kind=Fido2 must stay fido2-hmac; ragedroid depends on it: {hmac:?}",
    );

    let prf = registry[1].to_recipient().expect("PasskeyPrf decodes");
    let Recipient::PasskeyPrf { ref label, .. } = prf else {
        panic!("kind=PasskeyPrf must decode to Recipient::PasskeyPrf, got {prf:?}");
    };
    assert_eq!(
        label, "Browser passkey",
        "the PRF label is the entry's displayName; a client shows it to the user",
    );

    let mut mistagged = registry[1].clone();
    mistagged.kind = kinds::FIDO2.into();
    assert!(matches!(
        mistagged.to_recipient(),
        Some(Recipient::Fido2HmacSecret { .. }),
    ));

    assert_ne!(
        fingerprint(&[prf]),
        fingerprint(&[mistagged.to_recipient().unwrap()]),
    );
}

#[test]
fn holding_one_prf_authenticator_never_reaches_the_other() {
    let registry = browser_passkey_registry();

    let nothing_local = policy::select_for_encrypt(&registry, &[], &LocalAuthenticators::none());
    assert!(nothing_local.recipients.is_empty());
    let mut holes: Vec<&str> = nothing_local
        .unreachable_authenticators()
        .map(|s| s.id.as_str())
        .collect();
    holes.sort_unstable();
    assert_eq!(holes, vec!["e-browser-passkey", "e-fido2"]);

    let browser = policy::select_for_encrypt(
        &registry,
        &[],
        &LocalAuthenticators::from_ids(["e-browser-passkey"]),
    );
    assert_eq!(fingerprint(&browser.recipients).len(), 1);
    assert!(matches!(
        browser.recipients[0],
        Recipient::PasskeyPrf { .. }
    ));
    assert_eq!(
        browser
            .unreachable_authenticators()
            .map(|s| s.id.as_str())
            .collect::<Vec<_>>(),
        vec!["e-fido2"],
    );
}

#[test]
fn passkey_prf_with_pq_pubkey_wraps_remotely_on_every_client() {
    let pk = ragewarden_core::recovery::generate()
        .expect("generate PQ key")
        .armored_pubkey;
    let mut entry = browser_passkey_registry()[1].clone();
    entry.recovery_armored_pubkey = Some(pk.as_str().to_string());

    let sel = policy::select_for_encrypt(&[entry.clone()], &[], &LocalAuthenticators::none());
    assert!(
        sel.skipped.is_empty(),
        "PRF-sealed PQ PasskeyPrf must not require local authenticator on remote clients: {:?}",
        sel.skipped
    );
    assert_eq!(sel.recipients.len(), 1);
    assert!(matches!(
        &sel.recipients[0],
        Recipient::SoftwarePassphrase { armored_pubkey } if armored_pubkey.as_str() == pk.as_str()
    ));
    let descs = entry.descriptors();
    assert_eq!(descs.len(), 1);
    assert!(
        descs[0].starts_with("mlkem1024x25519-sha512:"),
        "expected hybrid PQ descriptor, got {:?}",
        descs
    );
}

fn fingerprint(recipients: &[Recipient]) -> BTreeSet<String> {
    recipients
        .iter()
        .map(|r| match r {
            Recipient::YubiKeyPiv {
                public_key,
                serial,
                slot,
            } => format!("piv:{}:{serial}:{slot}", hex(public_key)),
            Recipient::YubiKeyPivP256 {
                public_key,
                serial,
                slot,
            } => format!("piv:{}:{serial}:{slot}", hex(public_key)),
            Recipient::Fido2HmacSecret {
                credential_id,
                salt,
                rp_id,
            } => format!("fido2:{}:{}:{rp_id}", hex(credential_id), hex(salt)),
            Recipient::PasskeyPrf {
                credential_id,
                salt,
                rp_id,
                label,
            } => format!(
                "passkey:{}:{}:{rp_id}:{label}",
                hex(credential_id),
                hex(salt)
            ),
            Recipient::SoftwarePassphrase { armored_pubkey } => {
                format!("software:{}", armored_pubkey.as_str())
            }
        })
        .collect()
}

fn legacy_rageterm(entries: &[WireEntry]) -> Vec<Recipient> {
    entries
        .iter()
        .filter_map(|e| e.to_recipient_if_active())
        .filter(|r| {
            !matches!(
                r,
                Recipient::Fido2HmacSecret { .. } | Recipient::PasskeyPrf { .. }
            )
        })
        .collect()
}

fn legacy_ragemanifest(entries: &[WireEntry]) -> Vec<Recipient> {
    entries
        .iter()
        .filter(|e| e.kind == kinds::SOFTWARE || e.kind == kinds::RECOVERY)
        .filter_map(|e| e.recovery_armored_pubkey.clone())
        .map(|armored| Recipient::SoftwarePassphrase {
            armored_pubkey: ragewarden_core::ArmoredAgeRecipient::from_trusted(armored),
        })
        .collect()
}

fn legacy_ragedroid(entries: &[WireEntry]) -> Vec<Recipient> {
    entries
        .iter()
        .filter(|e| e.default_encrypt)
        .filter(|e| e.kind != kinds::SOFTWARE)
        .filter_map(|e| e.to_recipient())
        .collect()
}

#[test]
fn the_three_legacy_filters_disagreed_on_one_registry() {
    let entries = fixture_registry();

    let term = fingerprint(&legacy_rageterm(&entries));
    let manifest = fingerprint(&legacy_ragemanifest(&entries));
    let droid = fingerprint(&legacy_ragedroid(&entries));

    assert_ne!(term, manifest, "fixture no longer exercises the divergence");
    assert_ne!(term, droid);
    assert_ne!(manifest, droid);

    let sw = format!("software:{}", pq_pubkey(1));
    let dev_pq = format!("software:{}", pq_pubkey(4));
    let disabled = format!("software:{}", pq_pubkey(6));
    assert!(!droid.contains(&sw));
    assert!(!manifest.contains(&dev_pq));
    assert!(!manifest.iter().any(|f| f.starts_with("piv:")));
    assert!(manifest.contains(&disabled));
    assert!(!term.contains(&disabled));
}

#[test]
fn policy_is_deterministic_across_order_json_hops_and_local_copies_except_the_reachable_prf() {
    let registry = fixture_registry();

    let mut terminal_local = blank("e-software", kinds::SOFTWARE, 1_000);
    terminal_local.device_label = "rageterm-laptop".into();
    terminal_local.recovery_armored_pubkey = Some(pq_pubkey(1));
    let rageterm = policy::select_for_encrypt(
        &registry,
        std::slice::from_ref(&terminal_local),
        &LocalAuthenticators::none(),
    );

    let serialized = serde_json::to_string(&WireDocument {
        schema: ragewarden_core::registry::SCHEMA_VERSION,
        entries: registry.clone(),
        revoked: Vec::new(),
        pair_acks: Vec::new(),
    })
    .unwrap();
    let hopped: WireDocument = serde_json::from_str(&serialized).unwrap();
    let ragemanifest = policy::select_for_encrypt(
        &hopped.entries,
        &[],
        &LocalAuthenticators::from_ids(["e-fido2"]),
    );

    let mut jni_order = registry.clone();
    jni_order.reverse();
    let ragedroid = policy::select_for_encrypt(
        &jni_order,
        &[],
        &LocalAuthenticators::from_ids(["e-device-pq"]),
    );

    let term = fingerprint(&rageterm.recipients);
    let manifest = fingerprint(&ragemanifest.recipients);
    let droid = fingerprint(&ragedroid.recipients);

    assert_eq!(term, droid, "route/order changed the recipient set");
    assert_eq!(
        rageterm.recipients, ragedroid.recipients,
        "recipient ORDER diverged; clients must wrap in the same sequence",
    );

    let extra: Vec<&String> = manifest.difference(&term).collect();
    assert_eq!(extra.len(), 1);
    assert!(extra[0].starts_with("fido2:"), "{}", extra[0]);
    assert!(term.difference(&manifest).next().is_none());

    for (name, sel) in [("rageterm", &rageterm), ("ragedroid", &ragedroid)] {
        let unreachable: Vec<&str> = sel
            .unreachable_authenticators()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(unreachable, vec!["e-fido2"], "{name}");
    }
    assert_eq!(ragemanifest.unreachable_authenticators().count(), 0);

    assert_eq!(
        term.len(),
        4,
        "software + recovery + yubikey + device_pq, {term:?}",
    );
    assert!(term.contains(&format!("software:{}", pq_pubkey(1))));
    assert!(term.contains(&format!("software:{}", pq_pubkey(2))));
    assert!(term.contains(&format!("software:{}", pq_pubkey(4))));
    assert!(term.iter().any(|x| x.starts_with("piv:")));
}

#[test]
fn the_only_divergence_is_a_named_reported_exception() {
    let entries = fixture_registry();

    let no_authenticator = policy::select_for_encrypt(&entries, &[], &LocalAuthenticators::none());
    let holds_passkey =
        policy::select_for_encrypt(&entries, &[], &LocalAuthenticators::from_ids(["e-fido2"]));

    let a = fingerprint(&no_authenticator.recipients);
    let b = fingerprint(&holds_passkey.recipients);

    let only_extra: Vec<&String> = b.difference(&a).collect();
    assert_eq!(only_extra.len(), 1);
    assert!(only_extra[0].starts_with("fido2:"));
    assert!(a.difference(&b).next().is_none());

    let unreachable: Vec<&str> = no_authenticator
        .unreachable_authenticators()
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(unreachable, vec!["e-fido2"]);
    assert_eq!(holds_passkey.unreachable_authenticators().count(), 0);
}

#[test]
fn every_skip_carries_a_reason() {
    let sel = policy::select_for_encrypt(&fixture_registry(), &[], &LocalAuthenticators::none());
    let mut by_id: Vec<(&str, SkipReason)> = sel
        .skipped
        .iter()
        .map(|s| (s.id.as_str(), s.reason))
        .collect();
    by_id.sort_by_key(|(id, _)| *id);
    assert_eq!(
        by_id,
        vec![
            ("e-disabled", SkipReason::DefaultEncryptOff),
            ("e-fido2", SkipReason::NoLocalAuthenticator),
            ("e-malformed", SkipReason::MalformedKeyMaterial),
        ],
    );
}

#[test]
fn policy_is_stable_across_a_json_round_trip_of_the_registry() {
    let doc = WireDocument {
        schema: ragewarden_core::registry::SCHEMA_VERSION,
        entries: fixture_registry(),
        revoked: Vec::new(),
        pair_acks: Vec::new(),
    };
    let json = serde_json::to_string(&doc).unwrap();
    let parsed: WireDocument = serde_json::from_str(&json).unwrap();

    let direct = policy::select_for_encrypt(&doc.entries, &[], &LocalAuthenticators::none());
    let hopped = policy::select_for_encrypt(&parsed.entries, &[], &LocalAuthenticators::none());
    assert_eq!(direct, hopped);
}

#[test]
fn wire_vectors_match_the_checked_in_file() {
    let entries = fixture_registry();
    let doc = WireDocument {
        schema: ragewarden_core::registry::SCHEMA_VERSION,
        entries: entries.clone(),
        revoked: Vec::new(),
        pair_acks: Vec::new(),
    };

    let browser = browser_passkey_registry();
    let browser_doc = WireDocument {
        schema: ragewarden_core::registry::SCHEMA_VERSION,
        entries: browser.clone(),
        revoked: Vec::new(),
        pair_acks: Vec::new(),
    };

    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
    struct Vectors {
        policy_version: u32,
        registry: WireDocument,
        no_local_authenticator: Selection,
        holds_fido2: Selection,
        browser_passkey_registry: WireDocument,
        browser_passkey_no_local_authenticator: Selection,
        browser_passkey_holds_prf: Selection,
    }

    let actual = Vectors {
        policy_version: policy::POLICY_VERSION,
        registry: doc,
        no_local_authenticator: policy::select_for_encrypt(
            &entries,
            &[],
            &LocalAuthenticators::none(),
        ),
        holds_fido2: policy::select_for_encrypt(
            &entries,
            &[],
            &LocalAuthenticators::from_ids(["e-fido2"]),
        ),
        browser_passkey_registry: browser_doc,
        browser_passkey_no_local_authenticator: policy::select_for_encrypt(
            &browser,
            &[],
            &LocalAuthenticators::none(),
        ),
        browser_passkey_holds_prf: policy::select_for_encrypt(
            &browser,
            &[],
            &LocalAuthenticators::from_ids(["e-browser-passkey"]),
        ),
    };

    let rendered = serde_json::to_string_pretty(&actual).unwrap() + "\n";

    if std::env::var_os("RAGEWARDEN_BLESS_VECTORS").is_some() {
        std::fs::create_dir_all("tests/vectors").unwrap();
        std::fs::write(VECTOR_PATH, &rendered).unwrap();
        return;
    }

    let on_disk = std::fs::read_to_string(VECTOR_PATH).unwrap_or_else(|e| {
        panic!("{VECTOR_PATH} missing ({e}); regenerate with RAGEWARDEN_BLESS_VECTORS=1")
    });
    let parsed: Vectors = serde_json::from_str(&on_disk)
        .unwrap_or_else(|e| panic!("{VECTOR_PATH} does not parse: {e}"));
    assert_eq!(
        parsed, actual,
        "{VECTOR_PATH} is stale; the ragedroid and ragemanifest conformance tests read it",
    );
}
