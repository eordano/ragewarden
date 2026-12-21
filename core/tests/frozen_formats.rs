//! Verifies that all retired/legacy formats (age v1, legacy PEM armor,
//! classical X25519, scrypt, mlkem768, mlkem1024x25519-sha256,
//! ragedroid-keystore-v1/v2, 3-arg PRF, piv-x25519 v1) are strictly rejected,
//! while every current CNSA 2.0 `ragewarden.org/v2` stanza format round-trips
//! cleanly.

use base64::{Engine, engine::general_purpose::STANDARD as B64_STD};
use ragewarden_core::container;
use ragewarden_core::stanza_format::{
    PivStanzaKind, TAG_FIDO2_HMAC, TAG_WEBAUTHN_PRF_V1, decrypt_fido2_hmac_with_prf,
    decrypt_piv_ec_p256_with_ecdh_share, decrypt_piv_x25519_with_ecdh_share,
    decrypt_webauthn_prf_with_prf, piv_ec_p256_ephemeral_pub, piv_stanza_kind,
    piv_x25519_ephemeral_pub,
};
use ragewarden_core::{
    AgeBlob, FileKey, HybridPqIdentity, Identity, IdentityError, PrfEntry, Recipient, Stanza,
    decrypt, decrypt_with_passphrase, encrypt, encrypt_with_passphrase, encrypt_with_prf,
    prf_requests_for, rewrap,
};

struct PivX25519 {
    secret: [u8; 32],
}

impl Identity for PivX25519 {
    fn try_unwrap_stanza(&self, s: &Stanza) -> Result<Option<FileKey>, IdentityError> {
        if piv_stanza_kind(s) != Some(PivStanzaKind::X25519V2) {
            return Ok(None);
        }
        let eph = piv_x25519_ephemeral_pub(s).map_err(|e| IdentityError::Crypto(e.to_string()))?;
        let secret = x25519_dalek::StaticSecret::from(self.secret);
        let own = *x25519_dalek::PublicKey::from(&secret).as_bytes();
        let share = secret.diffie_hellman(&x25519_dalek::PublicKey::from(eph));
        decrypt_piv_x25519_with_ecdh_share(s, share.as_bytes(), &own)
            .map(Some)
            .map_err(|e| IdentityError::Crypto(e.to_string()))
    }
    fn display(&self) -> &str {
        "piv x25519"
    }
}

struct PivP256 {
    secret: [u8; 32],
    pubkey: Vec<u8>,
}

impl Identity for PivP256 {
    fn try_unwrap_stanza(&self, s: &Stanza) -> Result<Option<FileKey>, IdentityError> {
        if piv_stanza_kind(s) != Some(PivStanzaKind::P256) {
            return Ok(None);
        }
        let eph = piv_ec_p256_ephemeral_pub(s).map_err(|e| IdentityError::Crypto(e.to_string()))?;
        let sk = p256::SecretKey::from_slice(&self.secret).unwrap();
        let pk = p256::PublicKey::from_sec1_bytes(&eph).unwrap();
        let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
        let share: [u8; 32] = shared.raw_secret_bytes().as_slice().try_into().unwrap();
        decrypt_piv_ec_p256_with_ecdh_share(s, &share, &self.pubkey)
            .map(Some)
            .map_err(|e| IdentityError::Crypto(e.to_string()))
    }
    fn display(&self) -> &str {
        "piv p256"
    }
}

struct Prf {
    output: [u8; 32],
}

impl Identity for Prf {
    fn try_unwrap_stanza(&self, s: &Stanza) -> Result<Option<FileKey>, IdentityError> {
        let r = match s.tag.as_str() {
            TAG_WEBAUTHN_PRF_V1 => decrypt_webauthn_prf_with_prf(s, &self.output),
            TAG_FIDO2_HMAC => decrypt_fido2_hmac_with_prf(s, &self.output),
            _ => return Ok(None),
        };
        r.map(Some)
            .map_err(|e| IdentityError::Crypto(e.to_string()))
    }
    fn display(&self) -> &str {
        "prf"
    }
}

#[test]
fn retired_and_legacy_formats_are_strictly_refused() {
    let id = HybridPqIdentity::generate();
    let ids: Vec<Box<dyn Identity>> = vec![Box::new(id.clone())];

    let raw_v1 = AgeBlob::from_bytes(
        b"age-encryption.org/v1\n-> X25519 AAAA\nBBBB\n--- CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\nDDDD".to_vec(),
    );
    let err = decrypt(&raw_v1, &ids).unwrap_err();
    assert!(err.to_string().contains("age-encryption.org/v1"), "got {err}");

    let armored_v1 = AgeBlob::from_bytes(container::armor(raw_v1.as_bytes()));
    let err = decrypt(&armored_v1, &ids).unwrap_err();
    assert!(err.to_string().contains("age-encryption.org/v1"), "got {err}");

    let valid_blob = encrypt(
        b"hello",
        &[Recipient::SoftwarePassphrase {
            armored_pubkey: id.armored_pubkey(),
        }],
    )
    .unwrap();
    let bin = container::unarmor(valid_blob.as_bytes()).unwrap();
    let b64 = B64_STD.encode(&*bin);
    let legacy_armor = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\n{}\n-----END AGE ENCRYPTED FILE-----\n",
        b64.as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(decrypt(&AgeBlob::from_bytes(legacy_armor.into_bytes()), &ids).is_err());

    let fk = container::generate_file_key();
    let retired_stanzas = [
        ("X25519", vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"], "X25519"),
        ("scrypt", vec!["AAAAAAAAAAAAAAAAAAAAAA", "18"], "scrypt"),
        ("mlkem768x25519", vec!["AAAA"], "mlkem768"),
        ("mlkem1024x25519-sha256", vec!["AAAA", "BBBB"], "mlkem1024x25519-sha256"),
        ("ragedroid-keystore-v1", vec!["NNQXILLBNRUWC4Y", "ArMQAmhzFvmQDMDOnmwie+ipgr4cPsVHpBreviKJ26r1"], "ragedroid-keystore"),
        ("ragedroid-keystore-v2", vec!["NNQXILLBNRUWC4Y", "ArMQAmhzFvmQDMDOnmwie+ipgr4cPsVHpBreviKJ26r1"], "ragedroid-keystore"),
        ("piv-p256", vec!["8T/vPvqVmKKiP8dWv2iP6LvX9s+VKLuu87REJojwqzE", "gtqzKg"], "piv-p256 X25519 v1"),
        ("webauthn-prf-v1", vec!["Y3JlZA", "ragewarden.example", "PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw"], "4 arguments"),
        ("fido2-hmac", vec!["Y3JlZA", "PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw", "ragewarden.example"], "4 arguments"),
    ];

    for (tag, args, expected) in retired_stanzas {
        let stanza = Stanza {
            tag: tag.into(),
            args: args.into_iter().map(String::from).collect(),
            body: vec![0u8; 48],
        };
        let blob = container::seal(b"never-open", &[stanza], &fk).unwrap();
        let err = decrypt(&blob, &ids).unwrap_err();
        assert!(
            err.to_string().contains(expected),
            "tag `{tag}`: expected error containing `{expected}`, got `{err}`"
        );
    }
}

#[test]
fn v2_container_round_trips_all_current_stanza_formats() {
    use p256::elliptic_curve::sec1::ToSec1Point;

    let pq_id = HybridPqIdentity::generate();
    let piv_secret = [0x5au8; 32];
    let piv_pub = *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(piv_secret))
        .as_bytes();
    let p256_secret = [0x21u8; 32];
    let p256_pub = p256::SecretKey::from_slice(&p256_secret)
        .unwrap()
        .public_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    let prf_cred = b"v2-cred".to_vec();
    let prf_salt = [0x3cu8; 32];
    let prf_output = [0x77u8; 32];
    let fido_cred = b"fido-cred".to_vec();
    let fido_output = [0x88u8; 32];

    let recipients = vec![
        Recipient::SoftwarePassphrase {
            armored_pubkey: pq_id.armored_pubkey(),
        },
        Recipient::YubiKeyPiv {
            public_key: piv_pub,
            serial: 1,
            slot: 0x9a,
        },
        Recipient::YubiKeyPivP256 {
            public_key: p256_pub.clone(),
            serial: 2,
            slot: 0x9d,
        },
        Recipient::PasskeyPrf {
            credential_id: prf_cred.clone(),
            salt: prf_salt,
            rp_id: "ragewarden.example".into(),
            label: "v2".into(),
        },
        Recipient::Fido2HmacSecret {
            credential_id: fido_cred.clone(),
            salt: prf_salt,
            rp_id: "ragewarden.example".into(),
        },
    ];
    let reqs = prf_requests_for(&recipients);
    assert_eq!(reqs.len(), 2);
    let table = [
        PrfEntry {
            rp_id: &reqs[0].rp_id,
            credential_id: &reqs[0].credential_id,
            salt: &reqs[0].salt,
            prf_output: &prf_output,
        },
        PrfEntry {
            rp_id: &reqs[1].rp_id,
            credential_id: &reqs[1].credential_id,
            salt: &reqs[1].salt,
            prf_output: &fido_output,
        },
    ];
    let blob = encrypt_with_prf(b"cnsa-2.0-multi", &recipients, &table).unwrap();
    assert!(
        blob.as_str()
            .unwrap()
            .starts_with("-----BEGIN RAGEWARDEN ENCRYPTED FILE-----")
    );

    for id in [
        Box::new(pq_id) as Box<dyn Identity>,
        Box::new(PivX25519 { secret: piv_secret }),
        Box::new(PivP256 {
            secret: p256_secret,
            pubkey: p256_pub,
        }),
        Box::new(Prf { output: prf_output }),
        Box::new(Prf {
            output: fido_output,
        }),
    ] {
        assert_eq!(
            decrypt(&blob, &[id]).unwrap().as_slice(),
            b"cnsa-2.0-multi"
        );
    }

    let pp_blob = encrypt_with_passphrase(b"passphrase-payload", "correct-horse").unwrap();
    assert_eq!(
        decrypt_with_passphrase(&pp_blob, "correct-horse")
            .unwrap()
            .as_slice(),
        b"passphrase-payload"
    );
}

#[test]
fn rewrap_rotates_secret_to_fresh_recipient_key() {
    let old_id = HybridPqIdentity::generate();
    let new_id = HybridPqIdentity::generate();
    let old_blob = encrypt(
        b"rotate-me",
        &[Recipient::SoftwarePassphrase {
            armored_pubkey: old_id.armored_pubkey(),
        }],
    )
    .unwrap();
    let new_blob = rewrap(
        &old_blob,
        &[Box::new(old_id.clone())],
        &[Recipient::SoftwarePassphrase {
            armored_pubkey: new_id.armored_pubkey(),
        }],
        &[],
    )
    .unwrap();
    assert_eq!(
        decrypt(&new_blob, &[Box::new(new_id) as Box<dyn Identity>])
            .unwrap()
            .as_slice(),
        b"rotate-me"
    );
    assert!(decrypt(&new_blob, &[Box::new(old_id) as Box<dyn Identity>]).is_err());
}
