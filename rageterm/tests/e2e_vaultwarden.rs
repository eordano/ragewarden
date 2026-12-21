use std::time::{SystemTime, UNIX_EPOCH};

mod support;

#[test]
fn round_trip_via_real_vaultwarden() {
    let rt = support::runtime();

    rt.block_on(async {
        let Some(vw) = support::start().await else {
            return;
        };
        let server_url = vw.url.clone();

        let server = ragewarden_core::sync::Server::self_hosted(&server_url);

        server.require_secure().expect("loopback http allowed");
        let http = support::client();

        let suffix = support::random_suffix();
        let email = format!("e2e-{suffix}@ragewarden.test");
        let password = "e2e-password-correct-horse-battery";

        eprintln!("[e2e] registering {email} on {server_url}");
        ragewarden_core::sync::register(&http, &server, &email, password, "e2e", 600_000)
            .await
            .expect("register");

        eprintln!("[e2e] logging in");
        let session =
            ragewarden_core::sync::login(&http, &server, &email, password, "rageterm-e2e-device")
                .await
                .expect("login");

        eprintln!("[e2e] generating recovery identity + encrypting payload");
        let generated = ragewarden_core::recovery::generate().expect("generate recovery");
        let plaintext = format!(
            "e2e-payload-{}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
            suffix,
        );
        let recipient = ragewarden_core::Recipient::SoftwarePassphrase {
            armored_pubkey: generated.armored_pubkey.clone(),
        };
        let blob = ragewarden_core::encrypt(plaintext.as_bytes(), &[recipient]).expect("encrypt");
        let armored = String::from_utf8(blob.0).unwrap();

        let item_name = format!("e2e-cipher-{suffix}");
        eprintln!("[e2e] building rage cipher `{item_name}` and POSTing");
        let cipher_in = ragewarden_core::sync::build_rage_cipher(&session, &item_name, &armored)
            .expect("build_rage_cipher");
        let saved = ragewarden_core::sync::create_cipher(&http, &server, &session, &cipher_in)
            .await
            .expect("create_cipher");
        let cipher_id = saved.id.clone().expect("server returned cipher id");
        eprintln!("[e2e] server stored cipher id={cipher_id}");

        eprintln!("[e2e] re-fetching vault");
        let vault = ragewarden_core::sync::fetch_vault(&http, &server, &session)
            .await
            .expect("fetch_vault");
        let our = vault
            .ciphers
            .iter()
            .find(|c| c.id.as_deref() == Some(cipher_id.as_str()))
            .expect("our cipher in vault");

        let blob_armored = ragewarden_core::sync::extract_rage_blob(&session, our)
            .expect("extract_rage_blob")
            .expect("rage:v1 field present");
        let blob = ragewarden_core::AgeBlob::from_bytes(blob_armored.into_bytes());

        eprintln!("[e2e] reconstructing identity from mnemonic + decrypting");
        let id =
            ragewarden_core::recovery::from_mnemonic(&generated.mnemonic).expect("from_mnemonic");
        let armored_secret = id.to_armored_secret();
        let sw = ragewarden_core::software_passphrase_identity(&armored_secret)
            .expect("software identity");
        let identities: Vec<Box<dyn ragewarden_core::Identity>> = vec![Box::new(sw)];
        let recovered = ragewarden_core::decrypt(&blob, &identities).expect("decrypt");
        assert_eq!(recovered.as_slice(), plaintext.as_bytes());

        eprintln!("[e2e] round-trip OK ({} bytes)", plaintext.len());
    });
}

#[test]
fn cross_frontend_interop_via_ragemanifest_snapshot() {
    let rt = support::runtime();

    rt.block_on(async {
        let Some(vw) = support::start().await else {
            return;
        };
        let server_url = vw.url.clone();

        let server = ragewarden_core::sync::Server::self_hosted(&server_url);
        let http = support::client();
        let suffix = support::random_suffix();
        let email = format!("e2e-interop-{suffix}@ragewarden.test");
        let password = "e2e-interop-correct-horse-battery";

        ragewarden_core::sync::register(&http, &server, &email, password, "e2e-interop", 600_000)
            .await
            .expect("register");
        let session = ragewarden_core::sync::login(
            &http,
            &server,
            &email,
            password,
            "rageterm-e2e-interop-device",
        )
        .await
        .expect("login");

        let generated = ragewarden_core::recovery::generate().expect("generate");
        let plaintext = format!("interop-{suffix}");
        let recipient = ragewarden_core::Recipient::SoftwarePassphrase {
            armored_pubkey: generated.armored_pubkey.clone(),
        };
        let blob = ragewarden_core::encrypt(plaintext.as_bytes(), &[recipient]).expect("encrypt");
        let armored = String::from_utf8(blob.0).unwrap();
        let cipher_in =
            ragewarden_core::sync::build_rage_cipher(&session, "interop-cipher", &armored)
                .expect("build");
        ragewarden_core::sync::create_cipher(&http, &server, &session, &cipher_in)
            .await
            .expect("create");

        let vault = ragewarden_core::sync::fetch_vault(&http, &server, &session)
            .await
            .expect("fetch");

        let snapshot = ragemanifest::snapshot::build_snapshot(&session, &vault);
        let interop = snapshot
            .ciphers
            .iter()
            .find(|c| c.name == "interop-cipher")
            .expect("ragemanifest snapshot sees the cipher");
        assert!(
            interop.rage,
            "ragemanifest snapshot must flag the cipher as rage-protected"
        );
        eprintln!("[e2e-interop] ragemanifest snapshot agrees with rageterm: {} cipher(s) total, our cipher rage={}", snapshot.ciphers.len(), interop.rage);
    });
}

#[test]
fn ragedroid_jni_wire_format_round_trip() {
    let rt = support::runtime();

    rt.block_on(async {
        let Some(vw) = support::start().await else {
            return;
        };
        let server_url = vw.url.clone();

        let server = ragewarden_core::sync::Server::self_hosted(&server_url);
        let http = support::client();
        let suffix = support::random_suffix();
        let email = format!("e2e-droid-{suffix}@ragewarden.test");
        let password = "e2e-droid-correct-horse-battery";

        ragewarden_core::sync::register(&http, &server, &email, password, "e2e-droid", 600_000)
            .await
            .expect("register");
        let session =
            ragewarden_core::sync::login(&http, &server, &email, password, "ragedroid-e2e-device")
                .await
                .expect("login");

        let credential_id = b"ragedroid-mock-credential";
        let salt = [0xab; 32];
        let prf_output = [0x77; 32];
        let recipient = ragewarden_core::Recipient::PasskeyPrf {
            credential_id: credential_id.to_vec(),
            salt,
            rp_id: "ragewarden".to_string(),
            label: "mock-passkey".to_string(),
        };
        let prf_table = vec![ragewarden_core::PrfEntry {
            rp_id: "ragewarden",
            credential_id,
            salt: &salt,
            prf_output: &prf_output,
        }];
        let plaintext = format!("ragedroid-jni-wire-format-{suffix}");
        let blob =
            ragewarden_core::encrypt_with_prf(plaintext.as_bytes(), &[recipient], &prf_table)
                .expect("encrypt");
        let armored = String::from_utf8(blob.0).unwrap();

        let cipher_in =
            ragewarden_core::sync::build_rage_cipher(&session, "droid-cipher", &armored)
                .expect("build cipher");
        let saved = ragewarden_core::sync::create_cipher(&http, &server, &session, &cipher_in)
            .await
            .expect("create cipher");
        let cipher_id = saved.id.clone().expect("server returned cipher id");
        eprintln!("[droid-e2e] server stored cipher id={cipher_id}");

        let vault = ragewarden_core::sync::fetch_vault(&http, &server, &session)
            .await
            .expect("fetch vault");
        let our = vault
            .ciphers
            .iter()
            .find(|c| c.id.as_deref() == Some(cipher_id.as_str()))
            .expect("our cipher");
        let blob_armored = ragewarden_core::sync::extract_rage_blob(&session, our)
            .expect("extract")
            .expect("rage:v1 field present");
        let blob = ragewarden_core::AgeBlob::from_bytes(blob_armored.into_bytes());

        struct MockPrfIdentity {
            prf: [u8; 32],
        }
        impl ragewarden_core::Identity for MockPrfIdentity {
            fn try_unwrap_stanza(
                &self,
                stanza: &ragewarden_core::Stanza,
            ) -> Result<Option<ragewarden_core::FileKey>, ragewarden_core::IdentityError>
            {
                if stanza.tag != "webauthn-prf-v1" {
                    return Ok(None);
                }
                let fk = ragewarden_core::stanza_format::decrypt_webauthn_prf_with_prf(
                    stanza, &self.prf,
                )
                .map_err(|e| ragewarden_core::IdentityError::Crypto(e.to_string()))?;
                Ok(Some(fk))
            }
            fn display(&self) -> &str {
                "mock-passkey"
            }
        }
        let identities: Vec<Box<dyn ragewarden_core::Identity>> =
            vec![Box::new(MockPrfIdentity { prf: prf_output })];
        let recovered = ragewarden_core::decrypt(&blob, &identities).expect("decrypt");
        assert_eq!(recovered.as_slice(), plaintext.as_bytes());
        eprintln!(
            "[droid-e2e] webauthn-prf wire format round-trip OK ({} bytes)",
            plaintext.len()
        );
    });
}

#[test]
fn batch_pair_accept_and_reencrypt_preserve_fields_history_and_conflict_guard() {
    use std::process::Command;

    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use ragewarden_core::history::load_history;
    use ragewarden_core::pairing::PairingPayload;
    use ragewarden_core::registry::{WireEntry, kinds, update_document};
    use ragewarden_core::sync::{
        self, CipherDraft, CipherEdit, Server, SyncError, build_cipher, build_rage_cipher,
        create_cipher, decrypt_cipher_string, extract_rage_blob, fetch_vault, login, register,
        rewrap_preserving, update_cipher_if, update_preserving,
    };
    use ragewarden_core::{
        AgeBlob, HybridPqIdentity, Identity, Recipient, decrypt, encrypt_prepared,
        prepare_recipients,
    };

    let rt = support::runtime();
    rt.block_on(async {
        let Some(vw) = support::start().await else {
            return;
        };
        let server = Server::self_hosted(&vw.url);
        let http = support::client();
        let suffix = support::random_suffix();
        let email = format!("e2e-batch-{suffix}@ragewarden.test");
        let password = "e2e-batch-correct-horse-battery";

        register(&http, &server, &email, password, "e2e-batch", 600_000)
            .await
            .expect("register");
        let session = login(&http, &server, &email, password, "rageterm-e2e-batch")
            .await
            .expect("login");

        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_dir = tmp.path().join("ragewarden");
        std::fs::create_dir_all(&cfg_dir).unwrap();

        let session_json = serde_json::json!({
            "version": 1,
            "server": server,
            "email": session.email,
            "user_id": session.user_id,
            "access_token": session.access_token.expose(),
            "refresh_token": session.refresh_token.expose(),
            "user_enc_key_b64": B64.encode(&session.user_enc_key),
            "user_mac_key_b64": B64.encode(&session.user_mac_key),
            "kdf_iterations": session.kdf.iterations,
            "kdf_type": session.kdf.kdf,
            "device_id": session.device_id,
        });
        std::fs::write(
            cfg_dir.join("session.json"),
            serde_json::to_vec_pretty(&session_json).unwrap(),
        )
        .unwrap();

        let id1 = HybridPqIdentity::generate();
        let id2 = HybridPqIdentity::generate();
        std::fs::write(
            cfg_dir.join("identity.age"),
            id1.to_armored_secret().expose_secret().as_bytes(),
        )
        .unwrap();

        let entry1 = WireEntry {
            id: format!("term-{suffix}"),
            kind: kinds::SOFTWARE.into(),
            display_name: "Terminal".into(),
            device_label: "test-host".into(),
            created_at: 1_700_000_000_000,
            default_encrypt: true,
            piv_pubkey: None,
            piv_serial: None,
            piv_slot: None,
            fido2_credential_id: None,
            fido2_rp_id: None,
            fido2_salt: None,
            recovery_armored_pubkey: Some(id1.armored_pubkey().as_str().to_string()),
            attestation_public_key: None,
        };
        let entry2 = WireEntry {
            id: format!("phone-{suffix}"),
            kind: kinds::DEVICE_PQ.into(),
            display_name: "PairedPhone".into(),
            device_label: "PairedPhone".into(),
            created_at: 1_700_000_001_000,
            default_encrypt: true,
            piv_pubkey: None,
            piv_serial: None,
            piv_slot: None,
            fido2_credential_id: None,
            fido2_rp_id: None,
            fido2_salt: None,
            recovery_armored_pubkey: Some(id2.armored_pubkey().as_str().to_string()),
            attestation_public_key: None,
        };
        let init_vault = fetch_vault(&http, &server, &session).await.unwrap();
        let e1 = entry1.clone();
        let e2 = entry2.clone();
        update_document(&http, &server, &session, Some(init_vault), move |d| {
            d.entries = vec![e1.clone(), e2.clone()];
            true
        })
        .await
        .expect("publish registry");

        let prep_id1 = prepare_recipients(&[Recipient::SoftwarePassphrase {
            armored_pubkey: id1.armored_pubkey(),
        }])
        .unwrap();

        let login_blob = encrypt_prepared(b"login-secret-00", &prep_id1, &[]).unwrap();
        let login_draft = CipherDraft {
            login: true,
            name: "batch-item-00".into(),
            notes: Some("keep-these-notes".into()),
            username: Some("alice@example.com".into()),
            uris: vec!["https://example.com/login".into()],
            favorite: true,
            ..CipherDraft::default()
        };
        let login_cipher = create_cipher(
            &http,
            &server,
            &session,
            &build_cipher(&session, &login_draft, Some(&String::from_utf8(login_blob.0).unwrap()))
                .unwrap(),
        )
        .await
        .expect("create login cipher");
        let login_id = login_cipher.id.clone().unwrap();

        let total_items = 10usize;
        for i in 1..total_items {
            let name = format!("batch-item-{i:02}");
            let pt = format!("batch-secret-{i:02}-{suffix}");
            let blob = encrypt_prepared(pt.as_bytes(), &prep_id1, &[]).unwrap();
            let cin =
                build_rage_cipher(&session, &name, &String::from_utf8(blob.0).unwrap()).unwrap();
            create_cipher(&http, &server, &session, &cin)
                .await
                .expect("create note cipher");
        }

        let bin = env!("CARGO_BIN_EXE_rageterm");
        let pair_uri = PairingPayload::from_entry(&entry2).to_uri();

        let out = Command::new(bin)
            .args(["pair", "accept", &pair_uri])
            .env("RAGEWARDEN_CONFIG_DIR", &cfg_dir)
            .output()
            .expect("run rageterm pair accept");
        assert!(
            out.status.success(),
            "pair accept failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let pair_stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            pair_stdout.contains("re-wrapped 10"),
            "expected `re-wrapped 10` in stdout, got:\n{pair_stdout}"
        );

        let vault_after_pair = fetch_vault(&http, &server, &session).await.unwrap();
        let ids1: Vec<Box<dyn Identity>> = vec![Box::new(id1.clone())];
        let ids2: Vec<Box<dyn Identity>> = vec![Box::new(id2.clone())];

        let lc = vault_after_pair
            .ciphers
            .iter()
            .find(|c| c.id.as_deref() == Some(login_id.as_str()))
            .expect("login cipher present");
        assert_eq!(lc.cipher_type, 1);
        assert!(lc.favorite);
        assert_eq!(
            decrypt_cipher_string(&session, lc, lc.notes.as_ref().unwrap()).unwrap(),
            "keep-these-notes"
        );
        let login_block = lc.login.as_ref().unwrap();
        assert_eq!(
            decrypt_cipher_string(&session, lc, login_block.username.as_ref().unwrap()).unwrap(),
            "alice@example.com"
        );
        let lblob = extract_rage_blob(&session, lc).unwrap().unwrap();
        assert_eq!(
            decrypt(&AgeBlob::from_bytes(lblob.as_bytes().to_vec()), &ids1)
                .unwrap()
                .as_slice(),
            b"login-secret-00"
        );
        assert_eq!(
            decrypt(&AgeBlob::from_bytes(lblob.into_bytes()), &ids2)
                .unwrap()
                .as_slice(),
            b"login-secret-00"
        );

        let mut checked = 0usize;
        for c in &vault_after_pair.ciphers {
            if let Ok(name) = sync::cipher_name(&session, c) {
                if let Some(num) = name.strip_prefix("batch-item-") {
                    let b = extract_rage_blob(&session, c).unwrap().unwrap();
                    let pt = decrypt(&AgeBlob::from_bytes(b.into_bytes()), &ids2).unwrap();
                    let expected = if num == "00" {
                        "login-secret-00".to_string()
                    } else {
                        format!("batch-secret-{num}-{suffix}")
                    };
                    assert_eq!(pt.as_slice(), expected.as_bytes());
                    let hist =
                        load_history(&session, &vault_after_pair, c.id.as_deref().unwrap())
                            .unwrap();
                    assert_eq!(hist.len(), 1, "expected 1 history revision for {name}");
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, total_items);

        let out_idem = Command::new(bin)
            .args(["pair", "accept", &pair_uri])
            .env("RAGEWARDEN_CONFIG_DIR", &cfg_dir)
            .output()
            .expect("run second pair accept");
        assert!(out_idem.status.success());
        let idem_stdout = String::from_utf8_lossy(&out_idem.stdout);
        assert!(
            idem_stdout.contains("re-wrapped 0") && idem_stdout.contains("10 already included"),
            "expected idempotent pair accept summary, got:\n{idem_stdout}"
        );

        //    Vaultwarden enforces `lastKnownRevisionDate` at 1-second granularity on PUT,
        //    and `update_preserving_at` additionally compares exact sub-second revisions.
        let stale_rev = lc.revision_date.clone().expect("revision_date");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        update_preserving(
            &http,
            &server,
            &session,
            &login_id,
            None,
            &CipherEdit {
                notes: Some("newer-from-sibling".into()),
                ..CipherEdit::default()
            },
        )
        .await
        .expect("sibling edit");
        let stale_cin = rewrap_preserving(&session, lc, "STALE-OVERWRITE").unwrap();
        let server_conflict = update_cipher_if(
            &http,
            &server,
            &session,
            &login_id,
            &stale_cin,
            Some("2020-01-01T00:00:00.000000Z"),
        )
        .await;
        assert!(
            matches!(server_conflict, Err(SyncError::Conflict(_))),
            "expected server Conflict on stale lastKnownRevisionDate, got {server_conflict:?}"
        );
        let client_conflict = sync::update_preserving_at(
            &http,
            &server,
            &session,
            &login_id,
            Some("STALE-OVERWRITE"),
            &CipherEdit::default(),
            Some(&stale_rev),
        )
        .await;
        assert!(
            matches!(client_conflict, Err(SyncError::Conflict(_))),
            "expected Conflict on sub-second stale revision, got {client_conflict:?}"
        );

        let out_re = Command::new(bin)
            .args(["reencrypt", "--all", "--yes"])
            .env("RAGEWARDEN_CONFIG_DIR", &cfg_dir)
            .output()
            .expect("run rageterm reencrypt --all --yes");
        assert!(
            out_re.status.success(),
            "reencrypt --all failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out_re.stdout),
            String::from_utf8_lossy(&out_re.stderr)
        );
        let re_stdout = String::from_utf8_lossy(&out_re.stdout);
        assert!(
            re_stdout.contains("re-encrypted 10"),
            "expected `re-encrypted 10` in stdout, got:\n{re_stdout}"
        );

        let vault_final = fetch_vault(&http, &server, &session).await.unwrap();
        let lc_final = vault_final
            .ciphers
            .iter()
            .find(|c| c.id.as_deref() == Some(login_id.as_str()))
            .unwrap();
        assert_eq!(
            decrypt_cipher_string(&session, lc_final, lc_final.notes.as_ref().unwrap()).unwrap(),
            "newer-from-sibling",
            "batched reencrypt must preserve concurrent sibling edits"
        );
        for c in &vault_final.ciphers {
            if let Ok(name) = sync::cipher_name(&session, c) {
                if name.starts_with("batch-item-") {
                    let hist =
                        load_history(&session, &vault_final, c.id.as_deref().unwrap()).unwrap();
                    assert_eq!(hist.len(), 2, "expected 2 history revisions for {name}");
                }
            }
        }
    });
}

#[test]
fn one_scan_bidirectional_pairing_and_forgery_rejection() {
    use std::process::Command;

    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use ragewarden_core::pairing::{PairingAck, PairingPayload, PairingSession};
    use ragewarden_core::registry::{WireEntry, extract_document, kinds, update_document};
    use ragewarden_core::sync::{
        self, Server, build_rage_cipher, create_cipher, fetch_vault, login, register,
    };
    use ragewarden_core::{
        HybridPqIdentity, Recipient, decrypt, encrypt_prepared, prepare_recipients,
    };

    let rt = support::runtime();
    rt.block_on(async {
        let Some(vw) = support::start().await else {
            return;
        };
        let server = Server::self_hosted(&vw.url);
        let http = support::client();
        let suffix = support::random_suffix();
        let email = format!("onescan-{suffix}@ragewarden.test");
        let master_password = format!("onescan-pw-{suffix}-XYZ!");

        register(&http, &server, &email, &master_password, "OneScan E2E", 600_000)
            .await
            .expect("register");
        let session = login(&http, &server, &email, &master_password, "onescan-e2e")
            .await
            .expect("login");

        let cfg_a = tempfile::tempdir().unwrap();
        let session_json = serde_json::json!({
            "version": 1,
            "server": server,
            "email": session.email,
            "user_id": session.user_id,
            "access_token": session.access_token.expose(),
            "refresh_token": session.refresh_token.expose(),
            "user_enc_key_b64": B64.encode(&session.user_enc_key),
            "user_mac_key_b64": B64.encode(&session.user_mac_key),
            "kdf_iterations": session.kdf.iterations,
            "kdf_type": session.kdf.kdf,
            "device_id": session.device_id,
        });
        std::fs::write(
            cfg_a.path().join("session.json"),
            serde_json::to_vec_pretty(&session_json).unwrap(),
        )
        .unwrap();

        let id_a = HybridPqIdentity::generate();
        let id_b = HybridPqIdentity::generate();
        let id_evil = HybridPqIdentity::generate();
        std::fs::write(
            cfg_a.path().join("identity.age"),
            id_a.to_armored_secret().expose_secret().as_bytes(),
        )
        .unwrap();

        let entry_a = WireEntry {
            id: format!("dev-a-{suffix}"),
            kind: kinds::SOFTWARE.into(),
            display_name: "DeviceA".into(),
            device_label: "DeviceA".into(),
            created_at: 1_700_000_000_000,
            default_encrypt: true,
            piv_pubkey: None,
            piv_serial: None,
            piv_slot: None,
            fido2_credential_id: None,
            fido2_rp_id: None,
            fido2_salt: None,
            recovery_armored_pubkey: Some(id_a.armored_pubkey().as_str().to_string()),
            attestation_public_key: None,
        };
        let entry_b = WireEntry {
            id: format!("dev-b-{suffix}"),
            kind: kinds::DEVICE_PQ.into(),
            display_name: "DeviceB".into(),
            device_label: "DeviceB".into(),
            created_at: 1_700_000_001_000,
            default_encrypt: true,
            piv_pubkey: None,
            piv_serial: None,
            piv_slot: None,
            fido2_credential_id: None,
            fido2_rp_id: None,
            fido2_salt: None,
            recovery_armored_pubkey: Some(id_b.armored_pubkey().as_str().to_string()),
            attestation_public_key: None,
        };
        let entry_evil = WireEntry {
            id: format!("dev-evil-{suffix}"),
            kind: kinds::SOFTWARE.into(),
            display_name: "RogueDevice".into(),
            device_label: "RogueDevice".into(),
            created_at: 1_700_000_002_000,
            default_encrypt: true,
            piv_pubkey: None,
            piv_serial: None,
            piv_slot: None,
            fido2_credential_id: None,
            fido2_rp_id: None,
            fido2_salt: None,
            recovery_armored_pubkey: Some(id_evil.armored_pubkey().as_str().to_string()),
            attestation_public_key: None,
        };

        // Publish A, B, and a rogue attacker entry (AM1: phished master password) to server.
        let init_vault = fetch_vault(&http, &server, &session).await.unwrap();
        let (ea, eb, ee) = (entry_a.clone(), entry_b.clone(), entry_evil.clone());
        update_document(&http, &server, &session, Some(init_vault), move |d| {
            d.entries = vec![ea.clone(), eb.clone(), ee.clone()];
            true
        })
        .await
        .expect("publish registry");

        // Device A holds secret-from-A.
        let prep_a = prepare_recipients(&[Recipient::SoftwarePassphrase {
            armored_pubkey: id_a.armored_pubkey(),
        }])
        .unwrap();
        let blob_a = encrypt_prepared(b"secret-from-A", &prep_a, &[]).unwrap();
        create_cipher(
            &http,
            &server,
            &session,
            &build_rage_cipher(&session, "from-A", &String::from_utf8(blob_a.0).unwrap()).unwrap(),
        )
        .await
        .expect("create from-A");

        // Device B starts a single-use PairingSession with ephemeral 256-bit nonce (never sent to server).
        let fp_b = entry_b.fingerprint();
        let (mut session_b, nonce_b) = PairingSession::start(&entry_b.id, &fp_b, 1_000);
        let qr_uri_b = PairingPayload::from_entry(&entry_b)
            .with_nonce(&nonce_b)
            .to_uri();

        // AM1 Attacker (knows master password, does NOT know nonce_b) injects a forged ack for RogueDevice.
        let forged = PairingAck::sign(
            &entry_b.id,
            &fp_b,
            &entry_evil.id,
            &entry_evil.fingerprint(),
            1_700_000_005_000,
            &[0x99u8; 32],
        )
        .unwrap();
        update_document(&http, &server, &session, None, move |d| {
            d.add_pair_ack(forged.clone(), 1_700_000_005_000)
        })
        .await
        .expect("inject forged ack");

        // Device B polls: MUST reject the AM1 forged ack and remain active!
        let v1 = fetch_vault(&http, &server, &session).await.unwrap();
        let d1 = extract_document(&session, &v1).unwrap().unwrap();
        assert!(
            session_b.try_accept_from_document(&d1, &[], 5_000).is_none(),
            "AM1 forged ack must be rejected"
        );
        assert!(session_b.is_active());

        // Device A scans Device B's QR ONCE (`rageterm pair accept <qr_uri_b>`).
        let bin = env!("CARGO_BIN_EXE_rageterm");
        let out = Command::new(bin)
            .args(["pair", "accept", &qr_uri_b])
            .env("RAGEWARDEN_CONFIG_DIR", cfg_a.path())
            .output()
            .expect("run rageterm pair accept");
        assert!(
            out.status.success(),
            "pair accept failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("authenticated 1-scan acknowledgment"),
            "expected 1-scan ack confirmation, got:\n{stdout}"
        );

        // Device B polls again: accepts A's genuine HMAC-SHA512 ack in 1 scan and immediately wipes nonce!
        let v2 = fetch_vault(&http, &server, &session).await.unwrap();
        let d2 = extract_document(&session, &v2).unwrap().unwrap();
        let accepted = session_b
            .try_accept_from_document(&d2, &[], 10_000)
            .expect("B must accept A's authentic 1-scan ack");
        assert_eq!(accepted.id, entry_a.id);
        assert_eq!(accepted.fingerprint(), entry_a.fingerprint());
        assert!(!session_b.is_active(), "nonce must be wiped after single-use accept");
        // Replay must fail.
        assert!(session_b.try_accept_from_document(&d2, &[], 11_000).is_none());

        // Verify Device B can already decrypt Device A's item `from-A`!
        let cipher_a = v2
            .ciphers
            .iter()
            .find(|c| sync::cipher_name(&session, c).ok().as_deref() == Some("from-A"))
            .expect("from-A cipher");
        let blob_a_after = sync::extract_rage_blob(&session, cipher_a).unwrap().unwrap();
        let ids_b: Vec<Box<dyn ragewarden_core::Identity>> = vec![Box::new(id_b)];
        let pt = decrypt(&ragewarden_core::AgeBlob::from_bytes(blob_a_after.into_bytes()), &ids_b)
            .expect("Device B decrypts Device A's secret after 1 scan");
        assert_eq!(pt.as_slice(), b"secret-from-A");
    });
}
