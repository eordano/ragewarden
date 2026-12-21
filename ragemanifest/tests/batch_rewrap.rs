use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Instant;

use async_trait::async_trait;
use ragemanifest::batch_rewrap::{
    BatchRewrapError, BatchRewrapItem, BatchRewrapOpts, batch_rewrap_items,
};
use ragemanifest::snapshot::{
    LocalIdentityInventory, PreparedInventory, assess_rage_header_prepared,
};
use ragewarden_core::bitwarden::{derive_master_key, encrypt_type2, make_user_key};
use ragewarden_core::history::{DOC_FIELD_NAME, HistoryDoc, MARKER_NAME};
use ragewarden_core::sync::{
    self, Cipher, CipherField, CipherIn, CipherLogin, HttpBody, HttpClient, HttpError,
    HttpResponse, SecureNote, Server, Session, Vault, build_rage_cipher,
};
use ragewarden_core::{
    AgeBlob, HybridPqIdentity, Identity, Recipient, Type2EncString, decrypt as core_decrypt,
    encrypt_prepared, prepare_recipients,
};
use zeroize::Zeroizing;

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = Box::pin(fut);
    loop {
        match Pin::new(&mut fut).as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => continue,
        }
    }
}

fn make_session() -> Session {
    let master = derive_master_key("hunter2", "test@example.com", 100);
    let user_key = make_user_key(&master);
    Session {
        access_token: ragewarden_core::BearerToken::from_trusted("access-stub".into()),
        refresh_token: ragewarden_core::RefreshToken::from_trusted("refresh-stub".into()),
        user_id: "00000000-0000-0000-0000-000000000000".into(),
        email: "test@example.com".into(),
        user_enc_key: user_key.enc_key.to_vec().into(),
        user_mac_key: user_key.mac_key.to_vec().into(),
        kdf: ragewarden_core::sync::KdfParams::pbkdf2(100),
        device_id: "test-device".into(),
    }
}

fn type2(s: &str, session: &Session) -> Type2EncString {
    let enc: [u8; 32] = session.user_enc_key[..].try_into().unwrap();
    let mac: [u8; 32] = session.user_mac_key[..].try_into().unwrap();
    Type2EncString::from_trusted(encrypt_type2(s.as_bytes(), &enc, &mac))
}

fn cipher_from_in(id: &str, rev: &str, cipher_in: CipherIn) -> Cipher {
    let mut val = serde_json::to_value(&cipher_in).expect("serialize CipherIn");
    let obj = val.as_object_mut().expect("object");
    obj.insert("id".into(), serde_json::Value::String(id.into()));
    obj.insert("revisionDate".into(), serde_json::Value::String(rev.into()));
    serde_json::from_value(val).expect("deserialize Cipher")
}

fn make_empty_history_cipher(id: &str, rev: &str, session: &Session) -> Cipher {
    let hist_json = serde_json::to_string(&HistoryDoc::default()).unwrap();
    Cipher {
        id: Some(id.into()),
        revision_date: Some(rev.into()),
        cipher_type: 2,
        name: type2(MARKER_NAME, session),
        secure_note: Some(SecureNote { note_type: 0 }),
        fields: Some(vec![CipherField {
            name: type2(DOC_FIELD_NAME, session),
            value: Some(type2(&hist_json, session)),
            field_type: 1,
            extra: Default::default(),
        }]),
        ..Default::default()
    }
}

struct MockVaultServer {
    state: Mutex<MockServerState>,
}

struct MockServerState {
    ciphers: Vec<Cipher>,
    sync_gets: usize,
    cipher_puts: HashMap<String, usize>,
    history_puts: usize,
    history_id: String,
    conflict_ids: Vec<String>,
}

impl MockVaultServer {
    fn new(ciphers: Vec<Cipher>, history_id: &str) -> Self {
        Self {
            state: Mutex::new(MockServerState {
                ciphers,
                sync_gets: 0,
                cipher_puts: HashMap::new(),
                history_puts: 0,
                history_id: history_id.to_string(),
                conflict_ids: Vec::new(),
            }),
        }
    }

    fn force_conflict_on(&self, id: &str) {
        self.state.lock().unwrap().conflict_ids.push(id.to_string());
    }

    fn cipher_by_id(&self, id: &str) -> Option<Cipher> {
        self.state
            .lock()
            .unwrap()
            .ciphers
            .iter()
            .find(|c| c.id.as_deref() == Some(id))
            .cloned()
    }
}

#[async_trait]
impl HttpClient for MockVaultServer {
    async fn post(
        &self,
        url: &str,
        body: HttpBody,
        _headers: &[(String, String)],
    ) -> Result<HttpResponse, HttpError> {
        let raw = match body {
            HttpBody::Json(b) | HttpBody::Form(b) => b,
        };
        let mut st = self.state.lock().unwrap();
        if url.ends_with("/ciphers") {
            let mut v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            let new_id = format!("created-{}", st.ciphers.len() + 1);
            v.as_object_mut()
                .unwrap()
                .insert("id".into(), serde_json::Value::String(new_id.clone()));
            v.as_object_mut().unwrap().insert(
                "revisionDate".into(),
                serde_json::Value::String("2026-12-05T00:00:01Z".into()),
            );
            let c: Cipher = serde_json::from_value(v.clone()).unwrap();
            st.ciphers.push(c);
            st.history_puts += 1;
            return Ok(HttpResponse {
                status: 200,
                body: serde_json::to_vec(&v).unwrap(),
            });
        }
        Ok(HttpResponse {
            status: 404,
            body: b"{}".to_vec(),
        })
    }

    async fn put(
        &self,
        url: &str,
        body: HttpBody,
        _headers: &[(String, String)],
    ) -> Result<HttpResponse, HttpError> {
        let raw = match body {
            HttpBody::Json(b) | HttpBody::Form(b) => b,
        };
        let id = url.rsplit('/').next().unwrap_or("").to_string();
        let mut st = self.state.lock().unwrap();
        if st.conflict_ids.contains(&id) {
            return Ok(HttpResponse {
                status: 400,
                body: br#"{"message":"Cipher is out of date"}"#.to_vec(),
            });
        }
        let mut v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("id".into(), serde_json::Value::String(id.clone()));
        v.as_object_mut().unwrap().insert(
            "revisionDate".into(),
            serde_json::Value::String("2026-12-05T00:00:02Z".into()),
        );
        let updated: Cipher = serde_json::from_value(v.clone()).unwrap();
        if let Some(slot) = st
            .ciphers
            .iter_mut()
            .find(|c| c.id.as_deref() == Some(id.as_str()))
        {
            *slot = updated;
        }
        if id == st.history_id {
            st.history_puts += 1;
        } else {
            *st.cipher_puts.entry(id).or_insert(0) += 1;
        }
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(&v).unwrap(),
        })
    }

    async fn get(
        &self,
        url: &str,
        _headers: &[(String, String)],
    ) -> Result<HttpResponse, HttpError> {
        let mut st = self.state.lock().unwrap();
        if url.contains("/sync") {
            st.sync_gets += 1;
            let body = serde_json::to_vec(&serde_json::json!({
                "ciphers": st.ciphers,
                "folders": [],
                "profile": { "organizations": [] }
            }))
            .unwrap();
            return Ok(HttpResponse { status: 200, body });
        }
        Ok(HttpResponse {
            status: 404,
            body: b"{}".to_vec(),
        })
    }

    async fn delete(
        &self,
        _url: &str,
        _headers: &[(String, String)],
    ) -> Result<HttpResponse, HttpError> {
        Ok(HttpResponse {
            status: 200,
            body: b"{}".to_vec(),
        })
    }
}

#[test]
fn batch_rewrap_uses_one_sync_n_puts_and_one_history_write() {
    let session = make_session();
    let server = Server::self_hosted("https://vault.example.test");

    let sw_id = HybridPqIdentity::from_seed([11u8; 32]);
    let new_device_id = HybridPqIdentity::from_seed([22u8; 32]);

    let initial_recipients = [Recipient::SoftwarePassphrase {
        armored_pubkey: sw_id.armored_pubkey(),
    }];
    let prepared_init = prepare_recipients(&initial_recipients).unwrap();

    let mut ciphers = Vec::new();
    let mut items = Vec::new();

    for i in 0..18 {
        let id = format!("rage-{i}");
        let secret = format!("hunter2-secret-{i}");
        let blob = encrypt_prepared(secret.as_bytes(), &prepared_init, &[]).unwrap();
        let armored = String::from_utf8(blob.0).unwrap();
        let cin = build_rage_cipher(&session, &format!("Item {i}"), &armored).unwrap();
        ciphers.push(cipher_from_in(&id, "rev-1", cin));
        items.push(BatchRewrapItem {
            id,
            expected_revision: Some("rev-1".into()),
            is_rage: true,
            primary_field: None,
        });
    }

    for i in 0..2 {
        let id = format!("card-{i}");
        let mut fields = BTreeMap::new();
        fields.insert(
            "number".to_string(),
            Zeroizing::new(format!("4111-0000-0000-000{i}").into_bytes()),
        );
        fields.insert("code".to_string(), Zeroizing::new(format!("90{i}").into_bytes()));
        let payload = ragewarden_core::protected::seal(3, &fields).unwrap();
        let blob = encrypt_prepared(&payload, &prepared_init, &[]).unwrap();
        let armored = String::from_utf8(blob.0).unwrap();
        let mut draft = sync::CipherDraft {
            name: format!("Card {i}"),
            protected_fields: vec!["code".into(), "number".into()],
            ..Default::default()
        };
        draft.card = Some(BTreeMap::from([("brand".into(), "Visa".into())]));
        let cin = sync::build_cipher(&session, &draft, Some(&armored)).unwrap();
        ciphers.push(cipher_from_in(&id, "rev-1", cin));
        items.push(BatchRewrapItem {
            id,
            expected_revision: Some("rev-1".into()),
            is_rage: true,
            primary_field: None,
        });
    }

    for i in 0..5 {
        let id = format!("plain-{i}");
        ciphers.push(Cipher {
            id: Some(id.clone()),
            revision_date: Some("rev-1".into()),
            cipher_type: 1,
            name: type2(&format!("Plain {i}"), &session),
            login: Some(CipherLogin {
                username: Some(type2(&format!("user{i}"), &session)),
                password: Some(type2(&format!("plain-pass-{i}"), &session)),
                ..Default::default()
            }),
            ..Default::default()
        });
        items.push(BatchRewrapItem {
            id,
            expected_revision: Some("rev-1".into()),
            is_rage: false,
            primary_field: Some("password".into()),
        });
    }

    ciphers.push(make_empty_history_cipher("hist-doc-1", "rev-h1", &session));

    let client = MockVaultServer::new(ciphers, "hist-doc-1");

    let new_recipients = vec![
        Recipient::SoftwarePassphrase {
            armored_pubkey: sw_id.armored_pubkey(),
        },
        Recipient::SoftwarePassphrase {
            armored_pubkey: new_device_id.armored_pubkey(),
        },
    ];

    let res = block_on(batch_rewrap_items(
        &client,
        &server,
        &session,
        &items,
        sw_id.to_armored_secret(),
        &new_recipients,
        &BatchRewrapOpts::default(),
        1_700_000_000_000,
    ))
    .expect("batch_rewrap_items");

    assert_eq!(res.updated.len(), 25);
    assert!(res.skipped_not_software.is_empty());
    assert!(res.failed.is_empty(), "unexpected failures: {:?}", res.failed);

    {
        let st = client.state.lock().unwrap();
        assert_eq!(st.sync_gets, 1, "must download /sync exactly ONCE");
        assert_eq!(
            st.cipher_puts.len(),
            25,
            "must PUT each of the 25 items once"
        );
        assert!(st.cipher_puts.values().all(|&n| n == 1));
        assert_eq!(
            st.history_puts, 1,
            "must batch all 20 prior blobs into ONE history PUT"
        );
    }

    let new_ids: Vec<Box<dyn Identity>> = vec![Box::new(new_device_id)];
    for i in 0..18 {
        let c = client.cipher_by_id(&format!("rage-{i}")).unwrap();
        let blob = sync::extract_rage_blob(&session, &c).unwrap().unwrap();
        let pt = core_decrypt(&AgeBlob::from_bytes(blob.into_bytes()), &new_ids).unwrap();
        assert_eq!(pt.as_slice(), format!("hunter2-secret-{i}").as_bytes());
    }
    for i in 0..2 {
        let c = client.cipher_by_id(&format!("card-{i}")).unwrap();
        let blob = sync::extract_rage_blob(&session, &c).unwrap().unwrap();
        let pt = core_decrypt(&AgeBlob::from_bytes(blob.into_bytes()), &new_ids).unwrap();
        let opened = ragewarden_core::protected::open(3, &pt).unwrap();
        assert_eq!(
            opened.get("number").unwrap().as_slice(),
            format!("4111-0000-0000-000{i}").as_bytes()
        );
        assert_eq!(
            opened.get("code").unwrap().as_slice(),
            format!("90{i}").as_bytes()
        );
    }
    for i in 0..5 {
        let c = client.cipher_by_id(&format!("plain-{i}")).unwrap();
        assert!(
            c.login.as_ref().unwrap().password.is_none(),
            "plain login password must be cleared from Type-2 once protected"
        );
        let blob = sync::extract_rage_blob(&session, &c).unwrap().unwrap();
        let pt = core_decrypt(&AgeBlob::from_bytes(blob.into_bytes()), &new_ids).unwrap();
        assert_eq!(pt.as_slice(), format!("plain-pass-{i}").as_bytes());
    }

    let hist_cipher = client.cipher_by_id("hist-doc-1").unwrap();
    let hist_vault = Vault {
        ciphers: vec![hist_cipher],
        folders: Vec::new(),
        organizations: Vec::new(),
    };
    let hist_state = ragewarden_core::history::read_history(&session, &hist_vault, None).unwrap();
    let total_entries: usize = hist_state.doc.entries.values().map(Vec::len).sum();
    assert_eq!(total_entries, 20);
}

#[test]
fn batch_rewrap_enforces_drop_guard_conflict_skip_and_prf_refusal() {
    let session = make_session();
    let server = Server::self_hosted("https://vault.example.test");

    let sw_id = HybridPqIdentity::from_seed([31u8; 32]);
    let other_id = HybridPqIdentity::from_seed([32u8; 32]);
    let new_id = HybridPqIdentity::from_seed([33u8; 32]);

    let blob_drop = encrypt_prepared(
        b"drop-protected",
        &prepare_recipients(&[
            Recipient::SoftwarePassphrase {
                armored_pubkey: sw_id.armored_pubkey(),
            },
            Recipient::SoftwarePassphrase {
                armored_pubkey: other_id.armored_pubkey(),
            },
        ])
        .unwrap(),
        &[],
    )
    .unwrap();
    let c_drop = cipher_from_in(
        "drop-1",
        "rev-1",
        build_rage_cipher(&session, "DropGuard", &String::from_utf8(blob_drop.0).unwrap()).unwrap(),
    );

    let blob_ok = encrypt_prepared(
        b"ok-secret",
        &prepare_recipients(&[Recipient::SoftwarePassphrase {
            armored_pubkey: sw_id.armored_pubkey(),
        }])
        .unwrap(),
        &[],
    )
    .unwrap();
    let armored_ok = String::from_utf8(blob_ok.0).unwrap();
    let c_stale = cipher_from_in(
        "stale-1",
        "rev-2",
        build_rage_cipher(&session, "Stale", &armored_ok).unwrap(),
    );

    let blob_hw = encrypt_prepared(
        b"hw-only",
        &prepare_recipients(&[Recipient::YubiKeyPiv {
            public_key: [9u8; 32],
            serial: 1,
            slot: 0x9a,
        }])
        .unwrap(),
        &[],
    )
    .unwrap();
    let c_hw = cipher_from_in(
        "hw-1",
        "rev-1",
        build_rage_cipher(&session, "HwOnly", &String::from_utf8(blob_hw.0).unwrap()).unwrap(),
    );

    let c_server_conflict = cipher_from_in(
        "srv-conflict-1",
        "rev-1",
        build_rage_cipher(&session, "SrvConflict", &armored_ok).unwrap(),
    );

    let c_good = cipher_from_in(
        "good-1",
        "rev-1",
        build_rage_cipher(&session, "Good", &armored_ok).unwrap(),
    );

    let mut c_multi = cipher_from_in(
        "multi-bad-1",
        "rev-1",
        build_rage_cipher(&session, "MultiBad", &armored_ok).unwrap(),
    );
    c_multi.fields.get_or_insert_with(Vec::new).push(CipherField {
        name: type2("rage:fields", &session),
        value: Some(type2(r#"["notes","extra"]"#, &session)),
        field_type: 1,
        extra: Default::default(),
    });

    let c_hist = make_empty_history_cipher("hist-1", "rev-h1", &session);

    let client = MockVaultServer::new(
        vec![
            c_drop,
            c_stale,
            c_hw,
            c_server_conflict,
            c_good,
            c_multi,
            c_hist,
        ],
        "hist-1",
    );
    client.force_conflict_on("srv-conflict-1");

    let prf_err = block_on(batch_rewrap_items(
        &client,
        &server,
        &session,
        &[],
        sw_id.to_armored_secret(),
        &[Recipient::PasskeyPrf {
            credential_id: vec![1, 2, 3],
            salt: [4u8; 32],
            rp_id: "example.test".into(),
            label: "pk".into(),
        }],
        &BatchRewrapOpts::default(),
        1000,
    ))
    .unwrap_err();
    assert!(matches!(prf_err, BatchRewrapError::NeedsPrf));
    assert_eq!(client.state.lock().unwrap().sync_gets, 0);

    let items = vec![
        BatchRewrapItem {
            id: "drop-1".into(),
            expected_revision: Some("rev-1".into()),
            is_rage: true,
            primary_field: None,
        },
        BatchRewrapItem {
            id: "stale-1".into(),
            expected_revision: Some("rev-1".into()),
            is_rage: true,
            primary_field: None,
        },
        BatchRewrapItem {
            id: "hw-1".into(),
            expected_revision: Some("rev-1".into()),
            is_rage: true,
            primary_field: None,
        },
        BatchRewrapItem {
            id: "srv-conflict-1".into(),
            expected_revision: Some("rev-1".into()),
            is_rage: true,
            primary_field: None,
        },
        BatchRewrapItem {
            id: "good-1".into(),
            expected_revision: Some("rev-1".into()),
            is_rage: true,
            primary_field: None,
        },
        BatchRewrapItem {
            id: "multi-bad-1".into(),
            expected_revision: Some("rev-1".into()),
            is_rage: true,
            primary_field: None,
        },
    ];

    let target_recipients = vec![
        Recipient::SoftwarePassphrase {
            armored_pubkey: sw_id.armored_pubkey(),
        },
        Recipient::SoftwarePassphrase {
            armored_pubkey: new_id.armored_pubkey(),
        },
    ];

    let res = block_on(batch_rewrap_items(
        &client,
        &server,
        &session,
        &items,
        sw_id.to_armored_secret(),
        &target_recipients,
        &BatchRewrapOpts::default(),
        2000,
    ))
    .expect("batch");

    assert_eq!(res.updated, vec!["good-1".to_string()]);
    assert_eq!(res.skipped_not_software, vec!["hw-1".to_string()]);
    let fail_codes: HashMap<&str, Option<&str>> = res
        .failed
        .iter()
        .map(|f| (f.id.as_str(), f.code.as_deref()))
        .collect();
    assert_eq!(fail_codes.get("drop-1"), Some(&Some("would_drop")));
    assert_eq!(fail_codes.get("stale-1"), Some(&Some("conflict")));
    assert_eq!(fail_codes.get("srv-conflict-1"), Some(&Some("conflict")));
    assert_eq!(fail_codes.get("multi-bad-1"), Some(&Some("multi_field")));

    let hist_cipher = client.cipher_by_id("hist-1").unwrap();
    let hist_vault = Vault {
        ciphers: vec![hist_cipher],
        folders: Vec::new(),
        organizations: Vec::new(),
    };
    let hist_state = ragewarden_core::history::read_history(&session, &hist_vault, None).unwrap();
    assert_eq!(hist_state.doc.entries.len(), 1);
    assert!(hist_state.doc.entries.contains_key("good-1"));
}

#[test]
fn bench_assess_rage_header_500_items() {
    let id1 = HybridPqIdentity::from_seed([1u8; 32]);
    let id2 = HybridPqIdentity::from_seed([2u8; 32]);
    let recipients = [
        Recipient::SoftwarePassphrase {
            armored_pubkey: id1.armored_pubkey(),
        },
        Recipient::SoftwarePassphrase {
            armored_pubkey: id2.armored_pubkey(),
        },
        Recipient::YubiKeyPiv {
            public_key: [9u8; 32],
            serial: 11541777,
            slot: 0x9a,
        },
    ];
    let prepared_r = prepare_recipients(&recipients).expect("prepare");
    let blobs: Vec<String> = (0..500)
        .map(|i| {
            let msg = format!("secret-password-{i}");
            let b = encrypt_prepared(msg.as_bytes(), &prepared_r, &[]).expect("encrypt");
            String::from_utf8(b.0).expect("utf-8")
        })
        .collect();

    let inv = LocalIdentityInventory {
        software_armored_pubkeys: vec![id2.armored_pubkey().into_inner()],
        ..Default::default()
    };
    let prepared_inv = PreparedInventory::from_inventory(&inv);

    for b in &blobs {
        let a = assess_rage_header_prepared(b, &prepared_inv);
        assert!(a.decryptable);
        assert_eq!(a.recipient_count, 3);
    }

    let rounds = 5;
    let mut best_us = u128::MAX;
    for _ in 0..rounds {
        let t0 = Instant::now();
        let mut count = 0usize;
        for b in &blobs {
            let a = assess_rage_header_prepared(b, &prepared_inv);
            if a.decryptable {
                count += a.recipient_count;
            }
        }
        let elapsed_us = t0.elapsed().as_micros();
        assert_eq!(count, 500 * 3);
        best_us = best_us.min(elapsed_us);
    }
    eprintln!("[BENCH] assess_rage_header_prepared 500 items (3 stanzas each): best = {best_us} us");
}
