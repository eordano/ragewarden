use std::sync::Mutex;

use async_trait::async_trait;
use ragewarden_core::offline::{OFFLINE_ID_PREFIX, QueuedRequest, Recorder};
use ragewarden_core::sync::{
    self, Cipher, CipherEdit, HttpBody, HttpClient, HttpError, HttpResponse, Server, Session,
    SyncError, build_rage_cipher, cipher_name, create_cipher, create_folder, delete_folder,
    replay_request, set_folder_on, update_preserving,
};

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = Box::pin(fut);
    match Pin::new(&mut fut).as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("never wait"),
    }
}

fn server() -> Server {
    Server::self_hosted("https://bitwarden.example.test")
}

fn session() -> Session {
    Session {
        access_token: ragewarden_core::BearerToken::from_trusted("stub".into()),
        refresh_token: ragewarden_core::RefreshToken::from_trusted("refresh".into()),
        user_id: "00000000-0000-0000-0000-000000000000".into(),
        email: "test@example.com".into(),
        user_enc_key: vec![0x11; 32].into(),
        user_mac_key: vec![0x22; 32].into(),
        kdf: sync::KdfParams::pbkdf2(100),
        device_id: "test-device".into(),
    }
}

const BLOB: &str = "-----BEGIN AGE ENCRYPTED FILE-----\npayload\n-----END AGE ENCRYPTED FILE-----\n";

/// A saved `/sync` copy holding one item `c1` at revision `rev-1`, in folder `f1`.
fn saved(s: &Session) -> Vec<u8> {
    // The shape ragedroid saves: core's Cipher re-serialized (PascalCase keys).
    let cin = build_rage_cipher(s, "github", BLOB).unwrap();
    let mut c: Cipher = serde_json::from_value(serde_json::to_value(&cin).unwrap()).unwrap();
    c.id = Some("c1".into());
    c.revision_date = Some("rev-1".into());
    c.folder_id = Some("f1".into());
    c.organization_id = None;
    let folder_name = sync::encrypt_string(s, "work").unwrap();
    serde_json::to_vec(&serde_json::json!({
        "ciphers": [c],
        "folders": [{"Id": "f1", "Name": folder_name}],
        "organizations": [],
    }))
    .unwrap()
}

fn ciphers(raw: &[u8]) -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_slice(raw).unwrap();
    for c in v["ciphers"].as_array().unwrap() {
        let _: Cipher = serde_json::from_value(c.clone()).expect("patched copy parses as a Cipher");
    }
    v["ciphers"].as_array().unwrap().clone()
}

#[test]
fn an_edit_made_offline_is_kept_sealed_and_shows_in_the_saved_copy() {
    let s = session();
    let rec = Recorder::new(&server().api_url, &saved(&s)).unwrap();
    let edit: CipherEdit = serde_json::from_value(serde_json::json!({"name": "github work"})).unwrap();
    let out = block_on(update_preserving(&rec, &server(), &s, "c1", None, &edit)).expect("offline edit");
    assert_eq!(cipher_name(&s, &out).unwrap(), "github work");

    let (reqs, raw) = rec.finish();
    assert_eq!(reqs.len(), 1);
    let q = &reqs[0];
    assert_eq!((q.method.as_str(), q.path.as_str()), ("PUT", "/ciphers/c1"));
    assert_eq!(q.base_revision.as_deref(), Some("rev-1"));
    let body = q.body.as_deref().unwrap();
    assert!(!body.contains("github work"), "names travel encrypted");

    let list = ciphers(&raw);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["RevisionDate"], "rev-1", "server-only fields are kept");
    let patched: Cipher = serde_json::from_value(list[0].clone()).unwrap();
    assert_eq!(cipher_name(&s, &patched).unwrap(), "github work");
    assert_eq!(
        sync::extract_rage_blob(&s, &patched).unwrap().as_deref(),
        Some(BLOB),
        "the protected payload is untouched"
    );
}

#[test]
fn an_item_made_offline_gets_a_placeholder_id_and_no_revision_check() {
    let s = session();
    let rec = Recorder::new(&server().api_url, &saved(&s)).unwrap();
    let cin = build_rage_cipher(&s, "new one", BLOB).unwrap();
    let made = block_on(create_cipher(&rec, &server(), &s, &cin)).unwrap();
    let id = made.id.clone().unwrap();
    assert!(id.starts_with(OFFLINE_ID_PREFIX));
    let edit: CipherEdit = serde_json::from_value(serde_json::json!({"name": "renamed"})).unwrap();
    block_on(update_preserving(&rec, &server(), &s, &id, None, &edit)).unwrap();

    let (reqs, raw) = rec.finish();
    assert_eq!(reqs[0].offline_id.as_deref(), Some(id.as_str()));
    assert_eq!(reqs[1].path, format!("/ciphers/{id}"));
    assert_eq!(reqs[1].base_revision, None);
    assert!(!reqs[0].body.as_deref().unwrap().contains("encryptedFor\":null"));
    assert_eq!(ciphers(&raw).len(), 2);
}

#[test]
fn folder_moves_and_deletes_patch_the_saved_copy() {
    let s = session();
    let rec = Recorder::new(&server().api_url, &saved(&s)).unwrap();
    let f = block_on(create_folder(&rec, &server(), &s, "home")).unwrap();
    block_on(set_folder_on(&rec, &server(), &s, "c1", Some(&f.id))).unwrap();
    block_on(delete_folder(&rec, &server(), &s, "f1")).unwrap();
    let (reqs, raw) = rec.finish();
    let shape: Vec<_> = reqs.iter().map(|r| (r.method.as_str(), r.path.clone())).collect();
    assert_eq!(
        shape,
        vec![
            ("POST", "/folders".to_string()),
            ("PUT", "/ciphers/c1/partial".to_string()),
            ("DELETE", "/folders/f1".to_string()),
        ]
    );
    assert_eq!(ciphers(&raw)[0]["FolderId"], f.id.as_str());
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(v["folders"].as_array().unwrap().len(), 1);
}

#[test]
fn anything_but_item_and_folder_writes_needs_the_server() {
    let s = session();
    let rec = Recorder::new(&server().api_url, &saved(&s)).unwrap();
    let err = block_on(sync::fetch_vault(&rec, &server(), &s)).unwrap_err();
    assert!(matches!(err, SyncError::Http(HttpError::Transport(_))), "{err}");
    assert!(rec.finish().0.is_empty());
}

struct Server2 {
    revision: &'static str,
    sent: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl HttpClient for Server2 {
    async fn post(&self, u: &str, _b: HttpBody, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.sent.lock().unwrap().push(("POST".into(), u.into()));
        Ok(HttpResponse { status: 200, body: br#"{"id":"server-id"}"#.to_vec() })
    }
    async fn put(&self, u: &str, _b: HttpBody, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.sent.lock().unwrap().push(("PUT".into(), u.into()));
        Ok(HttpResponse { status: 200, body: br#"{"id":"c1"}"#.to_vec() })
    }
    async fn get(&self, u: &str, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        if self.revision.is_empty() {
            return Ok(HttpResponse { status: 404, body: Vec::new() });
        }
        assert!(u.ends_with("/api/ciphers/c1"), "{u}");
        Ok(HttpResponse {
            status: 200,
            body: format!(r#"{{"id":"c1","RevisionDate":"{}"}}"#, self.revision).into_bytes(),
        })
    }
    async fn delete(&self, u: &str, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.sent.lock().unwrap().push(("DELETE".into(), u.into()));
        Ok(HttpResponse { status: 200, body: Vec::new() })
    }
}

fn queued_edit() -> QueuedRequest {
    QueuedRequest {
        method: "PUT".into(),
        path: "/ciphers/c1".into(),
        body: Some("{}".into()),
        cipher_id: Some("c1".into()),
        base_revision: Some("rev-1".into()),
        offline_id: None,
    }
}

#[test]
fn replay_sends_a_change_whose_item_did_not_move() {
    let srv = Server2 { revision: "rev-1", sent: Mutex::new(Vec::new()) };
    block_on(replay_request(&srv, &server(), &session(), &queued_edit())).expect("sent");
    assert_eq!(srv.sent.lock().unwrap().len(), 1);
}

#[test]
fn replay_refuses_a_change_to_an_item_edited_or_deleted_elsewhere() {
    for revision in ["rev-2", ""] {
        let srv = Server2 { revision, sent: Mutex::new(Vec::new()) };
        let err = block_on(replay_request(&srv, &server(), &session(), &queued_edit())).unwrap_err();
        assert!(matches!(err, SyncError::Conflict(_)), "{err}");
        assert!(srv.sent.lock().unwrap().is_empty(), "nothing overwritten");
    }
}

#[test]
fn replay_refuses_requests_the_recorder_would_never_queue() {
    let srv = Server2 { revision: "rev-1", sent: Mutex::new(Vec::new()) };
    for (m, p) in [("PUT", "/accounts/keys"), ("GET", "/ciphers/c1"), ("PUT", "/ciphers/../x"), ("POST", "/ciphers/c1")] {
        let q = QueuedRequest { method: m.into(), path: p.into(), ..queued_edit() };
        assert!(block_on(replay_request(&srv, &server(), &session(), &q)).is_err(), "{m} {p}");
    }
    assert!(srv.sent.lock().unwrap().is_empty());
}
