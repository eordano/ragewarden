use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use ragewarden_core::registry::{self, MARKER_NAME, WireDocument, WireEntry, kinds};
use ragewarden_core::sync::{
    self, Cipher, CipherEdit, HttpBody, HttpClient, HttpError, HttpResponse, Server, Session,
    SyncError, build_meta_cipher, build_rage_cipher, update_preserving_at,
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

/// Answers each request with the next scripted reply for its method and path.
struct Script {
    replies: Mutex<VecDeque<(&'static str, String, u16, Vec<u8>)>>,
    log: Mutex<Vec<(String, String, Option<serde_json::Value>)>>,
}

impl Script {
    fn new(r: Vec<(&'static str, &str, u16, Vec<u8>)>) -> Self {
        Self {
            replies: Mutex::new(r.into_iter().map(|(m, p, s, b)| (m, p.to_string(), s, b)).collect()),
            log: Mutex::new(Vec::new()),
        }
    }
    fn next(&self, m: &str, url: &str, body: Option<HttpBody>) -> Result<HttpResponse, HttpError> {
        let json = body.map(|b| match b {
            HttpBody::Json(v) | HttpBody::Form(v) => serde_json::from_slice(&v).unwrap_or(serde_json::Value::Null),
        });
        self.log.lock().unwrap().push((m.into(), url.into(), json));
        let mut q = self.replies.lock().unwrap();
        let (em, ep, status, body) = q.pop_front().unwrap_or_else(|| panic!("unexpected {m} {url}"));
        assert_eq!(em, m, "{url}");
        assert!(url.contains(&ep), "{m} {url}, expected {ep}");
        Ok(HttpResponse { status, body })
    }
    fn sent(&self, method: &str) -> Vec<serde_json::Value> {
        self.log.lock().unwrap().iter().filter(|(m, _, _)| m == method).filter_map(|(_, _, b)| b.clone()).collect()
    }
}

#[async_trait]
impl HttpClient for Script {
    async fn post(&self, u: &str, b: HttpBody, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.next("POST", u, Some(b))
    }
    async fn put(&self, u: &str, b: HttpBody, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.next("PUT", u, Some(b))
    }
    async fn get(&self, u: &str, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.next("GET", u, None)
    }
    async fn delete(&self, u: &str, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.next("DELETE", u, None)
    }
}

const BLOB: &str = "-----BEGIN RAGEWARDEN ENCRYPTED FILE-----\np\n-----END RAGEWARDEN ENCRYPTED FILE-----\n";
const OUT_OF_DATE: &[u8] = br#"{"message":"The client copy of this cipher is out of date. Resync the client and try again."}"#;

fn item(s: &Session, rev: &str) -> Vec<u8> {
    let cin = build_rage_cipher(s, "github", BLOB).unwrap();
    let mut c: Cipher = serde_json::from_value(serde_json::to_value(&cin).unwrap()).unwrap();
    c.id = Some("c1".into());
    c.revision_date = Some(rev.into());
    serde_json::to_vec(&c).unwrap()
}

#[test]
fn an_edit_made_from_a_stale_copy_is_refused_before_anything_is_written() {
    let s = session();
    let http = Script::new(vec![("GET", "/ciphers/c1", 200, item(&s, "rev-2"))]);
    let err = block_on(update_preserving_at(&http, &server(), &s, "c1", Some(BLOB), &CipherEdit::default(), Some("rev-1")))
        .unwrap_err();
    assert!(matches!(err, SyncError::Conflict(_)), "{err}");
    assert!(http.sent("PUT").is_empty());
}

#[test]
fn every_update_names_the_revision_it_read_and_a_refusal_is_a_conflict() {
    let s = session();
    let http = Script::new(vec![
        ("GET", "/ciphers/c1", 200, item(&s, "rev-1")),
        ("PUT", "/ciphers/c1", 400, OUT_OF_DATE.to_vec()),
    ]);
    let err = block_on(update_preserving_at(&http, &server(), &s, "c1", Some(BLOB), &CipherEdit::default(), Some("rev-1")))
        .unwrap_err();
    assert!(sync::is_conflict(&err), "{err}");
    assert_eq!(http.sent("PUT")[0]["lastKnownRevisionDate"], "rev-1");
}

fn entry(id: &str) -> WireEntry {
    serde_json::from_value(serde_json::json!({
        "id": id, "kind": kinds::SOFTWARE, "displayName": id, "deviceLabel": "d", "createdAt": 1,
        "recoveryArmoredPubkey": format!("age1{id}"),
    }))
    .unwrap()
}

fn registry_cipher(s: &Session, id: &str, rev: &str, doc: &WireDocument) -> serde_json::Value {
    let cin = build_meta_cipher(s, MARKER_NAME, &serde_json::to_string(doc).unwrap()).unwrap();
    let mut c: Cipher = serde_json::from_value(serde_json::to_value(&cin).unwrap()).unwrap();
    c.id = Some(id.into());
    c.revision_date = Some(rev.into());
    serde_json::to_value(&c).unwrap()
}

fn sync_of(ciphers: Vec<serde_json::Value>) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"ciphers": ciphers, "folders": []})).unwrap()
}

#[test]
fn a_registry_write_that_raced_another_device_is_redone_on_its_copy() {
    let s = session();
    let ours = WireDocument { entries: vec![entry("a")], ..WireDocument::default() };
    let theirs = WireDocument { entries: vec![entry("a"), entry("b")], ..WireDocument::default() };
    let http = Script::new(vec![
        ("GET", "/sync", 200, sync_of(vec![registry_cipher(&s, "m1", "r1", &ours)])),
        ("PUT", "/ciphers/m1", 400, OUT_OF_DATE.to_vec()),
        ("GET", "/sync", 200, sync_of(vec![registry_cipher(&s, "m1", "r2", &theirs)])),
        ("PUT", "/ciphers/m1", 200, serde_json::to_vec(&registry_cipher(&s, "m1", "r3", &theirs)).unwrap()),
    ]);
    let mut calls = 0;
    let doc = block_on(registry::update_document(&http, &server(), &s, None, |d| {
        calls += 1;
        d.publish(&[entry("c")]).0
    }))
    .unwrap();
    assert_eq!(calls, 2);
    let ids: Vec<_> = doc.entries.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["a", "b", "c"], "the other device's entry survives");
    let puts = http.sent("PUT");
    assert_eq!(puts[0]["lastKnownRevisionDate"], "r1");
    assert_eq!(puts[1]["lastKnownRevisionDate"], "r2");
}

#[test]
fn two_registries_are_refused_rather_than_one_picked() {
    let s = session();
    let d = WireDocument::default();
    let http = Script::new(vec![(
        "GET",
        "/sync",
        200,
        sync_of(vec![registry_cipher(&s, "m1", "r1", &d), registry_cipher(&s, "m2", "r1", &d)]),
    )]);
    let err = block_on(registry::update_document(&http, &server(), &s, None, |_| true)).unwrap_err();
    assert!(err.to_string().contains("2 recipient registries"), "{err}");
    assert!(http.sent("PUT").is_empty());
}

#[test]
fn an_unchanged_registry_is_not_written() {
    let s = session();
    let d = WireDocument { entries: vec![entry("a")], ..WireDocument::default() };
    let http = Script::new(vec![("GET", "/sync", 200, sync_of(vec![registry_cipher(&s, "m1", "r1", &d)]))]);
    block_on(registry::update_document(&http, &server(), &s, None, |doc| doc.publish(&[entry("a")]).0)).unwrap();
    assert!(http.sent("PUT").is_empty());
}
