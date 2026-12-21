//! Writes made without a network.
//!
//! The ordinary write functions in [`crate::sync`] run against a [`Recorder`]
//! instead of the network. It answers `GET /ciphers/{id}` from the saved
//! `/sync` copy, keeps every write request exactly as the core built it (so
//! secrets stay sealed: Type-2 under the account keys, the rage blob to its
//! recipients), and patches the saved copy so the change shows at once. The
//! kept requests are sent later, in order, by [`crate::sync::replay_request`].

use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::sync::{HttpBody, HttpClient, HttpError, HttpResponse};

/// Ids given to items and folders made offline; replaced by the server's ids
/// when their creation is replayed.
pub const OFFLINE_ID_PREFIX: &str = "offline-";

/// One write waiting for the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedRequest {
    /// `POST`, `PUT` or `DELETE`.
    pub method: String,
    /// Relative to the api base, e.g. `/ciphers/{id}`.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The item this request changes, when it changes one.
    #[serde(rename = "cipherId", default, skip_serializing_if = "Option::is_none")]
    pub cipher_id: Option<String>,
    /// The item's server revision the change was made against. When set, the
    /// request is refused at replay if the server's revision has moved.
    #[serde(rename = "baseRevision", default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    /// The placeholder id a `POST` gave its new item or folder.
    #[serde(rename = "offlineId", default, skip_serializing_if = "Option::is_none")]
    pub offline_id: Option<String>,
}

impl QueuedRequest {
    /// Only item and folder writes are ever queued.
    pub fn is_replayable(&self) -> bool {
        let methods = matches!(self.method.as_str(), "POST" | "PUT" | "DELETE");
        let segs: Vec<&str> = self.path.split('/').collect();
        let shape = match segs.as_slice() {
            ["", "ciphers"] | ["", "folders"] => self.method == "POST",
            ["", "ciphers", id] | ["", "folders", id] => self.method != "POST" && is_id(id),
            ["", "ciphers", id, "partial"] => self.method == "PUT" && is_id(id),
            _ => false,
        };
        methods && shape
    }
}

fn is_id(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// An [`HttpClient`] that never touches the network.
pub struct Recorder {
    api_base: String,
    vault: Mutex<Value>,
    recorded: Mutex<Vec<QueuedRequest>>,
}

impl Recorder {
    /// `api_url` is [`crate::sync::Server::api_url`]; `saved_sync` the raw
    /// `/sync` body (possibly already patched by earlier offline writes).
    pub fn new(api_url: &str, saved_sync: &[u8]) -> Result<Self, String> {
        let vault: Value =
            serde_json::from_slice(saved_sync).map_err(|e| format!("saved copy: {e}"))?;
        if !vault.is_object() {
            return Err("saved copy: not an object".into());
        }
        Ok(Self {
            api_base: api_url.trim_end_matches('/').to_string(),
            vault: Mutex::new(vault),
            recorded: Mutex::new(Vec::new()),
        })
    }

    /// The writes made, in order, and the patched saved copy.
    pub fn finish(self) -> (Vec<QueuedRequest>, Vec<u8>) {
        let vault = self.vault.into_inner().unwrap_or_else(|p| p.into_inner());
        let reqs = self.recorded.into_inner().unwrap_or_else(|p| p.into_inner());
        (reqs, serde_json::to_vec(&vault).unwrap_or_default())
    }

    fn path_of(&self, url: &str) -> Result<String, HttpError> {
        let rest = url
            .strip_prefix(&self.api_base)
            .ok_or_else(|| HttpError::Transport(format!("offline: {url} is not this server")))?;
        Ok(rest.split('?').next().unwrap_or(rest).to_string())
    }

    fn write(&self, method: &str, url: &str, body: Option<HttpBody>) -> Result<HttpResponse, HttpError> {
        let path = self.path_of(url)?;
        let body = match body {
            None => None,
            Some(HttpBody::Json(b)) => Some(b),
            Some(HttpBody::Form(_)) => return Err(needs_server(method, &path)),
        };
        let parsed: Option<Value> = match &body {
            Some(b) => Some(
                serde_json::from_slice(b).map_err(|e| HttpError::Decode(format!("offline body: {e}")))?,
            ),
            None => None,
        };
        let mut queued = QueuedRequest {
            method: method.to_string(),
            path: path.clone(),
            body: body.map(|b| String::from_utf8_lossy(&b).into_owned()),
            cipher_id: None,
            base_revision: None,
            offline_id: None,
        };
        if !queued.is_replayable() {
            return Err(needs_server(method, &path));
        }
        let mut vault = self.vault.lock().unwrap_or_else(|p| p.into_inner());
        let segs: Vec<&str> = path.split('/').skip(1).collect();
        let reply = match (method, segs.as_slice()) {
            ("POST", ["ciphers"]) => {
                let id = fresh_id();
                let mut c = without(parsed.unwrap_or_default(), &["encryptedFor"]);
                c.insert("id".into(), Value::String(id.clone()));
                c.insert("object".into(), Value::String("cipher".into()));
                let c = Value::Object(c);
                list(&mut vault, "ciphers").push(c.clone());
                queued.offline_id = Some(id);
                c
            }
            ("PUT", ["ciphers", id]) => {
                let (idx, base) = find(&mut vault, "ciphers", id)?;
                let mut c = without(parsed.unwrap_or_default(), &["encryptedFor"]);
                let old = list(&mut vault, "ciphers")[idx].as_object().cloned().unwrap_or_default();
                for k in SERVER_ONLY {
                    if let Some((key, v)) = get_ci(&old, k) {
                        c.retain(|have, _| !have.eq_ignore_ascii_case(k));
                        c.insert(key, v.clone());
                    }
                }
                let c = Value::Object(c);
                list(&mut vault, "ciphers")[idx] = c.clone();
                queued.cipher_id = Some((*id).to_string());
                queued.base_revision = base;
                c
            }
            ("PUT", ["ciphers", id, "partial"]) => {
                let (idx, base) = find(&mut vault, "ciphers", id)?;
                let p = parsed.unwrap_or_default();
                let entry = &mut list(&mut vault, "ciphers")[idx];
                for k in ["folderId", "favorite"] {
                    let v = p.get(k).cloned().unwrap_or(Value::Null);
                    set_ci(entry, k, v);
                }
                queued.cipher_id = Some((*id).to_string());
                queued.base_revision = base;
                entry.clone()
            }
            ("DELETE", ["ciphers", id]) => {
                let (idx, base) = find(&mut vault, "ciphers", id)?;
                list(&mut vault, "ciphers").remove(idx);
                queued.cipher_id = Some((*id).to_string());
                queued.base_revision = base;
                Value::Null
            }
            ("POST", ["folders"]) => {
                let id = fresh_id();
                let mut f = parsed.and_then(|v| v.as_object().cloned()).unwrap_or_default();
                f.insert("id".into(), Value::String(id.clone()));
                f.insert("object".into(), Value::String("folder".into()));
                let f = Value::Object(f);
                list(&mut vault, "folders").push(f.clone());
                queued.offline_id = Some(id);
                f
            }
            ("PUT", ["folders", id]) => {
                let (idx, _) = find(&mut vault, "folders", id)?;
                let name = parsed.as_ref().and_then(|p| p.get("name")).cloned().unwrap_or(Value::Null);
                let entry = &mut list(&mut vault, "folders")[idx];
                set_ci(entry, "name", name);
                entry.clone()
            }
            ("DELETE", ["folders", id]) => {
                let (idx, _) = find(&mut vault, "folders", id)?;
                list(&mut vault, "folders").remove(idx);
                for c in list(&mut vault, "ciphers").iter_mut() {
                    let here = c
                        .as_object()
                        .and_then(|o| get_ci(o, "folderId"))
                        .and_then(|(_, v)| v.as_str().map(str::to_string));
                    if here.as_deref() == Some(*id) {
                        set_ci(c, "folderId", Value::Null);
                    }
                }
                Value::Null
            }
            _ => return Err(needs_server(method, &path)),
        };
        drop(vault);
        self.recorded.lock().unwrap_or_else(|p| p.into_inner()).push(queued);
        Ok(HttpResponse {
            status: 200,
            body: if reply.is_null() { Vec::new() } else { serde_json::to_vec(&reply).unwrap_or_default() },
        })
    }
}

/// Fields the server keeps that a cipher's update body does not carry.
const SERVER_ONLY: &[&str] = &[
    "id",
    "object",
    "revisionDate",
    "creationDate",
    "deletedDate",
    "organizationId",
    "collectionIds",
    "attachments",
    "edit",
    "viewPassword",
    "organizationUseTotp",
];

fn needs_server(method: &str, path: &str) -> HttpError {
    HttpError::Transport(format!("offline: {method} {path} needs the server"))
}

fn fresh_id() -> String {
    format!("{OFFLINE_ID_PREFIX}{:016x}{:016x}", rand::random::<u64>(), rand::random::<u64>())
}

fn without(v: Value, drop: &[&str]) -> Map<String, Value> {
    let mut m = match v {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    m.retain(|k, _| !drop.iter().any(|d| d.eq_ignore_ascii_case(k)));
    m
}

fn get_ci<'a>(o: &'a Map<String, Value>, name: &str) -> Option<(String, &'a Value)> {
    o.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(k, v)| (k.clone(), v))
}

fn set_ci(v: &mut Value, name: &str, val: Value) {
    if let Value::Object(o) = v {
        let key = o
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .cloned()
            .unwrap_or_else(|| name.to_string());
        o.insert(key, val);
    }
}

fn list<'a>(vault: &'a mut Value, name: &str) -> &'a mut Vec<Value> {
    let o = vault.as_object_mut().expect("checked in Recorder::new");
    let key = o
        .keys()
        .find(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .unwrap_or_else(|| name.to_string());
    let slot = o.entry(key).or_insert_with(|| Value::Array(Vec::new()));
    if !slot.is_array() {
        *slot = Value::Array(Vec::new());
    }
    slot.as_array_mut().expect("just made an array")
}

/// Index of the entry with `id` in `vault[name]`, and its revision.
fn find(vault: &mut Value, name: &str, id: &str) -> Result<(usize, Option<String>), HttpError> {
    let items = list(vault, name);
    for (i, v) in items.iter().enumerate() {
        let Some(o) = v.as_object() else { continue };
        if get_ci(o, "id").and_then(|(_, v)| v.as_str()) == Some(id) {
            let rev = if id.starts_with(OFFLINE_ID_PREFIX) {
                None
            } else {
                get_ci(o, "revisionDate").and_then(|(_, v)| v.as_str().map(str::to_string))
            };
            return Ok((i, rev));
        }
    }
    Err(HttpError::Transport(format!("offline: no saved copy of {name}/{id}")))
}

#[async_trait]
impl HttpClient for Recorder {
    async fn post(&self, url: &str, body: HttpBody, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.write("POST", url, Some(body))
    }

    async fn put(&self, url: &str, body: HttpBody, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.write("PUT", url, Some(body))
    }

    async fn get(&self, url: &str, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        let path = self.path_of(url)?;
        let segs: Vec<&str> = path.split('/').skip(1).collect();
        let ["ciphers", id] = segs.as_slice() else {
            return Err(HttpError::Transport(format!("offline: GET {path} needs the server")));
        };
        let mut vault = self.vault.lock().unwrap_or_else(|p| p.into_inner());
        match find(&mut vault, "ciphers", id) {
            Ok((idx, _)) => Ok(HttpResponse {
                status: 200,
                body: serde_json::to_vec(&list(&mut vault, "ciphers")[idx]).unwrap_or_default(),
            }),
            Err(_) => Ok(HttpResponse { status: 404, body: b"not in the saved copy".to_vec() }),
        }
    }

    async fn delete(&self, url: &str, _h: &[(String, String)]) -> Result<HttpResponse, HttpError> {
        self.write("DELETE", url, None)
    }
}
