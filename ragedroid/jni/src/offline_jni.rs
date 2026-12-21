//! Item and folder writes made without a network, and their replay.

use jni::objects::{JByteArray, JClass};
use jni::sys::jbyteArray;
use jni::EnvUnowned;
use ragewarden_core::offline::{QueuedRequest, Recorder};
use ragewarden_core::sync::{self as core_sync, CipherEdit, CipherIn};
use serde::Deserialize;

use crate::error::guarded;
use crate::http::{run_async, shared_client};
use crate::{jbyte_array_to_vec, parse_session_blob, throw_runtime, vec_to_jbyte_array};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
enum Op {
    Create {
        #[serde(rename = "cipherIn")]
        cipher_in: CipherIn,
    },
    UpdatePreserving {
        id: String,
        armored: Option<String>,
        edit: CipherEdit,
        #[serde(rename = "expectedRevision", default)]
        expected_revision: Option<String>,
    },
    SetFolder {
        id: String,
        #[serde(rename = "folderId")]
        folder_id: Option<String>,
    },
    DeleteCipher {
        id: String,
    },
    CreateFolder {
        name: String,
    },
    UpdateFolder {
        id: String,
        name: String,
    },
    DeleteFolder {
        id: String,
    },
}

async fn run(
    rec: &Recorder,
    server: &core_sync::Server,
    session: &core_sync::Session,
    op: Op,
) -> Result<(), core_sync::SyncError> {
    match op {
        Op::Create { cipher_in } => {
            core_sync::create_cipher(rec, server, session, &cipher_in).await?;
        }
        Op::UpdatePreserving { id, armored, edit, expected_revision } => {
            core_sync::update_preserving_at(
                rec,
                server,
                session,
                &id,
                armored.as_deref(),
                &edit,
                expected_revision.as_deref(),
            )
            .await?;
        }
        Op::SetFolder { id, folder_id } => {
            core_sync::set_folder_on(rec, server, session, &id, folder_id.as_deref()).await?;
        }
        Op::DeleteCipher { id } => core_sync::delete_cipher(rec, server, session, &id).await?,
        Op::CreateFolder { name } => {
            core_sync::create_folder(rec, server, session, &name).await?;
        }
        Op::UpdateFolder { id, name } => {
            core_sync::update_folder(rec, server, session, &id, &name).await?;
        }
        Op::DeleteFolder { id } => core_sync::delete_folder(rec, server, session, &id).await?,
    }
    Ok(())
}

/// Runs one write (`opJson`) against the saved `/sync` copy instead of the
/// server. Returns the queued requests as one JSON line, a newline, then the
/// patched saved copy.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_offlineWrite<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    saved_sync: JByteArray<'local>,
    op_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let Some(saved) = jbyte_array_to_vec(env, &saved_sync) else {
            return std::ptr::null_mut();
        };
        let Some(op_bytes) = jbyte_array_to_vec(env, &op_json) else {
            return std::ptr::null_mut();
        };
        let op: Op = match serde_json::from_slice(&op_bytes) {
            Ok(op) => op,
            Err(e) => return throw_runtime(env, format!("offline op: {e}")),
        };
        let rec = match Recorder::new(&server.api_url, &saved) {
            Ok(r) => r,
            Err(e) => return throw_runtime(env, format!("offline: {e}")),
        };
        if let Err(e) = run_async(run(&rec, &server, &session, op)) {
            return throw_runtime(env, format!("offline write: {e}"));
        }
        let (reqs, vault) = rec.finish();
        let mut out = match serde_json::to_vec(&reqs) {
            Ok(b) => b,
            Err(e) => return throw_runtime(env, format!("encode queue: {e}")),
        };
        out.push(b'\n');
        out.extend_from_slice(&vault);
        vec_to_jbyte_array(env, &out)
    })
}

/// Sends one queued request; a change to an item that moved on the server
/// meanwhile is refused with a message starting `replay: conflict:`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ragewarden_ragedroid_jni_RageNative_replayQueued<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_blob: JByteArray<'local>,
    request_json: JByteArray<'local>,
) -> jbyteArray {
    guarded(env, |env| {
        let Some((server, session)) = parse_session_blob(env, &session_blob) else {
            return std::ptr::null_mut();
        };
        let Some(bytes) = jbyte_array_to_vec(env, &request_json) else {
            return std::ptr::null_mut();
        };
        let req: QueuedRequest = match serde_json::from_slice(&bytes) {
            Ok(r) => r,
            Err(e) => return throw_runtime(env, format!("queued request: {e}")),
        };
        let client = match shared_client() {
            Ok(c) => c,
            Err(e) => return throw_runtime(env, format!("http client: {e}")),
        };
        match run_async(core_sync::replay_request(&client, &server, &session, &req)) {
            Ok(body) => vec_to_jbyte_array(env, &body),
            Err(e) => throw_runtime(env, format!("replay: {e}")),
        }
    })
}
