use std::collections::{BTreeMap, HashMap};

use ragewarden_core::history::HistoryEntry;
use ragewarden_core::registry as core_registry;
use ragewarden_core::sync::{self, Cipher, HttpClient, ItemKeys, Server, Session, Vault, fetch_vault};
use ragewarden_core::{
    AgeBlob, ArmoredAgeSecret, DecryptError, Identity, Recipient, decrypt as core_decrypt,
    encrypt_prepared, prepare_recipients, software_passphrase_identity,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::reveal::{decrypt_non_rage_field, single_secret_overwrite_refusal};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchRewrapItem {
    pub id: String,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub is_rage: bool,
    #[serde(default)]
    pub primary_field: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BatchRewrapOpts {
    pub allow_lost: bool,
    pub ignore_lost: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchRewrapFailure {
    pub id: String,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchRewrapResult {
    pub updated: Vec<String>,
    pub skipped_not_software: Vec<String>,
    pub failed: Vec<BatchRewrapFailure>,
}

#[derive(Debug, Error)]
pub enum BatchRewrapError {
    #[error("batch re-wrap requires non-PRF recipients only")]
    NeedsPrf,

    #[error("software identity: {0}")]
    SoftwareIdentity(String),

    #[error("prepare recipients: {0}")]
    Recipients(String),

    #[error("fetch_vault: {0}")]
    FetchVault(String),

    #[error("read registry: {0}")]
    Registry(String),

    #[error("user keys: {0}")]
    UserKeys(String),

    #[error("record history: {0}")]
    History(String),
}

impl BatchRewrapError {
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NeedsPrf => Some("needs_prf"),
            _ => None,
        }
    }
}

pub struct PreparedWrite {
    pub id: String,
    pub cipher_in: sync::CipherIn,
    pub last_known_revision: Option<String>,
    pub prior_blob: Option<String>,
}

pub struct BatchPlan {
    pub vault: Vault,
    pub writes: Vec<PreparedWrite>,
    pub skipped_not_software: Vec<String>,
    pub failed: Vec<BatchRewrapFailure>,
}

fn conflict_message(cipher_id: &str) -> String {
    format!(
        "{cipher_id} changed on another device since this copy was read; refresh and try again"
    )
}

/// Fetches the vault ONCE, parses the software identity and recipients ONCE,
/// extracts the registry document ONCE, and prepares every item's re-encrypted
/// `CipherIn` payload while enforcing optimistic revision concurrency,
/// multi-field overwrite refusal, and recipient drop-guard checks.
pub async fn prepare_batch_plan<C: HttpClient>(
    client: &C,
    server: &Server,
    session: &Session,
    items: &[BatchRewrapItem],
    software_secret: ArmoredAgeSecret,
    recipients: &[Recipient],
    opts: &BatchRewrapOpts,
) -> Result<BatchPlan, BatchRewrapError> {
    if recipients.iter().any(|r| {
        matches!(
            r,
            Recipient::PasskeyPrf { .. } | Recipient::Fido2HmacSecret { .. }
        )
    }) {
        return Err(BatchRewrapError::NeedsPrf);
    }

    let software_id = software_passphrase_identity(&software_secret)
        .map_err(|e| BatchRewrapError::SoftwareIdentity(e.to_string()))?;
    drop(software_secret);
    let software_identities: Vec<Box<dyn Identity>> = vec![Box::new(software_id)];

    let prepared_recipients =
        prepare_recipients(recipients).map_err(|e| BatchRewrapError::Recipients(e.to_string()))?;

    let vault = fetch_vault(client, server, session)
        .await
        .map_err(|e| BatchRewrapError::FetchVault(e.to_string()))?;

    let user_keys =
        ItemKeys::user(session).map_err(|e| BatchRewrapError::UserKeys(e.to_string()))?;

    let doc = if opts.allow_lost {
        core_registry::WireDocument::default()
    } else {
        core_registry::extract_document(session, &vault)
            .map_err(|e| BatchRewrapError::Registry(e.to_string()))?
            .unwrap_or_default()
    };

    let by_id: HashMap<&str, &Cipher> = vault
        .ciphers
        .iter()
        .filter_map(|c| c.id.as_deref().map(|id| (id, c)))
        .collect();

    let mut writes = Vec::with_capacity(items.len());
    let mut skipped_not_software = Vec::new();
    let mut failed = Vec::new();

    for item in items {
        if item.id.is_empty() {
            failed.push(BatchRewrapFailure {
                id: String::new(),
                error: "cipher_id required".into(),
                code: None,
            });
            continue;
        }
        let Some(&existing) = by_id.get(item.id.as_str()) else {
            failed.push(BatchRewrapFailure {
                id: item.id.clone(),
                error: conflict_message(&item.id),
                code: Some("conflict".into()),
            });
            continue;
        };

        if let (Some(want), Some(have)) = (
            item.expected_revision.as_deref(),
            existing.revision_date.as_deref(),
        ) {
            if want != have {
                failed.push(BatchRewrapFailure {
                    id: item.id.clone(),
                    error: conflict_message(&item.id),
                    code: Some("conflict".into()),
                });
                continue;
            }
        }

        let rf = match user_keys.extract_rage_fields(existing) {
            Ok(rf) => rf,
            Err(e) => {
                failed.push(BatchRewrapFailure {
                    id: item.id.clone(),
                    error: format!("extract rage fields: {e}"),
                    code: Some("decrypt_failed".into()),
                });
                continue;
            }
        };

        if let Some(prior_blob) = rf.blob {
            let blob = AgeBlob::from_bytes(prior_blob.as_bytes().to_vec());
            let plaintext = match core_decrypt(&blob, &software_identities) {
                Ok(pt) => pt,
                Err(DecryptError::NoMatchingIdentity) => {
                    skipped_not_software.push(item.id.clone());
                    continue;
                }
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("rage decrypt: {e}"),
                        code: Some(e.code().into()),
                    });
                    continue;
                }
            };

            if let Some(why) = single_secret_overwrite_refusal(
                existing.cipher_type,
                &rf.protected_fields,
                &plaintext,
            ) {
                failed.push(BatchRewrapFailure {
                    id: item.id.clone(),
                    error: why,
                    code: Some("multi_field".into()),
                });
                continue;
            }

            let new_blob = match encrypt_prepared(&plaintext, &prepared_recipients, &[]) {
                Ok(b) => b,
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("encrypt: {e}"),
                        code: None,
                    });
                    continue;
                }
            };
            drop(plaintext);

            let new_armored = match String::from_utf8(new_blob.0) {
                Ok(s) => s,
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("blob not utf-8: {e}"),
                        code: None,
                    });
                    continue;
                }
            };

            if !opts.allow_lost {
                let mut lost =
                    ragewarden_core::trust::lost_recipients(&prior_blob, &new_armored, &doc);
                for covered in &opts.ignore_lost {
                    if let Some(i) = lost.iter().position(|d| d == covered) {
                        lost.remove(i);
                    }
                }
                if !lost.is_empty() {
                    let names: Vec<String> = lost
                        .iter()
                        .map(|d| ragewarden_core::trust::describe_lost(d, &doc))
                        .collect();
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!(
                            "re-wrapping here would remove access for {}: this browser cannot \
                             encrypt to {}",
                            names.join(", "),
                            if names.len() == 1 { "it" } else { "them" }
                        ),
                        code: Some("would_drop".into()),
                    });
                    continue;
                }
            }

            let cipher_in = match sync::edit_preserving(
                session,
                existing,
                Some(&new_armored),
                &sync::CipherEdit::default(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("edit: {e}"),
                        code: None,
                    });
                    continue;
                }
            };

            writes.push(PreparedWrite {
                id: item.id.clone(),
                cipher_in,
                last_known_revision: existing.revision_date.clone(),
                prior_blob: Some(prior_blob),
            });
        } else {
            let field_name = item
                .primary_field
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ragewarden_core::protected::primary_field(existing.cipher_type));
            let canonical_field =
                ragewarden_core::protected::canonical_field(existing.cipher_type, field_name);

            let plaintext = match decrypt_non_rage_field(session, existing, &canonical_field) {
                Ok(pt) => pt,
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("decrypt: {e}"),
                        code: Some(e.code().into()),
                    });
                    continue;
                }
            };

            let mut fields = BTreeMap::new();
            fields.insert(canonical_field.clone(), plaintext);
            let sealed_payload = match ragewarden_core::protected::seal(existing.cipher_type, &fields)
            {
                Ok(p) => p,
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("seal: {e}"),
                        code: None,
                    });
                    continue;
                }
            };
            drop(fields);

            let new_blob = match encrypt_prepared(&sealed_payload, &prepared_recipients, &[]) {
                Ok(b) => b,
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("encrypt: {e}"),
                        code: None,
                    });
                    continue;
                }
            };
            drop(sealed_payload);

            let new_armored = match String::from_utf8(new_blob.0) {
                Ok(s) => s,
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("blob not utf-8: {e}"),
                        code: None,
                    });
                    continue;
                }
            };

            let edit = sync::CipherEdit {
                protected_fields: Some(vec![canonical_field]),
                ..sync::CipherEdit::default()
            };
            let cipher_in = match sync::edit_preserving(session, existing, Some(&new_armored), &edit)
            {
                Ok(c) => c,
                Err(e) => {
                    failed.push(BatchRewrapFailure {
                        id: item.id.clone(),
                        error: format!("edit: {e}"),
                        code: None,
                    });
                    continue;
                }
            };

            writes.push(PreparedWrite {
                id: item.id.clone(),
                cipher_in,
                last_known_revision: existing.revision_date.clone(),
                prior_blob: None,
            });
        }
    }

    Ok(BatchPlan {
        vault,
        writes,
        skipped_not_software,
        failed,
    })
}

/// Executes a full batched re-wrap over any [`HttpClient`]:
/// 1 `GET /sync` + `N` `PUT /ciphers/{id}` + 1 batched history write.
pub async fn batch_rewrap_items<C: HttpClient>(
    client: &C,
    server: &Server,
    session: &Session,
    items: &[BatchRewrapItem],
    software_secret: ArmoredAgeSecret,
    recipients: &[Recipient],
    opts: &BatchRewrapOpts,
    now_ms: i64,
) -> Result<BatchRewrapResult, BatchRewrapError> {
    let plan = prepare_batch_plan(
        client,
        server,
        session,
        items,
        software_secret,
        recipients,
        opts,
    )
    .await?;

    let mut updated = Vec::with_capacity(plan.writes.len());
    let mut failed = plan.failed;
    let mut history_entries = Vec::new();

    for w in plan.writes {
        match sync::update_cipher_if(
            client,
            server,
            session,
            &w.id,
            &w.cipher_in,
            w.last_known_revision.as_deref(),
        )
        .await
        {
            Ok(_) => {
                updated.push(w.id.clone());
                if let Some(prior) = w.prior_blob {
                    history_entries.push(HistoryEntry::revision(
                        w.id,
                        prior,
                        Vec::new(),
                        now_ms,
                    ));
                }
            }
            Err(e) if sync::is_conflict(&e) => {
                failed.push(BatchRewrapFailure {
                    id: w.id.clone(),
                    error: conflict_message(&w.id),
                    code: Some("conflict".into()),
                });
            }
            Err(e) => {
                failed.push(BatchRewrapFailure {
                    id: w.id,
                    error: format!("update_cipher: {e}"),
                    code: None,
                });
            }
        }
    }

    if !history_entries.is_empty() {
        ragewarden_core::history::record_revisions_batch(
            client,
            server,
            session,
            &plan.vault,
            None,
            history_entries,
        )
        .await
        .map_err(|e| BatchRewrapError::History(e.to_string()))?;
    }

    Ok(BatchRewrapResult {
        updated,
        skipped_not_software: plan.skipped_not_software,
        failed,
    })
}
