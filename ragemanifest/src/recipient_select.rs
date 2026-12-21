//! The browser's route from a synced vault to the recipients a new secret is
//! wrapped to: the registry document in the vault, this browser's trust in
//! each of its keys (`core::trust`), then the shared policy.

use ragewarden_core::policy::{self, LocalAuthenticators, Selection};
use ragewarden_core::registry;
use ragewarden_core::sync::{Session, SyncError, Vault};
use ragewarden_core::trust::{self, PendingKey, TrustedKeys};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct TrustedSelection {
    #[serde(flatten)]
    pub selection: Selection,
    /// Keys on the account this browser does not encrypt to until approved.
    pub pending: Vec<PendingKey>,
    /// The trust state to store back on this device.
    #[serde(rename = "trustState")]
    pub trust_state: TrustedKeys,
}

/// `local_prf_entry_ids`: registry ids of the PRF authenticators this browser
/// profile can evaluate; `None` when it can reach none. `trusted`: this
/// browser's stored trust (default = first sight). Only trusted, unrevoked
/// keys are selected.
pub fn select_encrypt_recipients(
    session: &Session,
    vault: &Vault,
    local_prf_entry_ids: Option<Vec<String>>,
    trusted: &TrustedKeys,
) -> Result<TrustedSelection, SyncError> {
    let doc = registry::extract_document(session, vault)?.unwrap_or_default();
    let review = trust::review(&doc, &[], trusted);
    let local = local_prf_entry_ids
        .map(LocalAuthenticators::from_ids)
        .unwrap_or_else(LocalAuthenticators::none);
    Ok(TrustedSelection {
        selection: policy::select_for_encrypt(&review.trusted, &[], &local),
        pending: review.pending,
        trust_state: review.state,
    })
}
