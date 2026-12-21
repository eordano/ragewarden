//! This machine's decisions about which of an account's keys it encrypts to
//! (`ragewarden_core::trust`). Kept in the config directory, out of the
//! server's reach, and deliberately NOT removed by `logout`: forgetting it
//! would make the next login trust every key listed at that moment again,
//! including one an attacker added in between.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use ragewarden_core::sync::{Server, Session};
use ragewarden_core::trust::TrustedKeys;

use crate::config;

fn path() -> io::Result<PathBuf> {
    Ok(config::config_dir()?.join("trusted-keys.json"))
}

/// One state per account: the server's api URL and the account's user id.
pub fn account_key(server: &Server, session: &Session) -> String {
    format!(
        "{}|{}",
        server.api_url.trim_end_matches('/'),
        session.user_id
    )
}

fn load_all() -> io::Result<BTreeMap<String, TrustedKeys>> {
    match fs::read(path()?) {
        Ok(b) => serde_json::from_slice(&b).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e),
    }
}

pub fn load(account: &str) -> io::Result<TrustedKeys> {
    Ok(load_all()?.remove(account).unwrap_or_default())
}

/// Writes `state` for `account` when it differs from what is stored.
pub fn save(account: &str, state: &TrustedKeys) -> io::Result<()> {
    let mut all = load_all()?;
    if all.get(account) == Some(state) {
        return Ok(());
    }
    all.insert(account.to_string(), state.clone());
    config::ensure_config_dir()?;
    config::write_private(&path()?, &serde_json::to_vec_pretty(&all)?)
}

/// Trusts `fingerprint` for `account` (a key this machine published or approved).
pub fn trust(account: &str, fingerprint: &str) -> io::Result<()> {
    let mut state = load(account)?;
    if state.trusted.insert(fingerprint.to_string()) {
        save(account, &state)?;
    }
    Ok(())
}

/// Stops trusting `fingerprint` for `account` (a key this machine rejected).
pub fn distrust(account: &str, fingerprint: &str) -> io::Result<()> {
    let mut state = load(account)?;
    if state.trusted.remove(fingerprint) {
        save(account, &state)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests_lock::ENV_LOCK;

    #[test]
    fn states_are_kept_per_account_and_private() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        crate::tests_lock::set_var("RAGEWARDEN_CONFIG_DIR", dir.path());
        assert_eq!(load("a").unwrap(), TrustedKeys::default());
        trust("a", "fp1").unwrap();
        trust("b", "fp2").unwrap();
        assert!(load("a").unwrap().trusted.contains("fp1"));
        assert!(!load("a").unwrap().trusted.contains("fp2"));
        distrust("a", "fp1").unwrap();
        assert!(load("a").unwrap().trusted.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path().unwrap()).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
        }
        crate::tests_lock::remove_var("RAGEWARDEN_CONFIG_DIR");
    }
}
