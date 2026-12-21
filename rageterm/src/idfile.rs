use std::fs;
use std::io;
use std::path::Path;

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use crate::config;

#[derive(Debug, Error)]
pub enum IdFileError {
    #[error("identity file io: {0}")]
    Io(#[from] io::Error),

    #[error("identity file parse: {0}")]
    Parse(String),

    #[error("no identity enrolled at {path} -- run `rageterm enroll-software-identity`")]
    NotEnrolled { path: String },

    #[error("wrong passphrase for the identity file")]
    WrongPassphrase,
}

/// How `identity.age` is kept at rest.
pub enum AtRest {
    /// Encrypted with a passphrase (`argon2id-v2` in a `ragewarden.org/v2` container).
    Passphrase(SecretString),
    /// The bare age secret-key line, readable by anyone who can read the
    /// file.
    Plaintext,
}

const ENCRYPTED_HEADER: &str = "-----BEGIN RAGEWARDEN ENCRYPTED FILE-----";

/// The public key beside an encrypted identity, so recipients can be listed
/// and published without the passphrase.
pub fn public_sidecar(path: &Path) -> std::path::PathBuf {
    path.with_extension("pub")
}

pub fn generate_and_write(path: &Path, at_rest: AtRest) -> Result<String, IdFileError> {
    let id = ragewarden_core::SoftwareIdentity::generate();
    write_identity(path, &id, at_rest)?;
    Ok(id.armored_pubkey().into_inner())
}

pub fn write_identity(
    path: &Path,
    id: &ragewarden_core::SoftwareIdentity,
    at_rest: AtRest,
) -> Result<(), IdFileError> {
    let secret_armored = id.to_armored_secret();
    let pub_armored = id.armored_pubkey();
    match at_rest {
        AtRest::Plaintext => {
            config::write_private(path, secret_armored.expose_secret().as_bytes())?;
        }
        AtRest::Passphrase(pass) => {
            let encrypted =
                encrypt_with_passphrase(secret_armored.expose_secret().as_bytes(), &pass)?;
            config::write_private(
                &public_sidecar(path),
                format!("{}\n", pub_armored.as_str()).as_bytes(),
            )?;
            config::write_private(path, &encrypted)?;
        }
    }
    Ok(())
}

fn encrypt_with_passphrase(plaintext: &[u8], pass: &SecretString) -> Result<Vec<u8>, IdFileError> {
    ragewarden_core::encrypt_with_passphrase(plaintext, pass.expose_secret())
        .map(|blob| blob.0)
        .map_err(|e| IdFileError::Parse(e.to_string()))
}

fn decrypt_with_passphrase(
    armored: &[u8],
    pass: &SecretString,
) -> Result<zeroize::Zeroizing<Vec<u8>>, IdFileError> {
    let blob = ragewarden_core::AgeBlob::from_bytes(armored.to_vec());
    ragewarden_core::decrypt_with_passphrase(&blob, pass.expose_secret()).map_err(|e| match e {
        ragewarden_core::DecryptError::NoMatchingIdentity
        | ragewarden_core::DecryptError::Identity(ragewarden_core::IdentityError::Auth(_)) => {
            IdFileError::WrongPassphrase
        }
        other => IdFileError::Parse(other.to_string()),
    })
}

pub fn is_protected(path: &Path) -> Result<bool, IdFileError> {
    Ok(fs::read_to_string(path)?
        .trim_start()
        .starts_with(ENCRYPTED_HEADER))
}

static UNLOCKED: std::sync::Mutex<Option<(std::path::PathBuf, SecretString)>> =
    std::sync::Mutex::new(None);

fn passphrase_for(path: &Path) -> Result<SecretString, IdFileError> {
    if let Some((p, pass)) = UNLOCKED.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if p == path {
            return Ok(SecretString::from(pass.expose_secret().to_string()));
        }
    }
    let typed = crate::pin::read_pin(
        "Identity passphrase: ",
        &format!(
            "{} is protected by a passphrase; it is needed to open software-wrapped items.",
            path.display()
        ),
    )
    .map_err(|e| IdFileError::Parse(e.to_string()))?;
    Ok(SecretString::from(typed.to_string()))
}

pub fn read(path: &Path) -> Result<ragewarden_core::SoftwareIdentity, IdFileError> {
    let bytes = match fs::read_to_string(path) {
        Ok(s) => zeroize::Zeroizing::new(s),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(IdFileError::NotEnrolled {
                path: path.display().to_string(),
            });
        }
        Err(e) => return Err(e.into()),
    };

    if bytes.trim_start().starts_with(ENCRYPTED_HEADER) {
        let pass = passphrase_for(path)?;
        let plain = decrypt_with_passphrase(bytes.as_bytes(), &pass)?;
        let text = std::str::from_utf8(&plain).map_err(|e| IdFileError::Parse(e.to_string()))?;
        let id = parse_identity(text)?;
        *UNLOCKED.lock().unwrap_or_else(|e| e.into_inner()) = Some((path.to_path_buf(), pass));
        return Ok(id);
    }
    parse_identity(&bytes)
}

fn parse_identity(text: &str) -> Result<ragewarden_core::SoftwareIdentity, IdFileError> {
    let line = text
        .lines()
        .find(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .ok_or_else(|| IdFileError::Parse("identity file empty".into()))?;
    let secret = ragewarden_core::ArmoredAgeSecret::try_new(line.trim().to_string())
        .map_err(|e| IdFileError::Parse(e.to_string()))?;
    ragewarden_core::software_passphrase_identity(&secret)
        .map_err(|e| IdFileError::Parse(e.to_string()))
}

pub fn read_public_key_armored(path: &Path) -> Result<String, IdFileError> {
    if is_protected(path).unwrap_or(false) {
        if let Ok(pubkey) = fs::read_to_string(public_sidecar(path)) {
            let pubkey = pubkey.trim();
            if !pubkey.is_empty() {
                return Ok(pubkey.to_string());
            }
        }
    }
    let id = read(path)?;
    Ok(id.armored_pubkey().into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_protected_identity_holds_no_secret_key_and_reopens_with_its_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.age");
        let pass = || SecretString::from("correct horse".to_string());
        let pubkey = generate_and_write(&path, AtRest::Passphrase(pass())).unwrap();
        assert!(pubkey.starts_with("age1mlkem1024x255191"));
        let on_disk = fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains(concat!("AGE-SECRET", "-KEY-")));
        assert!(is_protected(&path).unwrap());
        assert_eq!(read_public_key_armored(&path).unwrap(), pubkey);
        let plain = decrypt_with_passphrase(on_disk.as_bytes(), &pass()).unwrap();
        let id = parse_identity(std::str::from_utf8(&plain).unwrap()).unwrap();
        assert_eq!(id.armored_pubkey().as_str(), pubkey);
        assert!(matches!(
            decrypt_with_passphrase(
                on_disk.as_bytes(),
                &SecretString::from("wrong".to_string())
            ),
            Err(IdFileError::WrongPassphrase)
        ));
    }

    #[test]
    fn a_plaintext_identity_still_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.age");
        let pubkey = generate_and_write(&path, AtRest::Plaintext).unwrap();
        assert!(!is_protected(&path).unwrap());
        assert_eq!(read(&path).unwrap().armored_pubkey().as_str(), pubkey);
    }
}
