use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Recipient {
    /// An X25519 PIV slot (YubiKey 5.7+), wrapped in `piv-x25519-v2`.
    YubiKeyPiv {
        public_key: [u8; 32],

        serial: u32,

        slot: u8,
    },

    /// A P-256 PIV slot (every YubiKey 4/5), wrapped in `piv-p256`.
    YubiKeyPivP256 {
        /// 33-byte SEC1-compressed point.
        public_key: Vec<u8>,

        serial: u32,

        slot: u8,
    },

    Fido2HmacSecret {
        credential_id: Vec<u8>,

        salt: [u8; 32],

        rp_id: String,
    },

    PasskeyPrf {
        credential_id: Vec<u8>,

        salt: [u8; 32],

        rp_id: String,

        label: String,
    },

    SoftwarePassphrase {
        armored_pubkey: crate::ArmoredAgeRecipient,
    },
}

impl Recipient {
    pub fn x25519_public_key(&self) -> Option<&[u8; 32]> {
        match self {
            Self::YubiKeyPiv { public_key, .. } => Some(public_key),
            Self::YubiKeyPivP256 { .. }
            | Self::Fido2HmacSecret { .. }
            | Self::PasskeyPrf { .. }
            | Self::SoftwarePassphrase { .. } => None,
        }
    }

    pub fn p256_public_key(&self) -> Option<&[u8]> {
        match self {
            Self::YubiKeyPivP256 { public_key, .. } => Some(public_key.as_slice()),
            _ => None,
        }
    }
}
