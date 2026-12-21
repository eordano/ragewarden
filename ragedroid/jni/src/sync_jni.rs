use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterResultDto {
    pub email: String,
    pub kdf_iterations: u32,
    pub kdf_type: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDto {
    pub access_token: ragewarden_core::BearerToken,
    pub refresh_token: ragewarden_core::RefreshToken,
    pub user_id: String,
    pub email: String,

    #[serde(default)]
    pub user_enc_key_b64: String,

    #[serde(default)]
    pub user_mac_key_b64: String,
    pub kdf_iterations: u32,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_type: Option<u32>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory_mib: Option<u32>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,

    #[serde(default)]
    pub device_id: String,

    pub api_url: String,
    pub identity_url: String,

    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protected_user_key: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultDto {
    pub items: Vec<VaultItemDto>,
    pub folders: Vec<FolderNameDto>,
}

#[derive(Debug, Serialize)]
pub struct FolderNameDto {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passport_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dob: Option<String>,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItemDto {
    pub id: String,
    pub name: String,
    pub username: String,
    pub site: String,
    pub folder: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    pub rage: bool,
    pub recipients: Vec<String>,
    pub last_used: String,
    pub history: u32,

    pub rage_blob: Option<String>,

    pub plain_password: String,
    pub totp_seed: Option<String>,
    pub notes: Option<String>,
    pub favorite: bool,

    pub cipher_type: u8,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<CardDto>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityDto>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshDto>,

    /// What the rage blob holds, by Bitwarden field name; those fields are
    /// absent above and need a tap.
    pub protected_fields: Vec<String>,

    /// The server revision this copy is of; a write made from it names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}
