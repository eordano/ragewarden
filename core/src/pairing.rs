//! Bidirectional QR pairing (`rw-pair://v1`), multi-frame offline public-key
//! QR transfer (`rw-pub:`), and a zero-dependency ISO/IEC 18004 Byte-mode
//! ECC-L QR encoder (Versions 1..=25) with Unicode half-block terminal output.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rand_core::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::armored::ArmoredAgeRecipient;
use crate::hybrid_pq::HybridPqRecipient;

pub const PAIR_URI_PREFIX: &str = "rw-pair://v1?";
pub const PUBKEY_FRAME_PREFIX: &str = "rw-pub:";
pub const DEFAULT_PUBKEY_FRAMES: usize = 3;
pub const MAX_PUBKEY_FRAMES: usize = 16;

/// 256-bit ephemeral pairing nonce (CNSA 2.0 / 128-bit PQ Grover security).
pub const PAIR_NONCE_LEN: usize = 32;
/// Canonical unpadded base64url length of a 32-byte nonce (`ceil(32 * 4 / 3)`).
pub const PAIR_NONCE_B64_LEN: usize = 43;
/// HMAC-SHA512 MAC length in bytes.
pub const PAIR_ACK_MAC_LEN: usize = 64;
/// Canonical unpadded base64url length of a 64-byte HMAC-SHA512 tag.
pub const PAIR_ACK_MAC_B64_LEN: usize = 86;
/// Monotonic lifetime of an active QR pairing session on Device B (5 minutes).
pub const PAIR_SESSION_TTL_MS: u64 = 300_000;
/// Generous third-party orphan GC TTL for `WireDocument.pairAcks` (1 hour).
pub const PAIR_ACK_ORPHAN_TTL_MS: u64 = 3_600_000;
/// Hard cap on stored `WireDocument.pairAcks` to bound registry cipher size.
pub const MAX_PAIR_ACKS: usize = 8;
const MAX_PAIR_ID_LEN: usize = 256;
const MAX_PAIR_NAME_LEN: usize = 256;

const PAIR_SAS_DOMAIN: &[u8] = b"ragewarden:pair-sas:v1";
const PAIR_ACK_DOMAIN: &[u8] = b"ragewarden:pair-ack:v1";
const PUBKEY_QR_DIGEST_DOMAIN: &[u8] = b"ragewarden:pub-qr:v1";

type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PairingError {
    #[error("invalid pairing URI: {0}")]
    InvalidUri(String),

    #[error("invalid public key: {0}")]
    InvalidPubkey(String),

    #[error("invalid pubkey QR frame: {0}")]
    InvalidFrame(String),

    #[error("pubkey QR reassembly error: {0}")]
    Assembly(String),

    #[error("QR encoding failed: {0}")]
    QrEncode(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPayload {
    pub entry_id: String,
    pub fingerprint: String,
    pub device_name: String,
    /// Optional 256-bit ephemeral pairing nonce (`43`-char canonical unpadded
    /// base64url) present on live QR codes for 1-scan bidirectional pairing.
    /// Always `None` on copied/exported text URIs so the nonce never leaks
    /// outside the optical QR channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Generate a fresh 256-bit ephemeral pairing nonce in volatile memory.
pub fn generate_pairing_nonce() -> Zeroizing<[u8; PAIR_NONCE_LEN]> {
    let mut nonce = Zeroizing::new([0u8; PAIR_NONCE_LEN]);
    rand::rng().fill_bytes(nonce.as_mut());
    nonce
}

/// Encode a 32-byte pairing nonce as canonical 43-char unpadded base64url.
pub fn encode_pairing_nonce(nonce: &[u8; PAIR_NONCE_LEN]) -> String {
    B64URL.encode(nonce)
}

/// Strictly decode a 43-char canonical unpadded base64url pairing nonce.
pub fn decode_pairing_nonce(s: &str) -> Result<Zeroizing<[u8; PAIR_NONCE_LEN]>, PairingError> {
    if s.len() != PAIR_NONCE_B64_LEN {
        return Err(PairingError::InvalidUri(
            "`n` must be a 43-character unpadded base64url 256-bit nonce".into(),
        ));
    }
    let decoded = Zeroizing::new(B64URL.decode(s.as_bytes()).map_err(|_| {
        PairingError::InvalidUri("`n` is not valid unpadded base64url".into())
    })?);
    if decoded.len() != PAIR_NONCE_LEN {
        return Err(PairingError::InvalidUri(
            "`n` must decode to exactly 32 bytes".into(),
        ));
    }
    let mut out = Zeroizing::new([0u8; PAIR_NONCE_LEN]);
    out.copy_from_slice(&decoded);
    // Reject non-canonical trailing bits in the final base64url character.
    let reencoded = B64URL.encode(&*out);
    if !bool::from(reencoded.as_bytes().ct_eq(s.as_bytes())) {
        return Err(PairingError::InvalidUri(
            "`n` is not canonical unpadded base64url".into(),
        ));
    }
    Ok(out)
}

impl PairingPayload {
    pub fn new(
        entry_id: impl Into<String>,
        fingerprint: impl Into<String>,
        device_name: impl Into<String>,
    ) -> Self {
        Self {
            entry_id: entry_id.into(),
            fingerprint: fingerprint.into().trim().to_ascii_lowercase(),
            device_name: device_name.into(),
            nonce: None,
        }
    }

    pub fn with_nonce(mut self, nonce: &[u8; PAIR_NONCE_LEN]) -> Self {
        self.nonce = Some(encode_pairing_nonce(nonce));
        self
    }

    /// Return a copy stripped of the ephemeral nonce, safe for clipboard copy
    /// or text export without weakening 1-scan reverse-authentication.
    pub fn without_nonce(&self) -> Self {
        Self {
            entry_id: self.entry_id.clone(),
            fingerprint: self.fingerprint.clone(),
            device_name: self.device_name.clone(),
            nonce: None,
        }
    }

    pub fn nonce_bytes(&self) -> Result<Option<Zeroizing<[u8; PAIR_NONCE_LEN]>>, PairingError> {
        self.nonce.as_deref().map(decode_pairing_nonce).transpose()
    }

    #[cfg(feature = "registry")]
    pub fn from_entry(entry: &crate::registry::WireEntry) -> Self {
        let name = if !entry.device_label.trim().is_empty() {
            entry.device_label.clone()
        } else {
            entry.display_name.clone()
        };
        Self {
            entry_id: entry.id.clone(),
            fingerprint: entry.fingerprint(),
            device_name: name,
            nonce: None,
        }
    }

    /// Encode as a compact `rw-pair://v1?id=...&fp=...&name=...[&n=...]` URI.
    pub fn to_uri(&self) -> String {
        let base = format!(
            "{PAIR_URI_PREFIX}id={}&fp={}&name={}",
            pct_encode(&self.entry_id),
            self.fingerprint.trim().to_ascii_lowercase(),
            pct_encode(&self.device_name),
        );
        match self.nonce.as_deref() {
            Some(n) => format!("{base}&n={n}"),
            None => base,
        }
    }

    /// Strictly parse a `rw-pair://v1?...` pairing URI.
    ///
    /// Rejects fragments (`#`), duplicate keys, unknown parameters, oversized
    /// fields, non-64-hex fingerprints, and malformed `n` values (never falling
    /// back to `nonce = None` when `n` is present but invalid).
    pub fn parse_uri(input: &str) -> Result<Self, PairingError> {
        let trimmed = input.trim();
        if trimmed.contains('#') {
            return Err(PairingError::InvalidUri(
                "pairing URI must not contain a `#` fragment".into(),
            ));
        }
        let query = trimmed.strip_prefix(PAIR_URI_PREFIX).ok_or_else(|| {
            PairingError::InvalidUri("expected `rw-pair://v1?...` scheme and version".into())
        })?;
        if query.is_empty() {
            return Err(PairingError::InvalidUri("empty query string".into()));
        }

        let mut id: Option<String> = None;
        let mut fp: Option<String> = None;
        let mut name: Option<String> = None;
        let mut nonce: Option<String> = None;

        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').ok_or_else(|| {
                PairingError::InvalidUri(format!("malformed query parameter `{pair}`"))
            })?;
            match k {
                "id" => {
                    if id.is_some() {
                        return Err(PairingError::InvalidUri("duplicate `id` parameter".into()));
                    }
                    id = Some(pct_decode(v)?);
                }
                "fp" => {
                    if fp.is_some() {
                        return Err(PairingError::InvalidUri("duplicate `fp` parameter".into()));
                    }
                    fp = Some(v.to_string());
                }
                "name" => {
                    if name.is_some() {
                        return Err(PairingError::InvalidUri(
                            "duplicate `name` parameter".into(),
                        ));
                    }
                    name = Some(pct_decode(v)?);
                }
                "n" => {
                    if nonce.is_some() {
                        return Err(PairingError::InvalidUri("duplicate `n` parameter".into()));
                    }
                    let _ = decode_pairing_nonce(v)?;
                    nonce = Some(v.to_string());
                }
                other => {
                    return Err(PairingError::InvalidUri(format!(
                        "unknown query parameter `{other}`"
                    )));
                }
            }
        }

        let entry_id = id.ok_or_else(|| PairingError::InvalidUri("missing `id` parameter".into()))?;
        if entry_id.is_empty() || entry_id.len() > MAX_PAIR_ID_LEN {
            return Err(PairingError::InvalidUri(
                "`id` must be 1..=256 bytes".into(),
            ));
        }

        let fp_raw = fp.ok_or_else(|| PairingError::InvalidUri("missing `fp` parameter".into()))?;
        if fp_raw.len() != 64 || !fp_raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PairingError::InvalidUri(
                "`fp` must be a 64-character hexadecimal SHA-256 fingerprint".into(),
            ));
        }
        let fingerprint = fp_raw.to_ascii_lowercase();

        let device_name =
            name.ok_or_else(|| PairingError::InvalidUri("missing `name` parameter".into()))?;
        if device_name.len() > MAX_PAIR_NAME_LEN {
            return Err(PairingError::InvalidUri(
                "`name` must be at most 256 bytes".into(),
            ));
        }

        Ok(Self {
            entry_id,
            fingerprint,
            device_name,
            nonce,
        })
    }

    /// Deterministic 8-uppercase-hex visual match code formatted as `XXXX · XXXX`.
    pub fn short_sas(&self) -> String {
        short_sas_for(&self.entry_id, &self.fingerprint)
    }

    /// Constant-time verification that `entry` matches both `entry_id` and
    /// canonical `WireEntry::fingerprint()`.
    #[cfg(feature = "registry")]
    pub fn verify_entry(&self, entry: &crate::registry::WireEntry) -> bool {
        let id_ok = entry.id.as_bytes().ct_eq(self.entry_id.as_bytes());
        let entry_fp = entry.fingerprint();
        let self_fp = self.fingerprint.trim().to_ascii_lowercase();
        let fp_ok = entry_fp.as_bytes().ct_eq(self_fp.as_bytes());
        bool::from(id_ok & fp_ok)
    }

    /// Verify against a full `WireDocument` and local persisted revocations:
    /// rejects duplicate `WireEntry.id`s, revoked fingerprints (server or local),
    /// and fingerprint mismatches.
    #[cfg(feature = "registry")]
    pub fn verify_in_document(
        &self,
        doc: &crate::registry::WireDocument,
        local_revoked: &[String],
    ) -> Option<crate::registry::WireEntry> {
        if doc.has_duplicate_ids() {
            return None;
        }
        let entry = doc.entries.iter().find(|e| self.verify_entry(e))?;
        let fp = entry.fingerprint();
        if doc.is_revoked(entry)
            || local_revoked
                .iter()
                .any(|r| bool::from(r.trim().to_ascii_lowercase().as_bytes().ct_eq(fp.as_bytes())))
        {
            return None;
        }
        Some(entry.clone())
    }
}

fn is_valid_lower_hex_fp(fp: &str) -> bool {
    fp.len() == 64 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PairingError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| PairingError::InvalidUri("transcript field exceeds u32".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Canonical injective length-prefixed HMAC-SHA512 transcript for `PairingAck`:
/// `lp("ragewarden:pair-ack:v1") || lp(target_id) || lp(target_fp) || lp(scanner_id) || lp(scanner_fp) || u64_be(created_at)`.
pub fn encode_pair_ack_transcript(
    target_id: &str,
    target_fp: &str,
    scanner_id: &str,
    scanner_fp: &str,
    created_at: u64,
) -> Result<Vec<u8>, PairingError> {
    if target_id.is_empty() || target_id.len() > MAX_PAIR_ID_LEN {
        return Err(PairingError::InvalidUri("invalid target_id length".into()));
    }
    if scanner_id.is_empty() || scanner_id.len() > MAX_PAIR_ID_LEN {
        return Err(PairingError::InvalidUri("invalid scanner_id length".into()));
    }
    let tfp = target_fp.trim().to_ascii_lowercase();
    let sfp = scanner_fp.trim().to_ascii_lowercase();
    if !is_valid_lower_hex_fp(&tfp) || !is_valid_lower_hex_fp(&sfp) {
        return Err(PairingError::InvalidUri(
            "fingerprints must be 64-char hex".into(),
        ));
    }
    let mut out = Vec::with_capacity(
        PAIR_ACK_DOMAIN.len() + target_id.len() + scanner_id.len() + 128 + 28,
    );
    push_lp(&mut out, PAIR_ACK_DOMAIN)?;
    push_lp(&mut out, target_id.as_bytes())?;
    push_lp(&mut out, tfp.as_bytes())?;
    push_lp(&mut out, scanner_id.as_bytes())?;
    push_lp(&mut out, sfp.as_bytes())?;
    out.extend_from_slice(&created_at.to_be_bytes());
    Ok(out)
}

/// Authenticated reverse-pairing acknowledgment posted by scanner A after
/// optically scanning Device B's QR containing ephemeral `nonce`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingAck {
    #[serde(rename = "targetId")]
    pub target_id: String,
    #[serde(rename = "targetFp")]
    pub target_fp: String,
    #[serde(rename = "scannerId")]
    pub scanner_id: String,
    #[serde(rename = "scannerFp")]
    pub scanner_fp: String,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
    pub mac: String,
}

impl PairingAck {
    /// Sign a `PairingAck` for `(target_id, target_fp)` from scanner
    /// `(scanner_id, scanner_fp)` using the ephemeral 256-bit `nonce` scanned
    /// from target's QR. Rejects self-reflection.
    pub fn sign(
        target_id: &str,
        target_fp: &str,
        scanner_id: &str,
        scanner_fp: &str,
        created_at: u64,
        nonce: &[u8; PAIR_NONCE_LEN],
    ) -> Result<Self, PairingError> {
        let tfp = target_fp.trim().to_ascii_lowercase();
        let sfp = scanner_fp.trim().to_ascii_lowercase();
        if target_id == scanner_id || bool::from(tfp.as_bytes().ct_eq(sfp.as_bytes())) {
            return Err(PairingError::InvalidUri(
                "refusing to sign self-reflection pairing ack".into(),
            ));
        }
        let transcript = encode_pair_ack_transcript(target_id, &tfp, scanner_id, &sfp, created_at)?;
        let mut mac = <HmacSha512 as HmacKeyInit>::new_from_slice(nonce)
            .expect("HMAC-SHA512 accepts 32-byte key");
        mac.update(&transcript);
        let tag = mac.finalize().into_bytes();
        Ok(Self {
            target_id: target_id.to_string(),
            target_fp: tfp,
            scanner_id: scanner_id.to_string(),
            scanner_fp: sfp,
            created_at,
            mac: B64URL.encode(tag),
        })
    }

    /// Constant-time cryptographic verification of this ack for Device B's
    /// `(expected_target_id, expected_target_fp, nonce)`. Does not reject on
    /// `created_at` clock skew (freshness is enforced strictly by B's monotonic
    /// session timer + single-use nonce).
    pub fn verify(
        &self,
        expected_target_id: &str,
        expected_target_fp: &str,
        nonce: &[u8; PAIR_NONCE_LEN],
    ) -> bool {
        let expected_tfp = expected_target_fp.trim().to_ascii_lowercase();
        let ack_tfp = self.target_fp.trim().to_ascii_lowercase();
        let ack_sfp = self.scanner_fp.trim().to_ascii_lowercase();
        if !is_valid_lower_hex_fp(&expected_tfp)
            || !is_valid_lower_hex_fp(&ack_tfp)
            || !is_valid_lower_hex_fp(&ack_sfp)
        {
            return false;
        }
        let target_id_ok = self.target_id.as_bytes().ct_eq(expected_target_id.as_bytes());
        let target_fp_ok = ack_tfp.as_bytes().ct_eq(expected_tfp.as_bytes());
        if !bool::from(target_id_ok & target_fp_ok) {
            return false;
        }
        // Reject reflection.
        if self.scanner_id == expected_target_id
            || bool::from(ack_sfp.as_bytes().ct_eq(expected_tfp.as_bytes()))
        {
            return false;
        }
        if self.mac.len() != PAIR_ACK_MAC_B64_LEN {
            return false;
        }
        let Ok(mac_bytes) = B64URL.decode(self.mac.as_bytes()) else {
            return false;
        };
        if mac_bytes.len() != PAIR_ACK_MAC_LEN {
            return false;
        }
        let Ok(transcript) = encode_pair_ack_transcript(
            &self.target_id,
            &ack_tfp,
            &self.scanner_id,
            &ack_sfp,
            self.created_at,
        ) else {
            return false;
        };
        let mut h = <HmacSha512 as HmacKeyInit>::new_from_slice(nonce)
            .expect("HMAC-SHA512 accepts 32-byte key");
        h.update(&transcript);
        let expected_tag = h.finalize().into_bytes();
        let expected_b64 = B64URL.encode(expected_tag);
        bool::from(
            mac_bytes.as_slice().ct_eq(expected_tag.as_slice())
                & self.mac.as_bytes().ct_eq(expected_b64.as_bytes()),
        )
    }
}

/// Volatile, single-use reverse-pairing session held by Device B while showing
/// its QR code. The 256-bit nonce is zeroized immediately upon first valid
/// acceptance, expiry, cancel, or drop.
pub struct PairingSession {
    pub target_id: String,
    pub target_fp: String,
    nonce: Option<Zeroizing<[u8; PAIR_NONCE_LEN]>>,
    pub started_at_mono_ms: u64,
}

impl PairingSession {
    pub fn start(
        target_id: impl Into<String>,
        target_fp: impl Into<String>,
        started_at_mono_ms: u64,
    ) -> (Self, Zeroizing<[u8; PAIR_NONCE_LEN]>) {
        let nonce = generate_pairing_nonce();
        let copy = Zeroizing::new(*nonce);
        (
            Self {
                target_id: target_id.into(),
                target_fp: target_fp.into().trim().to_ascii_lowercase(),
                nonce: Some(nonce),
                started_at_mono_ms,
            },
            copy,
        )
    }

    pub fn from_nonce(
        target_id: impl Into<String>,
        target_fp: impl Into<String>,
        nonce: Zeroizing<[u8; PAIR_NONCE_LEN]>,
        started_at_mono_ms: u64,
    ) -> Self {
        Self {
            target_id: target_id.into(),
            target_fp: target_fp.into().trim().to_ascii_lowercase(),
            nonce: Some(nonce),
            started_at_mono_ms,
        }
    }

    pub fn is_active(&self) -> bool {
        self.nonce.is_some()
    }

    pub fn cancel(&mut self) {
        self.nonce.take();
    }

    /// Inspect a freshly fetched `WireDocument` for a valid `PairingAck` bound
    /// to this session's ephemeral nonce. On first valid match, atomically
    /// consumes and zeroizes the nonce (single-use) and returns the verified
    /// live scanner `WireEntry`.
    #[cfg(feature = "registry")]
    pub fn try_accept_from_document(
        &mut self,
        doc: &crate::registry::WireDocument,
        local_revoked: &[String],
        now_mono_ms: u64,
    ) -> Option<crate::registry::WireEntry> {
        if now_mono_ms.saturating_sub(self.started_at_mono_ms) > PAIR_SESSION_TTL_MS {
            self.nonce.take();
            return None;
        }
        let nonce = self.nonce.as_ref()?;
        if doc.has_duplicate_ids() {
            return None;
        }
        for ack in &doc.pair_acks {
            if !ack.verify(&self.target_id, &self.target_fp, nonce) {
                continue;
            }
            let Some(scanner) = doc.entries.iter().find(|e| {
                bool::from(
                    e.id.as_bytes().ct_eq(ack.scanner_id.as_bytes())
                        & e.fingerprint()
                            .as_bytes()
                            .ct_eq(ack.scanner_fp.trim().to_ascii_lowercase().as_bytes()),
                )
            }) else {
                continue;
            };
            let sfp = scanner.fingerprint();
            if doc.is_revoked(scanner)
                || local_revoked.iter().any(|r| {
                    bool::from(r.trim().to_ascii_lowercase().as_bytes().ct_eq(sfp.as_bytes()))
                })
            {
                continue;
            }
            let matched = scanner.clone();
            self.nonce.take();
            return Some(matched);
        }
        None
    }
}

/// Deterministic 8-uppercase-hex visual match code (`XXXX · XXXX`) derived from
/// `SHA-512("ragewarden:pair-sas:v1" || entry_id || ":" || fingerprint)`.
pub fn short_sas_for(entry_id: &str, fingerprint: &str) -> String {
    let mut h = Sha512::new();
    h.update(PAIR_SAS_DOMAIN);
    h.update(entry_id.as_bytes());
    h.update(b":");
    h.update(fingerprint.trim().to_ascii_lowercase().as_bytes());
    let d = h.finalize();
    format!("{:02X}{:02X} · {:02X}{:02X}", d[0], d[1], d[2], d[3])
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if is_unreserved(b) {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn pct_decode(s: &str) -> Result<String, PairingError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PairingError::InvalidUri(
                    "truncated percent-encoding".into(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                PairingError::InvalidUri("invalid hex digit in percent-encoding".into())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                PairingError::InvalidUri("invalid hex digit in percent-encoding".into())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| PairingError::InvalidUri("percent-decoded value is not valid UTF-8".into()))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn pubkey_digest8(armored_pubkey: &str) -> String {
    let mut h = Sha512::new();
    h.update(PUBKEY_QR_DIGEST_DOMAIN);
    h.update(armored_pubkey.as_bytes());
    let d = h.finalize();
    format!("{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3])
}

/// Split a validated `age1mlkem1024x255191...` public key into `frames`
/// balanced `rw-pub:<index>/<total>:<digest8>:<chunk>` QR frames.
///
/// Recommended `frames` is [`DEFAULT_PUBKEY_FRAMES`] (3), producing ~890-byte
/// frames that comfortably fit in a Version 21 ECC-L QR code.
pub fn encode_pubkey_frames(
    armored_pubkey: &str,
    frames: usize,
) -> Result<Vec<String>, PairingError> {
    let trimmed = armored_pubkey.trim();
    HybridPqRecipient::from_armored(trimmed)
        .map_err(|e| PairingError::InvalidPubkey(e.to_string()))?;

    if frames == 0 || frames > MAX_PUBKEY_FRAMES {
        return Err(PairingError::InvalidFrame(format!(
            "frame count must be between 1 and {MAX_PUBKEY_FRAMES}, got {frames}"
        )));
    }
    if frames > trimmed.len() {
        return Err(PairingError::InvalidFrame(
            "frame count exceeds key length".into(),
        ));
    }

    let digest8 = pubkey_digest8(trimmed);
    let base = trimmed.len() / frames;
    let rem = trimmed.len() % frames;
    let mut out = Vec::with_capacity(frames);
    let mut offset = 0usize;

    for idx in 0..frames {
        let len = base + usize::from(idx < rem);
        let chunk = &trimmed[offset..offset + len];
        offset += len;
        out.push(format!(
            "{PUBKEY_FRAME_PREFIX}{}/{}:{digest8}:{chunk}",
            idx + 1,
            frames,
        ));
    }

    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameProgress {
    pub received: usize,
    pub total: usize,
    pub complete: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PubkeyFrameAssembler {
    total: Option<usize>,
    digest8: Option<String>,
    chunks: Vec<Option<String>>,
}

impl PubkeyFrameAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.total = None;
        self.digest8 = None;
        self.chunks.clear();
    }

    pub fn progress(&self) -> FrameProgress {
        let total = self.total.unwrap_or(0);
        let received = self.chunks.iter().filter(|c| c.is_some()).count();
        FrameProgress {
            received,
            total,
            complete: total > 0 && received == total,
        }
    }

    /// Feed a scanned `rw-pub:<index>/<total>:<digest8>:<chunk>` frame.
    ///
    /// Out-of-order frames and idempotent duplicate frames are accepted; frames
    /// from a different key (`digest8`) or mismatched frame count (`total`) are
    /// rejected.
    pub fn push_frame(&mut self, frame: &str) -> Result<FrameProgress, PairingError> {
        let trimmed = frame.trim();
        let rest = trimmed.strip_prefix(PUBKEY_FRAME_PREFIX).ok_or_else(|| {
            PairingError::InvalidFrame(format!("missing `{PUBKEY_FRAME_PREFIX}` prefix"))
        })?;

        let mut parts = rest.splitn(3, ':');
        let frac = parts
            .next()
            .ok_or_else(|| PairingError::InvalidFrame("missing frame index/total".into()))?;
        let digest8 = parts
            .next()
            .ok_or_else(|| PairingError::InvalidFrame("missing frame digest".into()))?;
        let chunk = parts
            .next()
            .ok_or_else(|| PairingError::InvalidFrame("missing frame chunk".into()))?;

        let (idx_s, total_s) = frac
            .split_once('/')
            .ok_or_else(|| PairingError::InvalidFrame("expected `<index>/<total>`".into()))?;
        let index: usize = idx_s
            .parse()
            .map_err(|_| PairingError::InvalidFrame("invalid frame index".into()))?;
        let total: usize = total_s
            .parse()
            .map_err(|_| PairingError::InvalidFrame("invalid total frame count".into()))?;

        if total == 0 || total > MAX_PUBKEY_FRAMES {
            return Err(PairingError::InvalidFrame(format!(
                "total frame count out of bounds: {total}"
            )));
        }
        if index == 0 || index > total {
            return Err(PairingError::InvalidFrame(format!(
                "frame index {index} out of bounds 1..={total}"
            )));
        }
        if digest8.len() != 8
            || !digest8
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(PairingError::InvalidFrame(
                "digest8 must be 8 lowercase hex characters".into(),
            ));
        }
        if chunk.is_empty() || !chunk.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(PairingError::InvalidFrame(
                "frame chunk must be non-empty ASCII alphanumeric".into(),
            ));
        }

        match (self.total, self.digest8.as_deref()) {
            (Some(exp_total), Some(exp_digest)) => {
                if total != exp_total {
                    return Err(PairingError::Assembly(format!(
                        "mismatched frame total: expected {exp_total}, got {total}"
                    )));
                }
                if digest8 != exp_digest {
                    return Err(PairingError::Assembly(format!(
                        "mismatched key digest: expected {exp_digest}, got {digest8}"
                    )));
                }
            }
            _ => {
                self.total = Some(total);
                self.digest8 = Some(digest8.to_string());
                self.chunks = vec![None; total];
            }
        }

        let slot = &mut self.chunks[index - 1];
        if let Some(existing) = slot.as_deref() {
            if existing != chunk {
                return Err(PairingError::Assembly(format!(
                    "conflicting payload for frame {index}/{total}"
                )));
            }
        } else {
            *slot = Some(chunk.to_string());
        }

        Ok(self.progress())
    }

    /// Reassemble the full armored `mlkem1024x25519-sha512` public key once all
    /// frames have been received, verifying both the SHA-512 `digest8` and full
    /// ML-KEM-1024 + X25519 key validity.
    pub fn finish(&self) -> Result<ArmoredAgeRecipient, PairingError> {
        let total = self
            .total
            .ok_or_else(|| PairingError::Assembly("no frames received".into()))?;
        let expected_digest = self
            .digest8
            .as_deref()
            .ok_or_else(|| PairingError::Assembly("no frames received".into()))?;

        let mut full = String::new();
        for (i, slot) in self.chunks.iter().enumerate() {
            let chunk = slot.as_deref().ok_or_else(|| {
                PairingError::Assembly(format!("missing frame {}/{total}", i + 1))
            })?;
            full.push_str(chunk);
        }

        let actual_digest = pubkey_digest8(&full);
        if actual_digest != expected_digest {
            return Err(PairingError::Assembly(format!(
                "reassembled digest mismatch: expected {expected_digest}, got {actual_digest}"
            )));
        }

        HybridPqRecipient::from_armored(&full)
            .map_err(|e| PairingError::InvalidPubkey(e.to_string()))?;

        ArmoredAgeRecipient::try_new(full)
            .map_err(|e| PairingError::InvalidPubkey(e.to_string()))
    }
}

struct QrVersionSpec {
    version: usize,
    total_cw: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data_cw: usize,
    g2_blocks: usize,
    g2_data_cw: usize,
    align: &'static [usize],
}

impl QrVersionSpec {
    const fn size(&self) -> usize {
        17 + 4 * self.version
    }

    const fn total_data_cw(&self) -> usize {
        self.g1_blocks * self.g1_data_cw + self.g2_blocks * self.g2_data_cw
    }

    const fn char_count_bits(&self) -> usize {
        if self.version <= 9 { 8 } else { 16 }
    }

    const fn max_byte_capacity(&self) -> usize {
        (self.total_data_cw() * 8 - (4 + self.char_count_bits())) / 8
    }
}

/// ISO/IEC 18004 Table 9 (Error Correction Level L) and Table E.1 (Alignment
/// Pattern coordinates) for Versions 1..=25.
const QR_VERSIONS_L: [QrVersionSpec; 25] = [
    QrVersionSpec { version: 1,  total_cw: 26,   ec_per_block: 7,  g1_blocks: 1, g1_data_cw: 19,  g2_blocks: 0, g2_data_cw: 0,   align: &[] },
    QrVersionSpec { version: 2,  total_cw: 44,   ec_per_block: 10, g1_blocks: 1, g1_data_cw: 34,  g2_blocks: 0, g2_data_cw: 0,   align: &[6, 18] },
    QrVersionSpec { version: 3,  total_cw: 70,   ec_per_block: 15, g1_blocks: 1, g1_data_cw: 55,  g2_blocks: 0, g2_data_cw: 0,   align: &[6, 22] },
    QrVersionSpec { version: 4,  total_cw: 100,  ec_per_block: 20, g1_blocks: 1, g1_data_cw: 80,  g2_blocks: 0, g2_data_cw: 0,   align: &[6, 26] },
    QrVersionSpec { version: 5,  total_cw: 134,  ec_per_block: 26, g1_blocks: 1, g1_data_cw: 108, g2_blocks: 0, g2_data_cw: 0,   align: &[6, 30] },
    QrVersionSpec { version: 6,  total_cw: 172,  ec_per_block: 18, g1_blocks: 2, g1_data_cw: 68,  g2_blocks: 0, g2_data_cw: 0,   align: &[6, 34] },
    QrVersionSpec { version: 7,  total_cw: 196,  ec_per_block: 20, g1_blocks: 2, g1_data_cw: 78,  g2_blocks: 0, g2_data_cw: 0,   align: &[6, 22, 38] },
    QrVersionSpec { version: 8,  total_cw: 242,  ec_per_block: 24, g1_blocks: 2, g1_data_cw: 97,  g2_blocks: 0, g2_data_cw: 0,   align: &[6, 24, 42] },
    QrVersionSpec { version: 9,  total_cw: 292,  ec_per_block: 30, g1_blocks: 2, g1_data_cw: 116, g2_blocks: 0, g2_data_cw: 0,   align: &[6, 26, 46] },
    QrVersionSpec { version: 10, total_cw: 346,  ec_per_block: 18, g1_blocks: 2, g1_data_cw: 68,  g2_blocks: 2, g2_data_cw: 69,  align: &[6, 28, 50] },
    QrVersionSpec { version: 11, total_cw: 404,  ec_per_block: 20, g1_blocks: 4, g1_data_cw: 81,  g2_blocks: 0, g2_data_cw: 0,   align: &[6, 30, 54] },
    QrVersionSpec { version: 12, total_cw: 466,  ec_per_block: 24, g1_blocks: 2, g1_data_cw: 92,  g2_blocks: 2, g2_data_cw: 93,  align: &[6, 32, 58] },
    QrVersionSpec { version: 13, total_cw: 532,  ec_per_block: 26, g1_blocks: 4, g1_data_cw: 107, g2_blocks: 0, g2_data_cw: 0,   align: &[6, 34, 62] },
    QrVersionSpec { version: 14, total_cw: 581,  ec_per_block: 30, g1_blocks: 3, g1_data_cw: 115, g2_blocks: 1, g2_data_cw: 116, align: &[6, 26, 46, 66] },
    QrVersionSpec { version: 15, total_cw: 655,  ec_per_block: 22, g1_blocks: 5, g1_data_cw: 87,  g2_blocks: 1, g2_data_cw: 88,  align: &[6, 26, 48, 70] },
    QrVersionSpec { version: 16, total_cw: 733,  ec_per_block: 24, g1_blocks: 5, g1_data_cw: 98,  g2_blocks: 1, g2_data_cw: 99,  align: &[6, 26, 50, 74] },
    QrVersionSpec { version: 17, total_cw: 815,  ec_per_block: 28, g1_blocks: 1, g1_data_cw: 107, g2_blocks: 5, g2_data_cw: 108, align: &[6, 30, 54, 78] },
    QrVersionSpec { version: 18, total_cw: 901,  ec_per_block: 30, g1_blocks: 5, g1_data_cw: 120, g2_blocks: 1, g2_data_cw: 121, align: &[6, 30, 56, 82] },
    QrVersionSpec { version: 19, total_cw: 991,  ec_per_block: 28, g1_blocks: 3, g1_data_cw: 113, g2_blocks: 4, g2_data_cw: 114, align: &[6, 30, 58, 86] },
    QrVersionSpec { version: 20, total_cw: 1085, ec_per_block: 28, g1_blocks: 3, g1_data_cw: 107, g2_blocks: 5, g2_data_cw: 108, align: &[6, 34, 62, 90] },
    QrVersionSpec { version: 21, total_cw: 1156, ec_per_block: 28, g1_blocks: 4, g1_data_cw: 116, g2_blocks: 4, g2_data_cw: 117, align: &[6, 28, 50, 72, 94] },
    QrVersionSpec { version: 22, total_cw: 1258, ec_per_block: 28, g1_blocks: 2, g1_data_cw: 111, g2_blocks: 7, g2_data_cw: 112, align: &[6, 26, 50, 74, 98] },
    QrVersionSpec { version: 23, total_cw: 1364, ec_per_block: 30, g1_blocks: 4, g1_data_cw: 121, g2_blocks: 5, g2_data_cw: 122, align: &[6, 30, 54, 78, 102] },
    QrVersionSpec { version: 24, total_cw: 1474, ec_per_block: 30, g1_blocks: 6, g1_data_cw: 117, g2_blocks: 4, g2_data_cw: 118, align: &[6, 28, 54, 80, 106] },
    QrVersionSpec { version: 25, total_cw: 1588, ec_per_block: 26, g1_blocks: 8, g1_data_cw: 106, g2_blocks: 4, g2_data_cw: 107, align: &[6, 32, 58, 84, 110] },
];

/// Generate an ISO/IEC 18004 Byte-mode ECC-L QR code matrix (`true` = dark
/// module, `false` = light module) for `data`, supporting Versions 1..=25 (up
/// to 1,273 UTF-8 bytes).
pub fn qr_matrix(data: &str) -> Result<Vec<Vec<bool>>, PairingError> {
    let (flat, size) = qr_matrix_flat(data)?;
    Ok(flat
        .chunks_exact(size)
        .map(|row| row.iter().map(|&b| b != 0).collect())
        .collect())
}

fn qr_matrix_flat(data: &str) -> Result<(Vec<u8>, usize), PairingError> {
    let bytes = data.as_bytes();
    let spec = QR_VERSIONS_L
        .iter()
        .find(|v| bytes.len() <= v.max_byte_capacity())
        .ok_or_else(|| {
            PairingError::QrEncode(format!(
                "payload of {} bytes exceeds Version 25 ECC-L capacity ({} bytes)",
                bytes.len(),
                QR_VERSIONS_L[24].max_byte_capacity()
            ))
        })?;

    let data_codewords = encode_byte_mode_codewords(bytes, spec);
    let final_codewords = interleave_with_ecc(&data_codewords, spec);
    debug_assert_eq!(final_codewords.len(), spec.total_cw);

    let size = spec.size();
    let (mut unmasked, is_function) = build_function_matrix(spec);
    place_data_bits_in_place(&mut unmasked, &is_function, size, &final_codewords);

    let mut candidate = vec![0u8; size * size];
    let mut best = vec![0u8; size * size];
    let mut best_penalty = u32::MAX;

    for mask_id in 0u8..8 {
        apply_mask_into(&unmasked, &is_function, size, mask_id, &mut candidate);
        write_format_bits_flat(&mut candidate, size, mask_id);
        let penalty = evaluate_penalty_flat(&candidate, size);
        if penalty < best_penalty {
            best_penalty = penalty;
            std::mem::swap(&mut best, &mut candidate);
        }
    }

    Ok((best, size))
}

/// Render `data` as a terminal-ready QR code using Unicode half-block
/// characters (`█`, `▀`, `▄`, ` `) with a 2-module quiet zone around all four
/// edges. Uses light-on-dark polarity (white quiet zone, dark modules) so dark
/// terminal emulators scan cleanly with phone cameras.
pub fn render_ascii_qr(data: &str) -> Result<String, PairingError> {
    let (matrix, size) = qr_matrix_flat(data)?;
    let quiet = 2usize;
    let padded = size + quiet * 2;

    let is_light = |r: usize, c: usize| -> bool {
        if r < quiet || r >= quiet + size || c < quiet || c >= quiet + size {
            true
        } else {
            matrix[(r - quiet) * size + (c - quiet)] == 0
        }
    };

    let rows_out = padded.div_ceil(2);
    let mut out = String::with_capacity(rows_out * (padded * 3 + 1));
    let mut r = 0usize;
    while r < padded {
        for c in 0..padded {
            let top = is_light(r, c);
            let bot = if r + 1 < padded {
                is_light(r + 1, c)
            } else {
                true
            };
            let ch = match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        r += 2;
        if r < padded {
            out.push('\n');
        }
    }
    Ok(out)
}

fn encode_byte_mode_codewords(bytes: &[u8], spec: &QrVersionSpec) -> Vec<u8> {
    let total_data_cw = spec.total_data_cw();
    let mut cw = Vec::with_capacity(total_data_cw);
    let len = bytes.len();

    // Byte mode indicator (0b0100, 4 bits) + character count (8 bits for V1..9,
    // 16 bits for V10..25). Both 4+8=12 and 4+16=20 leave a 4-bit nibble carry,
    // so every payload byte is nibble-shifted by 4 bits and the 4-bit zero
    // terminator always finishes an exact byte boundary.
    let mut carry: u8;
    if spec.version <= 9 {
        cw.push(0x40 | ((len >> 4) as u8));
        carry = ((len & 0x0f) as u8) << 4;
    } else {
        cw.push(0x40 | ((len >> 12) as u8));
        cw.push(((len >> 4) & 0xff) as u8);
        carry = ((len & 0x0f) as u8) << 4;
    }

    for &b in bytes {
        cw.push(carry | (b >> 4));
        carry = (b & 0x0f) << 4;
    }
    // Low nibble + 4-bit zero terminator (always fits since max_byte_capacity leaves >= 4 bits).
    cw.push(carry);

    let mut pad_idx = 0usize;
    while cw.len() < total_data_cw {
        cw.push(if pad_idx & 1 == 0 { 0xEC } else { 0x11 });
        pad_idx += 1;
    }
    cw
}

/// Precomputed GF(256) exp/log lookup tables modulo primitive polynomial `0x11D`.
/// `GF_EXP[512..768]` is zero-filled so a zero polynomial coefficient can be
/// represented by `poly_log = 512`, enabling branchless Reed-Solomon updates.
const GF_TABLES: ([u8; 768], [u8; 256]) = {
    let mut exp = [0u8; 768];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
};

const GF_EXP: [u8; 768] = GF_TABLES.0;
const GF_LOG: [u8; 256] = GF_TABLES.1;

/// Multiply two elements in GF(256) modulo primitive polynomial `0x11D`.
#[inline(always)]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[usize::from(GF_LOG[usize::from(a)]) + usize::from(GF_LOG[usize::from(b)])]
    }
}

fn rs_generator(ec_len: usize) -> Vec<u8> {
    let mut poly = Vec::with_capacity(ec_len + 1);
    poly.push(1u8);
    let mut root = 1u8;
    for _ in 0..ec_len {
        let prev_len = poly.len();
        poly.push(0);
        for j in (0..prev_len).rev() {
            poly[j + 1] ^= gf_mul(poly[j], root);
        }
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder_into(data: &[u8], poly_logs: &[u16], rem: &mut [u8]) {
    let ec_len = poly_logs.len();
    debug_assert_eq!(rem.len(), ec_len);
    rem.fill(0);
    let last = ec_len - 1;
    for &byte in data {
        let factor = byte ^ rem[0];
        if factor != 0 {
            let log_factor = usize::from(GF_LOG[usize::from(factor)]);
            for j in 0..last {
                rem[j] = rem[j + 1] ^ GF_EXP[log_factor + usize::from(poly_logs[j])];
            }
            rem[last] = GF_EXP[log_factor + usize::from(poly_logs[last])];
        } else {
            rem.copy_within(1.., 0);
            rem[last] = 0;
        }
    }
}

fn interleave_with_ecc(data_cw: &[u8], spec: &QrVersionSpec) -> Vec<u8> {
    let num_blocks = spec.g1_blocks + spec.g2_blocks;
    let ec_len = spec.ec_per_block;

    let poly = rs_generator(ec_len);
    let mut poly_logs = [512u16; 32];
    for j in 0..ec_len {
        let coeff = poly[j + 1];
        if coeff != 0 {
            poly_logs[j] = u16::from(GF_LOG[usize::from(coeff)]);
        }
    }
    let poly_logs = &poly_logs[..ec_len];

    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(num_blocks);
    let mut ec_flat = vec![0u8; num_blocks * ec_len];

    let mut offset = 0usize;
    let mut blk_idx = 0usize;
    for _ in 0..spec.g1_blocks {
        let slice = &data_cw[offset..offset + spec.g1_data_cw];
        offset += spec.g1_data_cw;
        rs_remainder_into(
            slice,
            poly_logs,
            &mut ec_flat[blk_idx * ec_len..(blk_idx + 1) * ec_len],
        );
        data_blocks.push(slice);
        blk_idx += 1;
    }
    for _ in 0..spec.g2_blocks {
        let slice = &data_cw[offset..offset + spec.g2_data_cw];
        offset += spec.g2_data_cw;
        rs_remainder_into(
            slice,
            poly_logs,
            &mut ec_flat[blk_idx * ec_len..(blk_idx + 1) * ec_len],
        );
        data_blocks.push(slice);
        blk_idx += 1;
    }
    debug_assert_eq!(offset, data_cw.len());

    let max_data_cw = spec.g1_data_cw.max(spec.g2_data_cw);
    let mut out = Vec::with_capacity(spec.total_cw);
    for col in 0..max_data_cw {
        for block in &data_blocks {
            if col < block.len() {
                out.push(block[col]);
            }
        }
    }
    for col in 0..ec_len {
        for b in 0..num_blocks {
            out.push(ec_flat[b * ec_len + col]);
        }
    }
    out
}

fn build_function_matrix(spec: &QrVersionSpec) -> (Vec<u8>, Vec<u8>) {
    let size = spec.size();
    let mut modules = vec![0u8; size * size];
    let mut is_fn = vec![0u8; size * size];

    let mut set_fn = |r: usize, c: usize, dark: bool| {
        let idx = r * size + c;
        modules[idx] = u8::from(dark);
        is_fn[idx] = 1;
    };

    for (cr, cc) in [(3isize, 3isize), (3, size as isize - 4), (size as isize - 4, 3)] {
        for dr in -4isize..=4 {
            for dc in -4isize..=4 {
                let r = cr + dr;
                let c = cc + dc;
                if r >= 0 && r < size as isize && c >= 0 && c < size as isize {
                    let dist = dr.abs().max(dc.abs());
                    let dark = dist != 2 && dist != 4;
                    set_fn(r as usize, c as usize, dark);
                }
            }
        }
    }

    for &ar in spec.align {
        for &ac in spec.align {
            let overlaps_finder = (ar == 6 && ac == 6)
                || (ar == 6 && ac == size - 7)
                || (ar == size - 7 && ac == 6);
            if overlaps_finder {
                continue;
            }
            for dr in -2isize..=2 {
                for dc in -2isize..=2 {
                    let dist = dr.abs().max(dc.abs());
                    set_fn((ar as isize + dr) as usize, (ac as isize + dc) as usize, dist != 1);
                }
            }
        }
    }

    for i in 8..(size - 8) {
        let dark = i % 2 == 0;
        set_fn(6, i, dark);
        set_fn(i, 6, dark);
    }

    set_fn(size - 8, 8, true);

    for i in 0..=8 {
        if i != 6 {
            set_fn(8, i, false);
            set_fn(i, 8, false);
        }
    }
    for i in (size - 8)..size {
        set_fn(8, i, false);
    }
    for i in (size - 7)..size {
        set_fn(i, 8, false);
    }

    if spec.version >= 7 {
        let v_bits = version_info_bits(spec.version);
        for i in 0..18 {
            let dark = ((v_bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_fn(a, b, dark);
            set_fn(b, a, dark);
        }
    }

    (modules, is_fn)
}

fn bch_remainder(mut data: u32, poly: u32, poly_deg: u32) -> u32 {
    let mut rem = data << poly_deg;
    let msb = 1u32 << poly_deg;
    for shift in (0..=17).rev() {
        if (rem & (msb << shift)) != 0 {
            rem ^= poly << shift;
        }
    }
    data = (data << poly_deg) | rem;
    data
}

fn format_info_bits(mask_id: u8) -> u32 {
    let data = (0b01u32 << 3) | u32::from(mask_id & 0x07);
    bch_remainder(data, 0x537, 10) ^ 0x5412
}

fn version_info_bits(version: usize) -> u32 {
    bch_remainder(version as u32, 0x1F25, 12)
}

fn write_format_bits_flat(modules: &mut [u8], size: usize, mask_id: u8) {
    let bits = format_info_bits(mask_id);
    let bit = |pos: usize| ((bits >> pos) & 1) as u8;

    let row8 = 8 * size;
    for i in 0..=5 {
        modules[row8 + i] = bit(14 - i);
    }
    modules[row8 + 7] = bit(8);
    modules[row8 + 8] = bit(7);
    modules[7 * size + 8] = bit(6);
    for i in 0..=5 {
        modules[(5 - i) * size + 8] = bit(5 - i);
    }

    for i in 0..7 {
        modules[(size - 1 - i) * size + 8] = bit(14 - i);
    }
    for i in 0..8 {
        modules[row8 + size - 8 + i] = bit(7 - i);
    }
}

fn place_data_bits_in_place(modules: &mut [u8], is_fn: &[u8], size: usize, codewords: &[u8]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;

    let mut right = size as isize - 1;
    let mut upward = true;

    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let r = if upward { size - 1 - step } else { step };
            let row_off = r * size;
            for dx in 0..2isize {
                let c = (right - dx) as usize;
                let idx = row_off + c;
                if is_fn[idx] == 0 {
                    let dark = if bit_idx < total_bits {
                        let byte = codewords[bit_idx >> 3];
                        (byte >> (7 - (bit_idx & 7))) & 1
                    } else {
                        0
                    };
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
}

const MASK6_PAT: [[u8; 6]; 6] = {
    let mut pat = [[0u8; 6]; 6];
    let mut r = 0usize;
    while r < 6 {
        let mut c = 0usize;
        while c < 6 {
            if ((r * c) % 2 + (r * c) % 3) % 2 == 0 {
                pat[r][c] = 1;
            }
            c += 1;
        }
        r += 1;
    }
    pat
};

const MASK7_PAT: [[u8; 6]; 6] = {
    let mut pat = [[0u8; 6]; 6];
    let mut r = 0usize;
    while r < 6 {
        let mut c = 0usize;
        while c < 6 {
            if ((r + c) % 2 + (r * c) % 3) % 2 == 0 {
                pat[r][c] = 1;
            }
            c += 1;
        }
        r += 1;
    }
    pat
};

#[cfg(test)]
fn mask_condition(mask_id: u8, r: usize, c: usize) -> bool {
    match mask_id {
        0 => (r + c) % 2 == 0,
        1 => r % 2 == 0,
        2 => c % 3 == 0,
        3 => (r + c) % 3 == 0,
        4 => (r / 2 + c / 3) % 2 == 0,
        5 => (r * c) % 2 + (r * c) % 3 == 0,
        6 => ((r * c) % 2 + (r * c) % 3) % 2 == 0,
        7 => ((r + c) % 2 + (r * c) % 3) % 2 == 0,
        _ => unreachable!(),
    }
}

fn apply_mask_into(unmasked: &[u8], is_fn: &[u8], size: usize, mask_id: u8, out: &mut [u8]) {
    out.copy_from_slice(unmasked);
    match mask_id {
        0 => {
            for r in 0..size {
                let row = r * size;
                let mut c = r & 1;
                while c < size {
                    let idx = row + c;
                    out[idx] ^= is_fn[idx] ^ 1;
                    c += 2;
                }
            }
        }
        1 => {
            let mut r = 0;
            while r < size {
                let row = r * size;
                let o = &mut out[row..row + size];
                let f = &is_fn[row..row + size];
                for c in 0..size {
                    o[c] ^= f[c] ^ 1;
                }
                r += 2;
            }
        }
        2 => {
            for r in 0..size {
                let row = r * size;
                let mut c = 0;
                while c < size {
                    let idx = row + c;
                    out[idx] ^= is_fn[idx] ^ 1;
                    c += 3;
                }
            }
        }
        3 => {
            for r in 0..size {
                let row = r * size;
                let mut c = (3 - (r % 3)) % 3;
                while c < size {
                    let idx = row + c;
                    out[idx] ^= is_fn[idx] ^ 1;
                    c += 3;
                }
            }
        }
        4 => {
            for r in 0..size {
                let row = r * size;
                let mut c = if (r >> 1) & 1 == 0 { 0 } else { 3 };
                while c < size {
                    let end = (c + 3).min(size);
                    for col in c..end {
                        let idx = row + col;
                        out[idx] ^= is_fn[idx] ^ 1;
                    }
                    c += 6;
                }
            }
        }
        5 => {
            for r in 0..size {
                let row = r * size;
                let step = match r % 6 {
                    0 => 1,
                    2 | 4 => 3,
                    3 => 2,
                    _ => 6,
                };
                let mut c = 0;
                while c < size {
                    let idx = row + c;
                    out[idx] ^= is_fn[idx] ^ 1;
                    c += step;
                }
            }
        }
        6 => apply_periodic6_mask(out, is_fn, size, &MASK6_PAT),
        7 => apply_periodic6_mask(out, is_fn, size, &MASK7_PAT),
        _ => unreachable!(),
    }
}

#[inline]
fn apply_periodic6_mask(out: &mut [u8], is_fn: &[u8], size: usize, pat: &[[u8; 6]; 6]) {
    let mut r_mod = 0usize;
    for r in 0..size {
        let row = r * size;
        let p = &pat[r_mod];
        let o = &mut out[row..row + size];
        let f = &is_fn[row..row + size];
        let mut c = 0usize;
        while c + 6 <= size {
            o[c] ^= p[0] & (f[c] ^ 1);
            o[c + 1] ^= p[1] & (f[c + 1] ^ 1);
            o[c + 2] ^= p[2] & (f[c + 2] ^ 1);
            o[c + 3] ^= p[3] & (f[c + 3] ^ 1);
            o[c + 4] ^= p[4] & (f[c + 4] ^ 1);
            o[c + 5] ^= p[5] & (f[c + 5] ^ 1);
            c += 6;
        }
        let mut rem = 0usize;
        while c < size {
            o[c] ^= p[rem] & (f[c] ^ 1);
            c += 1;
            rem += 1;
        }
        r_mod += 1;
        if r_mod == 6 {
            r_mod = 0;
        }
    }
}

#[inline(always)]
fn eval_row_branchless(row: &[u8]) -> (u32, u32) {
    const PAT_A_BITS: u16 = 0b101_1101_0000;
    const PAT_B_BITS: u16 = 0b000_0101_1101;
    let first = row[0];
    let mut run_color = first;
    let mut run_len = 1u8;
    let mut r1 = 0u32;
    let mut pat = 0u32;
    let mut win = u16::from(first);

    let pre = row.len().min(10);
    for &v in &row[1..pre] {
        let mask = 0u8.wrapping_sub(u8::from(v == run_color));
        run_len = (run_len & mask) + 1;
        run_color = v;
        r1 += u32::from(run_len == 5) * 3 + u32::from(run_len > 5);
        win = (win << 1) | u16::from(v);
    }
    for &v in &row[pre..] {
        let mask = 0u8.wrapping_sub(u8::from(v == run_color));
        run_len = (run_len & mask) + 1;
        run_color = v;
        r1 += u32::from(run_len == 5) * 3 + u32::from(run_len > 5);
        win = ((win << 1) | u16::from(v)) & 0x7FF;
        pat += u32::from((win == PAT_A_BITS) | (win == PAT_B_BITS));
    }
    (r1, pat)
}

fn evaluate_penalty_flat(modules: &[u8], size: usize) -> u32 {
    const PAT_A_BITS: u16 = 0b101_1101_0000;
    const PAT_B_BITS: u16 = 0b000_0101_1101;
    // Max supported QR version is V25 -> size = 117 <= 128.
    debug_assert!(size <= 128);

    let mut penalty = 0u32;
    let mut pat_hits = 0u32;

    let mut col_color_buf = [0u8; 128];
    let mut col_run_buf = [1u8; 128];
    let mut col_r1_buf = [0u8; 128];
    let mut dark_buf = [0u8; 128];
    let mut col_win_buf = [0u16; 128];
    let mut col_pat_buf = [0u16; 128];

    let col_color = &mut col_color_buf[..size];
    let col_run = &mut col_run_buf[..size];
    let col_r1_acc = &mut col_r1_buf[..size];
    let dark_acc = &mut dark_buf[..size];
    let col_win = &mut col_win_buf[..size];
    let col_pat_acc = &mut col_pat_buf[..size];

    {
        let row0 = &modules[..size];
        let (r1, pat) = eval_row_branchless(row0);
        penalty += r1;
        pat_hits += pat;
        col_color.copy_from_slice(row0);
        dark_acc.copy_from_slice(row0);
        for c in 0..size {
            col_win[c] = u16::from(row0[c]);
        }
    }

    // Remaining rows in strict row-major order with pure-u8 / pure-u16 SIMD-friendly loops:
    // Rules 1 & 3 (rows), Rule 2 (2x2 blocks), Rules 1 & 3 (columns), Rule 4 (dark).
    let mut blocks_2x2_total = 0u32;
    for r in 1..size {
        let prev_row = &modules[(r - 1) * size..r * size];
        let row = &modules[r * size..(r + 1) * size];

        let (r1, pat) = eval_row_branchless(row);
        penalty += r1;
        pat_hits += pat;

        let mut blocks_2x2 = 0u8;
        for c in 0..(size - 1) {
            let a = prev_row[c];
            let diff = (a ^ prev_row[c + 1]) | (a ^ row[c]) | (a ^ row[c + 1]);
            blocks_2x2 += u8::from(diff == 0);
        }
        blocks_2x2_total += u32::from(blocks_2x2);

        // Column Rule 1 + Rule 4 dark accumulation (pure u8 SIMD-vectorizable;
        // max per-column Rule 1 penalty and dark count are both <= size <= 117 < 255).
        for c in 0..size {
            let v = row[c];
            dark_acc[c] += v;
            let mask = 0u8.wrapping_sub(u8::from(v == col_color[c]));
            let rl = (col_run[c] & mask) + 1;
            col_run[c] = rl;
            col_color[c] = v;
            let add3 = u8::from(rl == 5);
            let add1 = u8::from(rl > 5);
            col_r1_acc[c] += (add3 << 1) + add3 + add1;
        }

        if r < 10 {
            for c in 0..size {
                col_win[c] = (col_win[c] << 1) | u16::from(row[c]);
            }
        } else {
            for c in 0..size {
                let w = ((col_win[c] << 1) | u16::from(row[c])) & 0x7FF;
                col_win[c] = w;
                col_pat_acc[c] += u16::from((w == PAT_A_BITS) | (w == PAT_B_BITS));
            }
        }
    }

    penalty += blocks_2x2_total * 3;
    let mut dark = 0u32;
    for c in 0..size {
        penalty += u32::from(col_r1_acc[c]);
        pat_hits += u32::from(col_pat_acc[c]);
        dark += u32::from(dark_acc[c]);
    }
    penalty += pat_hits * 40;

    let total = (size * size) as u32;
    let diff = (dark * 200).abs_diff(total * 100);
    let k = diff / (total * 10);
    penalty += k * 10;

    penalty
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HybridPqIdentity;

    #[test]
    fn pairing_uri_round_trips_and_is_compact() {
        let fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let payload = PairingPayload::new("dev-01", fp, "Pixel 10 Pro (Work)");
        let uri = payload.to_uri();
        assert!(uri.starts_with("rw-pair://v1?id=dev-01&fp="));
        assert!(uri.contains("Pixel%2010%20Pro%20%28Work%29"));
        assert!(uri.len() < 140, "URI should be compact: {}", uri.len());

        let parsed = PairingPayload::parse_uri(&format!("  {uri}\n")).unwrap();
        assert_eq!(parsed, payload);
        assert_eq!(parsed.short_sas(), payload.short_sas());
        assert_eq!(parsed.short_sas().chars().count(), 11);
        assert!(parsed.short_sas().contains(" · "));
    }

    #[test]
    fn pairing_uri_rejects_malformed_inputs() {
        let valid_fp = "aa".repeat(32);
        assert!(PairingPayload::parse_uri(&format!("https://example.com?id=a&fp={valid_fp}&name=b")).is_err());
        assert!(PairingPayload::parse_uri(&format!("rw-pair://v2?id=a&fp={valid_fp}&name=b")).is_err());
        assert!(PairingPayload::parse_uri(&format!("rw-pair://v1?fp={valid_fp}&name=b")).is_err());
        assert!(PairingPayload::parse_uri("rw-pair://v1?id=a&name=b").is_err());
        assert!(PairingPayload::parse_uri(&format!("rw-pair://v1?id=a&fp={valid_fp}")).is_err());
        assert!(PairingPayload::parse_uri(&format!("rw-pair://v1?id=&fp={valid_fp}&name=b")).is_err());
        assert!(PairingPayload::parse_uri("rw-pair://v1?id=a&fp=abcd&name=b").is_err());
        assert!(PairingPayload::parse_uri(&format!("rw-pair://v1?id=a&fp={}&name=b", "zz".repeat(32))).is_err());
        assert!(PairingPayload::parse_uri(&format!("rw-pair://v1?id=a&fp={valid_fp}&name=b&extra=1")).is_err());
        assert!(PairingPayload::parse_uri(&format!("rw-pair://v1?id=a&id=c&fp={valid_fp}&name=b")).is_err());
        assert!(PairingPayload::parse_uri(&format!("rw-pair://v1?id=a&fp={valid_fp}&name=%ZZ")).is_err());
    }

    #[test]
    fn short_sas_is_deterministic_case_insensitive_and_sensitive_to_changes() {
        let fp = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        let a = short_sas_for("entry-1", fp);
        let b = short_sas_for("entry-1", &fp.to_ascii_uppercase());
        let c = short_sas_for("entry-2", fp);
        let d = short_sas_for("entry-1", &"bb".repeat(32));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[cfg(feature = "registry")]
    #[test]
    fn pairing_payload_from_and_verify_wire_entry() {
        use crate::registry::{WireEntry, kinds};
        let id = HybridPqIdentity::generate();
        let entry = WireEntry {
            id: "android-pixel-1".into(),
            kind: kinds::DEVICE_PQ.into(),
            display_name: "This phone".into(),
            device_label: "Pixel 10 Pro".into(),
            created_at: 1_715_000_000,
            default_encrypt: true,
            piv_pubkey: None,
            piv_serial: None,
            piv_slot: None,
            fido2_credential_id: None,
            fido2_rp_id: None,
            fido2_salt: None,
            recovery_armored_pubkey: Some(id.armored_pubkey().into_inner()),
            attestation_public_key: None,
        };

        let payload = PairingPayload::from_entry(&entry);
        assert_eq!(payload.entry_id, "android-pixel-1");
        assert_eq!(payload.device_name, "Pixel 10 Pro");
        assert_eq!(payload.fingerprint.len(), 64);
        assert!(payload.verify_entry(&entry));

        let reparsed = PairingPayload::parse_uri(&payload.to_uri()).unwrap();
        assert!(reparsed.verify_entry(&entry));

        let mut tampered = entry.clone();
        tampered.recovery_armored_pubkey = Some(HybridPqIdentity::generate().armored_pubkey().into_inner());
        assert!(!reparsed.verify_entry(&tampered));

        let mut renamed_id = entry;
        renamed_id.id = "other-id".into();
        assert!(!reparsed.verify_entry(&renamed_id));
    }

    #[test]
    fn pubkey_frames_encode_and_reassemble_out_of_order_with_duplicates() {
        let id = HybridPqIdentity::generate();
        let pubkey = id.armored_pubkey();
        let frames = encode_pubkey_frames(pubkey.as_str(), DEFAULT_PUBKEY_FRAMES).unwrap();
        assert_eq!(frames.len(), 3);
        for (i, f) in frames.iter().enumerate() {
            assert!(f.starts_with(&format!("rw-pub:{}/3:", i + 1)));
            assert!(f.len() <= 920, "frame {} unexpectedly long: {}", i + 1, f.len());
        }

        let mut asm = PubkeyFrameAssembler::new();
        let p1 = asm.push_frame(&frames[2]).unwrap();
        assert_eq!(p1, FrameProgress { received: 1, total: 3, complete: false });
        let p1_dup = asm.push_frame(&frames[2]).unwrap();
        assert_eq!(p1_dup, FrameProgress { received: 1, total: 3, complete: false });
        assert!(asm.finish().is_err(), "cannot finish while missing frames");

        let p2 = asm.push_frame(&frames[0]).unwrap();
        assert_eq!(p2, FrameProgress { received: 2, total: 3, complete: false });
        let p3 = asm.push_frame(&frames[1]).unwrap();
        assert_eq!(p3, FrameProgress { received: 3, total: 3, complete: true });

        let assembled = asm.finish().unwrap();
        assert_eq!(assembled, pubkey);
    }

    #[test]
    fn pubkey_assembler_rejects_mixed_keys_and_invalid_keys() {
        let id_a = HybridPqIdentity::generate();
        let id_b = HybridPqIdentity::generate();
        let frames_a = encode_pubkey_frames(id_a.armored_pubkey().as_str(), 3).unwrap();
        let frames_b = encode_pubkey_frames(id_b.armored_pubkey().as_str(), 3).unwrap();

        let mut asm = PubkeyFrameAssembler::new();
        asm.push_frame(&frames_a[0]).unwrap();
        assert!(matches!(
            asm.push_frame(&frames_b[1]).unwrap_err(),
            PairingError::Assembly(_)
        ));

        assert!(encode_pubkey_frames("age1pq1qqqqqqqqqqqqqqqqqq", 3).is_err());
        assert!(encode_pubkey_frames("age1nukguzqzgkpd087j2ju3v54x9rdhzfq6gwms9cw35lvdwq3chpuq6xz32k", 3).is_err());
    }

    fn gf_eval_poly(codeword: &[u8], x: u8) -> u8 {
        let mut acc = 0u8;
        for &c in codeword {
            acc = gf_mul(acc, x) ^ c;
        }
        acc
    }

    fn verify_and_decode_qr(matrix: &[Vec<bool>]) -> Vec<u8> {
        let size = matrix.len();
        assert!(size >= 21 && (size - 17) % 4 == 0);
        let version = (size - 17) / 4;
        let spec = &QR_VERSIONS_L[version - 1];
        for row in matrix {
            assert_eq!(row.len(), size);
        }

        assert!(matrix[size - 8][8], "dark module missing at ({}, 8)", size - 8);

        for (r0, c0) in [(0, 0), (0, size - 7), (size - 7, 0)] {
            for dr in 0..7 {
                for dc in 0..7 {
                    let dist = (dr as isize - 3).abs().max((dc as isize - 3).abs());
                    assert_eq!(
                        matrix[r0 + dr][c0 + dc],
                        dist != 2,
                        "finder mismatch at ({}, {})",
                        r0 + dr,
                        c0 + dc
                    );
                }
            }
        }

        let mut fmt1 = 0u32;
        for i in 0..=5 {
            fmt1 = (fmt1 << 1) | u32::from(matrix[8][i]);
        }
        fmt1 = (fmt1 << 1) | u32::from(matrix[8][7]);
        fmt1 = (fmt1 << 1) | u32::from(matrix[8][8]);
        fmt1 = (fmt1 << 1) | u32::from(matrix[7][8]);
        for i in (0..=5).rev() {
            fmt1 = (fmt1 << 1) | u32::from(matrix[i][8]);
        }

        let mut fmt2 = 0u32;
        for i in 0..7 {
            fmt2 = (fmt2 << 1) | u32::from(matrix[size - 1 - i][8]);
        }
        for i in 0..8 {
            fmt2 = (fmt2 << 1) | u32::from(matrix[8][size - 8 + i]);
        }
        assert_eq!(fmt1, fmt2, "format copies disagree for V{version}");

        let unmasked_fmt = fmt1 ^ 0x5412;
        let ecc_level = (unmasked_fmt >> 13) & 0x03;
        let mask_id = ((unmasked_fmt >> 10) & 0x07) as u8;
        assert_eq!(ecc_level, 0b01, "expected ECC level L");
        assert_eq!(fmt1, format_info_bits(mask_id), "format BCH mismatch");

        if version >= 7 {
            let expected_v = version_info_bits(version);
            let mut v1 = 0u32;
            let mut v2 = 0u32;
            for i in 0..18 {
                let a = size - 11 + (i % 3);
                let b = i / 3;
                v1 |= u32::from(matrix[a][b]) << i;
                v2 |= u32::from(matrix[b][a]) << i;
            }
            assert_eq!(v1, expected_v, "bottom-left version info mismatch V{version}");
            assert_eq!(v2, expected_v, "top-right version info mismatch V{version}");
        }

        let (_, is_fn) = build_function_matrix(spec);
        let mut raw_bits = Vec::new();
        let mut right = size as isize - 1;
        let mut upward = true;
        while right >= 1 {
            if right == 6 {
                right -= 1;
            }
            for step in 0..size {
                let r = if upward { size - 1 - step } else { step };
                for dx in 0..2isize {
                    let c = (right - dx) as usize;
                    if is_fn[r * size + c] == 0 {
                        let mut bit = matrix[r][c];
                        if mask_condition(mask_id, r, c) {
                            bit = !bit;
                        }
                        raw_bits.push(bit);
                    }
                }
            }
            upward = !upward;
            right -= 2;
        }

        assert_eq!(
            raw_bits.len() / 8,
            spec.total_cw,
            "V{version} available codewords mismatch"
        );

        let mut codewords = Vec::with_capacity(spec.total_cw);
        for chunk in raw_bits[..spec.total_cw * 8].chunks_exact(8) {
            let mut b = 0u8;
            for &bit in chunk {
                b = (b << 1) | u8::from(bit);
            }
            codewords.push(b);
        }

        let num_blocks = spec.g1_blocks + spec.g2_blocks;
        let mut blocks: Vec<Vec<u8>> = (0..num_blocks)
            .map(|i| {
                let cap = if i < spec.g1_blocks {
                    spec.g1_data_cw
                } else {
                    spec.g2_data_cw
                };
                Vec::with_capacity(cap + spec.ec_per_block)
            })
            .collect();

        let mut pos = 0usize;
        let max_data = spec.g1_data_cw.max(spec.g2_data_cw);
        for col in 0..max_data {
            for (i, blk) in blocks.iter_mut().enumerate() {
                let cap = if i < spec.g1_blocks {
                    spec.g1_data_cw
                } else {
                    spec.g2_data_cw
                };
                if col < cap {
                    blk.push(codewords[pos]);
                    pos += 1;
                }
            }
        }
        let mut data_stream = Vec::with_capacity(spec.total_data_cw());
        for blk in &blocks {
            data_stream.extend_from_slice(blk);
        }
        for _ in 0..spec.ec_per_block {
            for blk in &mut blocks {
                blk.push(codewords[pos]);
                pos += 1;
            }
        }
        assert_eq!(pos, spec.total_cw);

        for (bi, blk) in blocks.iter().enumerate() {
            let mut alpha_i = 1u8;
            for i in 0..spec.ec_per_block {
                assert_eq!(
                    gf_eval_poly(blk, alpha_i),
                    0,
                    "V{version} block {bi} RS syndrome {i} != 0"
                );
                alpha_i = gf_mul(alpha_i, 2);
            }
        }

        let mut data_bits = Vec::with_capacity(data_stream.len() * 8);
        for &byte in &data_stream {
            for i in (0..8).rev() {
                data_bits.push(((byte >> i) & 1) != 0);
            }
        }
        let read_u32 = |offset: usize, len: usize| -> u32 {
            let mut v = 0u32;
            for &b in &data_bits[offset..offset + len] {
                v = (v << 1) | u32::from(b);
            }
            v
        };
        assert_eq!(read_u32(0, 4), 0b0100, "expected Byte mode indicator");
        let cc_bits = spec.char_count_bits();
        let payload_len = read_u32(4, cc_bits) as usize;
        let mut payload = Vec::with_capacity(payload_len);
        let mut bit_pos = 4 + cc_bits;
        for _ in 0..payload_len {
            payload.push(read_u32(bit_pos, 8) as u8);
            bit_pos += 8;
        }
        payload
    }

    #[test]
    fn qr_spec_known_bch_vectors() {
        assert_eq!(format_info_bits(0), 0x77C4);
        assert_eq!(version_info_bits(7), 0x07C94);
    }

    #[test]
    fn qr_round_trips_every_version_1_through_25() {
        for spec in &QR_VERSIONS_L {
            let payload: String = (0..spec.max_byte_capacity())
                .map(|i| (b'A' + (i % 26) as u8) as char)
                .collect();
            let matrix = qr_matrix(&payload).unwrap();
            assert_eq!(matrix.len(), spec.size(), "wrong size for V{}", spec.version);
            let decoded = verify_and_decode_qr(&matrix);
            assert_eq!(decoded, payload.as_bytes(), "round-trip failed for V{}", spec.version);
        }

        let too_big = "X".repeat(QR_VERSIONS_L[24].max_byte_capacity() + 1);
        assert!(matches!(
            qr_matrix(&too_big).unwrap_err(),
            PairingError::QrEncode(_)
        ));
    }

    #[test]
    fn qr_encodes_pairing_uri_and_animated_pubkey_frames_and_renders_ascii() {
        let fp = "abcdef0123456789".repeat(4);
        let uri = PairingPayload::new("pixel-10", &fp, "Pixel 10 Pro").to_uri();
        assert!(uri.len() >= 90 && uri.len() <= 130);
        let uri_matrix = qr_matrix(&uri).unwrap();
        assert_eq!(verify_and_decode_qr(&uri_matrix), uri.as_bytes());

        let ascii = render_ascii_qr(&uri).unwrap();
        assert!(ascii.contains('█'));
        assert!(ascii.contains('▀') || ascii.contains('▄'));
        let lines: Vec<&str> = ascii.lines().collect();
        let expected_cols = uri_matrix.len() + 4;
        for line in &lines {
            assert_eq!(line.chars().count(), expected_cols);
        }

        let id = HybridPqIdentity::generate();
        let frames = encode_pubkey_frames(id.armored_pubkey().as_str(), 3).unwrap();
        for frame in &frames {
            let m = qr_matrix(frame).unwrap();
            assert_eq!(verify_and_decode_qr(&m), frame.as_bytes());
        }
    }

    #[test]
    fn fast_gf_mask_and_penalty_match_reference_bit_for_bit() {
        fn gf_mul_ref(mut a: u8, mut b: u8) -> u8 {
            let mut p = 0u8;
            for _ in 0..8 {
                if (b & 1) != 0 {
                    p ^= a;
                }
                let hi = (a & 0x80) != 0;
                a <<= 1;
                if hi {
                    a ^= 0x1D;
                }
                b >>= 1;
            }
            p
        }
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                assert_eq!(gf_mul(a, b), gf_mul_ref(a, b), "gf_mul({a}, {b})");
            }
        }

        fn evaluate_penalty_ref(modules: &[Vec<bool>]) -> u32 {
            let size = modules.len();
            let mut penalty = 0u32;
            for r in 0..size {
                let mut run_color = modules[r][0];
                let mut run_len = 1u32;
                for c in 1..size {
                    if modules[r][c] == run_color {
                        run_len += 1;
                    } else {
                        if run_len >= 5 {
                            penalty += 3 + (run_len - 5);
                        }
                        run_color = modules[r][c];
                        run_len = 1;
                    }
                }
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
            }
            for c in 0..size {
                let mut run_color = modules[0][c];
                let mut run_len = 1u32;
                for row in modules.iter().skip(1) {
                    if row[c] == run_color {
                        run_len += 1;
                    } else {
                        if run_len >= 5 {
                            penalty += 3 + (run_len - 5);
                        }
                        run_color = row[c];
                        run_len = 1;
                    }
                }
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
            }
            for r in 0..(size - 1) {
                for c in 0..(size - 1) {
                    let color = modules[r][c];
                    if modules[r][c + 1] == color
                        && modules[r + 1][c] == color
                        && modules[r + 1][c + 1] == color
                    {
                        penalty += 3;
                    }
                }
            }
            const PAT_A: [bool; 11] = [
                true, false, true, true, true, false, true, false, false, false, false,
            ];
            const PAT_B: [bool; 11] = [
                false, false, false, false, true, false, true, true, true, false, true,
            ];
            for r in 0..size {
                for c in 0..=(size - 11) {
                    let slice = &modules[r][c..c + 11];
                    if slice == PAT_A || slice == PAT_B {
                        penalty += 40;
                    }
                }
            }
            for c in 0..size {
                for r in 0..=(size - 11) {
                    let mut ma = true;
                    let mut mb = true;
                    for k in 0..11 {
                        let v = modules[r + k][c];
                        ma &= v == PAT_A[k];
                        mb &= v == PAT_B[k];
                    }
                    if ma || mb {
                        penalty += 40;
                    }
                }
            }
            let total = (size * size) as u32;
            let dark: u32 = modules.iter().flat_map(|row| row.iter()).map(|&m| u32::from(m)).sum();
            let diff = (dark * 200).abs_diff(total * 100);
            penalty += (diff / (total * 10)) * 10;
            penalty
        }

        for &version_idx in &[0usize, 4, 20] {
            let spec = &QR_VERSIONS_L[version_idx];
            let size = spec.size();
            let payload: Vec<u8> = (0..spec.max_byte_capacity())
                .map(|i| ((i * 53 + 7) & 0xff) as u8)
                .collect();
            let data_cw = encode_byte_mode_codewords(&payload, spec);
            let final_cw = interleave_with_ecc(&data_cw, spec);
            let (mut unmasked, is_fn) = build_function_matrix(spec);
            place_data_bits_in_place(&mut unmasked, &is_fn, size, &final_cw);

            let mut cand = vec![0u8; size * size];
            for mask_id in 0u8..8 {
                apply_mask_into(&unmasked, &is_fn, size, mask_id, &mut cand);
                write_format_bits_flat(&mut cand, size, mask_id);

                let mut ref_mat = vec![vec![false; size]; size];
                for r in 0..size {
                    for c in 0..size {
                        let idx = r * size + c;
                        let expected = if is_fn[idx] == 0 && mask_condition(mask_id, r, c) {
                            unmasked[idx] ^ 1
                        } else {
                            unmasked[idx]
                        };
                        if is_fn[idx] == 0 {
                            assert_eq!(cand[idx], expected, "V{} mask {mask_id} ({r},{c})", spec.version);
                        }
                        ref_mat[r][c] = cand[idx] != 0;
                    }
                }

                assert_eq!(
                    evaluate_penalty_flat(&cand, size),
                    evaluate_penalty_ref(&ref_mat),
                    "penalty mismatch V{} mask {mask_id}",
                    spec.version
                );
            }
        }
    }

    #[test]
    fn pairing_uri_with_and_without_nonce_round_trips_and_rejects_malformed_nonce() {
        let fp = "a".repeat(64);
        let nonce = [0x42u8; PAIR_NONCE_LEN];
        let payload = PairingPayload::new("phone-1", &fp, "Pixel 10").with_nonce(&nonce);
        let uri = payload.to_uri();
        assert!(uri.contains("&n="), "QR URI carries ephemeral nonce");
        let parsed = PairingPayload::parse_uri(&uri).expect("parse with nonce");
        assert_eq!(parsed, payload);
        assert_eq!(
            &*parsed.nonce_bytes().unwrap().expect("nonce bytes"),
            &nonce
        );

        let stripped = payload.without_nonce();
        assert!(stripped.nonce.is_none());
        let copy_uri = stripped.to_uri();
        assert!(!copy_uri.contains("&n="), "copied URI must omit nonce");
        let parsed_copy = PairingPayload::parse_uri(&copy_uri).expect("parse copy URI");
        assert!(parsed_copy.nonce.is_none());

        // Malformed `n` must hard-fail, never silently degrade to `None`.
        let bad_short = format!("{copy_uri}&n=abc");
        assert!(PairingPayload::parse_uri(&bad_short).is_err());
        // Non-canonical trailing bits in 43rd char ('B' has bit 0 set when only 2 bits allowed).
        let mut non_canon = encode_pairing_nonce(&[0u8; 32]);
        non_canon.pop();
        non_canon.push('B');
        let bad_canon = format!("{copy_uri}&n={non_canon}");
        assert!(PairingPayload::parse_uri(&bad_canon).is_err());
        // Fragment rejected.
        assert!(PairingPayload::parse_uri(&format!("{uri}#frag")).is_err());
        // Duplicate `n` rejected.
        assert!(PairingPayload::parse_uri(&format!("{uri}&n={}", encode_pairing_nonce(&nonce))).is_err());
    }

    #[test]
    fn pair_ack_sign_verify_and_cross_client_vector() {
        let target_fp = "1".repeat(64);
        let scanner_fp = "2".repeat(64);
        let nonce = [0x11u8; PAIR_NONCE_LEN];
        let ack = PairingAck::sign(
            "dev-b",
            &target_fp,
            "dev-a",
            &scanner_fp,
            1_700_000_000_000,
            &nonce,
        )
        .expect("sign ack");

        assert_eq!(ack.mac.len(), PAIR_ACK_MAC_B64_LEN);
        assert!(ack.verify("dev-b", &target_fp, &nonce));
        // Wrong nonce (AM1/AM2 forgery) fails.
        assert!(!ack.verify("dev-b", &target_fp, &[0x12u8; PAIR_NONCE_LEN]));
        // Wrong target id or fp fails.
        assert!(!ack.verify("dev-c", &target_fp, &nonce));
        assert!(!ack.verify("dev-b", &"3".repeat(64), &nonce));
        // Tampered scanner_fp fails.
        let mut tampered = ack.clone();
        tampered.scanner_fp = "4".repeat(64);
        assert!(!tampered.verify("dev-b", &target_fp, &nonce));
        // Reflection rejected at both sign and verify.
        assert!(PairingAck::sign("dev-b", &target_fp, "dev-b", &scanner_fp, 1, &nonce).is_err());
        assert!(PairingAck::sign("dev-b", &target_fp, "dev-a", &target_fp, 1, &nonce).is_err());
    }

    #[cfg(feature = "registry")]
    #[test]
    fn pairing_session_enforces_single_use_ttl_revocation_and_duplicate_id_rejection() {
        use crate::HybridPqIdentity;
        use crate::registry::{WireDocument, WireEntry, kinds};

        let make_entry = |id: &str, seed: u8| WireEntry {
            id: id.into(),
            kind: kinds::DEVICE_PQ.into(),
            display_name: id.into(),
            device_label: id.into(),
            created_at: 1,
            default_encrypt: true,
            piv_pubkey: None,
            piv_serial: None,
            piv_slot: None,
            fido2_credential_id: None,
            fido2_rp_id: None,
            fido2_salt: None,
            recovery_armored_pubkey: Some(
                HybridPqIdentity::from_seed([seed; 32])
                    .armored_pubkey()
                    .into_inner(),
            ),
            attestation_public_key: None,
        };

        let entry_a = make_entry("dev-a", 1);
        let entry_b = make_entry("dev-b", 2);
        let fp_a = entry_a.fingerprint();
        let fp_b = entry_b.fingerprint();

        let mut doc = WireDocument::default();
        doc.publish(&[entry_a.clone(), entry_b.clone()]);

        // 1) Happy path: 1-scan bidirectional acceptance, independent of createdAt clock skew.
        let (mut session, nonce) = PairingSession::start("dev-b", &fp_b, 10_000);
        // Simulate huge clock skew on A (year 2001), while B's monotonic elapsed is only 5s.
        let ack = PairingAck::sign("dev-b", &fp_b, "dev-a", &fp_a, 1_000_000_000, &nonce).unwrap();
        assert!(doc.add_pair_ack(ack.clone(), 1_000_001_000));
        // Duplicate ID injection must fail closed.
        let mut dup_doc = doc.clone();
        dup_doc.entries.push(make_entry("dev-a", 9));
        assert!(session.try_accept_from_document(&dup_doc, &[], 15_000).is_none());
        assert!(session.is_active(), "failed dup-id check must not consume active session");

        // Local persisted revocation (AM2 rollback defense) must reject even if doc.revoked is empty.
        assert!(session.try_accept_from_document(&doc, &[fp_a.clone()], 15_000).is_none());

        // Valid accept consumes nonce (single-use).
        let accepted = session
            .try_accept_from_document(&doc, &[], 15_000)
            .expect("accept valid ack");
        assert_eq!(accepted.id, "dev-a");
        assert_eq!(accepted.fingerprint(), fp_a);
        assert!(!session.is_active(), "nonce consumed after acceptance");
        // Replay fails.
        assert!(session.try_accept_from_document(&doc, &[], 15_100).is_none());

        // 2) TTL expiry consumes nonce.
        let (mut expired_session, exp_nonce) = PairingSession::start("dev-b", &fp_b, 1_000);
        let exp_ack = PairingAck::sign("dev-b", &fp_b, "dev-a", &fp_a, 1_000_000_000, &exp_nonce).unwrap();
        let mut doc2 = WireDocument::default();
        doc2.publish(&[entry_a.clone(), entry_b.clone()]);
        assert!(doc2.add_pair_ack(exp_ack, 1_000_001_000));
        assert!(expired_session.try_accept_from_document(&doc2, &[], 1_000 + PAIR_SESSION_TTL_MS + 1).is_none());
        assert!(!expired_session.is_active(), "expired session must wipe nonce");

        // 3) Revoking dev-a purges its pair_acks.
        assert!(doc.revoke("dev-a", 2_000_000_000));
        assert!(doc.pair_acks.is_empty(), "revoke must purge acks referencing revoked entry");
    }
}
