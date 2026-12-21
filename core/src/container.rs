//! CNSA 2.0 encrypted container format (`ragewarden.org/v2`).
//!
//! - Container version: `ragewarden.org/v2`
//! - 256-bit `FileKey`
//! - Header MAC: `HMAC-SHA512` keyed by `HKDF-SHA512(salt=None, ikm=file_key, info="ragewarden-v2-header")` (64-byte MAC key, 64-byte MAC, 86-char unpadded base64)
//! - Payload: STREAM AEAD with `AES-256-GCM` in 64 KiB chunks, keyed by `HKDF-SHA512(salt=payload_nonce, ikm=file_key, info="ragewarden-v2-payload")`
//! - Optional PEM armor: `-----BEGIN RAGEWARDEN ENCRYPTED FILE-----` ... `-----END RAGEWARDEN ENCRYPTED FILE-----`
//! - Passphrase stanza: `argon2id-v2` with `AES-256-GCM`

use std::borrow::Cow;

use aes_gcm::{
    Aes256Gcm, Tag,
    aead::{Aead, AeadInOut, KeyInit as AeadKeyInit, Payload},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_NOPAD},
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rand_core::Rng;
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::identity::{FileKey, Identity, IdentityError};
use crate::stanza::Stanza;
use crate::{AgeBlob, DecryptError, EncryptError, Plaintext};

pub const VERSION_LINE: &[u8] = b"ragewarden.org/v2\n";
pub const LEGACY_V1_VERSION_LINE: &[u8] = b"age-encryption.org/v1\n";

pub const ARMOR_BEGIN: &[u8] = b"-----BEGIN RAGEWARDEN ENCRYPTED FILE-----";
pub const ARMOR_END: &[u8] = b"-----END RAGEWARDEN ENCRYPTED FILE-----";

pub const HEADER_MAC_INFO: &[u8] = b"ragewarden-v2-header";
pub const PAYLOAD_KEY_INFO: &[u8] = b"ragewarden-v2-payload";

pub const FILE_KEY_LEN: usize = 32;
pub const HEADER_MAC_LEN: usize = 64;
pub const HEADER_MAC_B64_LEN: usize = 86;
pub const PAYLOAD_NONCE_LEN: usize = 16;
pub const CHUNK_SIZE: usize = 65_536;
pub const GCM_TAG_LEN: usize = 16;
pub const ENC_CHUNK_SIZE: usize = CHUNK_SIZE + GCM_TAG_LEN;
pub const WRAPPED_FILE_KEY_LEN: usize = FILE_KEY_LEN + GCM_TAG_LEN;

pub const TAG_ARGON2ID_V2: &str = "argon2id-v2";
pub const ARGON2ID_SALT_LEN: usize = 16;
pub const ARGON2ID_DEFAULT_M_KIB: u32 = 65_536;
pub const ARGON2ID_DEFAULT_T_COST: u32 = 3;
pub const ARGON2ID_DEFAULT_P_COST: u32 = 4;
pub const ARGON2ID_MIN_M_KIB: u32 = 1_024;
pub const ARGON2ID_MAX_M_KIB: u32 = 1_048_576;
pub const ARGON2ID_MIN_T_COST: u32 = 1;
pub const ARGON2ID_MAX_T_COST: u32 = 16;
pub const ARGON2ID_MIN_P_COST: u32 = 1;
pub const ARGON2ID_MAX_P_COST: u32 = 16;

type HmacSha512 = Hmac<Sha512>;

pub struct ParsedContainer<'a> {
    pub stanzas: Vec<Stanza>,
    pub header_mac_input: &'a [u8],
    pub mac: [u8; HEADER_MAC_LEN],
    pub payload: &'a [u8],
}

pub fn generate_file_key() -> FileKey {
    let mut fk = Zeroizing::new([0u8; FILE_KEY_LEN]);
    rand::rng().fill_bytes(fk.as_mut());
    fk
}

fn is_vchar(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
}

fn validate_token(token: &str, what: &str) -> Result<(), EncryptError> {
    if token.is_empty() || !token.bytes().all(is_vchar) {
        return Err(EncryptError::Age(format!(
            "invalid {what} token in stanza header"
        )));
    }
    Ok(())
}

fn stream_nonce(chunk_index: u64, is_final: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[3..11].copy_from_slice(&chunk_index.to_be_bytes());
    nonce[11] = u8::from(is_final);
    nonce
}

fn compute_header_mac(file_key: &FileKey, header_up_to_dashes: &[u8]) -> Zeroizing<[u8; HEADER_MAC_LEN]> {
    let mut mac_key = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha512>::new(None, file_key.as_slice())
        .expand(HEADER_MAC_INFO, mac_key.as_mut())
        .expect("64-byte HKDF-SHA512 expand cannot fail");
    let mut mac =
        <HmacSha512 as HmacKeyInit>::new_from_slice(&*mac_key).expect("HMAC accepts 64-byte key");
    mac.update(header_up_to_dashes);
    let mut out = Zeroizing::new([0u8; HEADER_MAC_LEN]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub fn verify_header_mac(
    file_key: &FileKey,
    header_up_to_dashes: &[u8],
    expected_mac: &[u8; HEADER_MAC_LEN],
) -> Result<(), DecryptError> {
    let computed = compute_header_mac(file_key, header_up_to_dashes);
    if !bool::from(computed.as_slice().ct_eq(expected_mac)) {
        return Err(DecryptError::Age("header MAC verification failed".into()));
    }
    Ok(())
}

fn derive_payload_key(file_key: &FileKey, payload_nonce: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut payload_key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha512>::new(Some(payload_nonce), file_key.as_slice())
        .expand(PAYLOAD_KEY_INFO, payload_key.as_mut())
        .expect("32-byte HKDF-SHA512 expand cannot fail");
    payload_key
}

/// Encode a `ragewarden.org/v2` binary container (unarmored).
pub fn seal_binary(
    plaintext: &[u8],
    stanzas: &[Stanza],
    file_key: &FileKey,
) -> Result<Vec<u8>, EncryptError> {
    if stanzas.is_empty() {
        return Err(EncryptError::NoRecipients);
    }

    let est_stanzas: usize = stanzas
        .iter()
        .map(|s| 48 + s.tag.len() + s.body.len() * 4 / 3 + s.body.len() / 48 + 4)
        .sum();
    let est_payload = PAYLOAD_NONCE_LEN
        + plaintext.len()
        + plaintext.len().div_ceil(CHUNK_SIZE).max(1) * GCM_TAG_LEN;
    let mut out = Vec::with_capacity(VERSION_LINE.len() + est_stanzas + HEADER_MAC_B64_LEN + 8 + est_payload);
    out.extend_from_slice(VERSION_LINE);

    let mut line_buf = [0u8; 64];
    for stanza in stanzas {
        validate_token(&stanza.tag, "tag")?;
        out.extend_from_slice(b"-> ");
        out.extend_from_slice(stanza.tag.as_bytes());
        for arg in &stanza.args {
            validate_token(arg, "arg")?;
            out.push(b' ');
            out.extend_from_slice(arg.as_bytes());
        }
        out.push(b'\n');

        let mut chunks = stanza.body.chunks_exact(48);
        for chunk in &mut chunks {
            let n = B64_NOPAD
                .encode_slice(chunk, &mut line_buf)
                .expect("48 bytes encode to exactly 64 base64 chars");
            out.extend_from_slice(&line_buf[..n]);
            out.push(b'\n');
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let n = B64_NOPAD
                .encode_slice(rem, &mut line_buf)
                .expect("< 48 bytes encode to < 64 base64 chars");
            out.extend_from_slice(&line_buf[..n]);
        }
        out.push(b'\n');
    }

    out.extend_from_slice(b"---");
    let mac = compute_header_mac(file_key, &out);
    out.push(b' ');
    let mut mac_b64 = [0u8; HEADER_MAC_B64_LEN];
    let mac_b64_len = B64_NOPAD
        .encode_slice(mac.as_slice(), &mut mac_b64)
        .expect("64-byte MAC encodes to 86 base64 chars");
    out.extend_from_slice(&mac_b64[..mac_b64_len]);
    out.push(b'\n');

    let mut payload_nonce = [0u8; PAYLOAD_NONCE_LEN];
    rand::rng().fill_bytes(&mut payload_nonce);
    out.extend_from_slice(&payload_nonce);

    let payload_key = derive_payload_key(file_key, &payload_nonce);
    let cipher = Aes256Gcm::new((&*payload_key).into());

    if plaintext.is_empty() {
        let nonce = stream_nonce(0, true);
        let ct = cipher
            .encrypt(&nonce.into(), Payload { msg: b"", aad: b"" })
            .map_err(|_| EncryptError::Age("AES-256-GCM chunk encryption failed".into()))?;
        out.extend_from_slice(&ct);
    } else {
        let num_chunks = plaintext.len().div_ceil(CHUNK_SIZE);
        for (i, chunk) in plaintext.chunks(CHUNK_SIZE).enumerate() {
            let chunk_index = u64::try_from(i)
                .map_err(|_| EncryptError::Age("payload chunk counter overflow".into()))?;
            let is_final = i + 1 == num_chunks;
            let nonce = stream_nonce(chunk_index, is_final);
            let ct = cipher
                .encrypt(&nonce.into(), Payload { msg: chunk, aad: b"" })
                .map_err(|_| EncryptError::Age("AES-256-GCM chunk encryption failed".into()))?;
            out.extend_from_slice(&ct);
        }
    }

    Ok(out)
}

/// Wrap raw `ragewarden.org/v2` binary container bytes in standard PEM armor.
pub fn armor(binary: &[u8]) -> Vec<u8> {
    let b64_len = binary.len().div_ceil(3) * 4;
    let num_lines = b64_len.div_ceil(64);
    let mut out = Vec::with_capacity(
        ARMOR_BEGIN.len() + 1 + b64_len + num_lines + ARMOR_END.len() + 1,
    );
    out.extend_from_slice(ARMOR_BEGIN);
    out.push(b'\n');
    let mut line_buf = [0u8; 64];
    for chunk in binary.chunks(48) {
        let n = B64_STD
            .encode_slice(chunk, &mut line_buf)
            .expect("<= 48 bytes encode to <= 64 base64 chars");
        out.extend_from_slice(&line_buf[..n]);
        out.push(b'\n');
    }
    out.extend_from_slice(ARMOR_END);
    out.push(b'\n');
    out
}

/// Seal `plaintext` into an ASCII-armored `ragewarden.org/v2` [`AgeBlob`].
pub fn seal(
    plaintext: &[u8],
    stanzas: &[Stanza],
    file_key: &FileKey,
) -> Result<AgeBlob, EncryptError> {
    let binary = seal_binary(plaintext, stanzas, file_key)?;
    Ok(AgeBlob(armor(&binary)))
}

fn trim_ascii_whitespace(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[cfg(test)]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_mac_marker(buf: &[u8]) -> Option<usize> {
    let mut i = 1;
    while i + 4 <= buf.len() {
        match buf[i..].iter().position(|&b| b == b'-') {
            Some(rel) => {
                let pos = i + rel;
                if pos + 4 <= buf.len()
                    && buf[pos - 1] == b'\n'
                    && buf[pos + 1] == b'-'
                    && buf[pos + 2] == b'-'
                    && buf[pos + 3] == b' '
                {
                    return Some(pos);
                }
                i = pos + 1;
            }
            None => return None,
        }
    }
    None
}

thread_local! {
    static HEADER_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Decode an ASCII-armored or raw binary `ragewarden.org/v2` container into
/// raw binary bytes. Explicitly rejects legacy `age-encryption.org/v1` blobs.
pub fn unarmor(bytes: &[u8]) -> Result<Cow<'_, [u8]>, DecryptError> {
    if bytes.starts_with(VERSION_LINE) {
        return Ok(Cow::Borrowed(bytes));
    }
    if bytes.starts_with(LEGACY_V1_VERSION_LINE) {
        return Err(DecryptError::Age(
            "age v1 containers (age-encryption.org/v1) are not accepted; use ragewarden.org/v2"
                .into(),
        ));
    }

    let trimmed = trim_ascii_whitespace(bytes);
    let after_begin = trimmed
        .strip_prefix(ARMOR_BEGIN)
        .ok_or_else(|| DecryptError::Age("invalid container header or PEM armor".into()))?;
    let after_begin = after_begin
        .strip_prefix(b"\n")
        .or_else(|| after_begin.strip_prefix(b"\r\n"))
        .ok_or_else(|| DecryptError::Age("missing newline after PEM armor header".into()))?;
    let before_end = after_begin
        .strip_suffix(ARMOR_END)
        .ok_or_else(|| DecryptError::Age("missing PEM armor footer".into()))?;
    let armor_body = before_end
        .strip_suffix(b"\n")
        .map(|s| s.strip_suffix(b"\r").unwrap_or(s))
        .ok_or_else(|| DecryptError::Age("missing newline before PEM armor footer".into()))?;

    let mut b64 = Vec::with_capacity(armor_body.len());
    let mut seen_short = false;
    for raw_line in armor_body.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line.len() > 64 || seen_short {
            return Err(DecryptError::Age("malformed PEM armor line".into()));
        }
        if line.len() < 64 {
            seen_short = true;
        }
        b64.extend_from_slice(line);
    }
    if b64.is_empty() {
        return Err(DecryptError::Age("empty PEM armor body".into()));
    }

    let decoded = B64_STD
        .decode(&b64)
        .map_err(|e| DecryptError::Age(format!("PEM armor base64 decode: {e}")))?;

    if decoded.starts_with(LEGACY_V1_VERSION_LINE) {
        return Err(DecryptError::Age(
            "age v1 containers (age-encryption.org/v1) are not accepted; use ragewarden.org/v2"
                .into(),
        ));
    }
    if !decoded.starts_with(VERSION_LINE) {
        return Err(DecryptError::Age(
            "unsupported container version (expected ragewarden.org/v2)".into(),
        ));
    }
    Ok(Cow::Owned(decoded))
}

/// Parse a binary `ragewarden.org/v2` header and return stanzas, header MAC
/// input, MAC bytes, and the remaining payload slice.
pub fn parse_container(binary: &[u8]) -> Result<ParsedContainer<'_>, DecryptError> {
    if binary.starts_with(LEGACY_V1_VERSION_LINE) {
        return Err(DecryptError::Age(
            "age v1 containers (age-encryption.org/v1) are not accepted; use ragewarden.org/v2"
                .into(),
        ));
    }
    let mut offset = VERSION_LINE.len();
    if !binary.starts_with(VERSION_LINE) {
        return Err(DecryptError::Age(
            "unsupported container version (expected ragewarden.org/v2)".into(),
        ));
    }

    let mut stanzas = Vec::with_capacity(4);

    loop {
        let rest = &binary[offset..];
        if let Some(after_mac) = rest.strip_prefix(b"--- ") {
            let mac_input_end = offset + 3;
            let nl = after_mac
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| DecryptError::Age("unterminated header MAC line".into()))?;
            let mac_b64 = &after_mac[..nl];
            if mac_b64.len() != HEADER_MAC_B64_LEN {
                return Err(DecryptError::Age(format!(
                    "header MAC must be {HEADER_MAC_B64_LEN} base64 chars, got {}",
                    mac_b64.len()
                )));
            }
            let mut mac = [0u8; HEADER_MAC_LEN];
            let decoded_len = B64_NOPAD
                .decode_slice(mac_b64, &mut mac)
                .map_err(|_| DecryptError::Age("invalid header MAC base64".into()))?;
            if decoded_len != HEADER_MAC_LEN {
                return Err(DecryptError::Age("invalid header MAC length".into()));
            }
            if stanzas.is_empty() {
                return Err(DecryptError::Age(
                    "container header has no recipient stanzas".into(),
                ));
            }
            let payload_start = offset + 4 + nl + 1;
            return Ok(ParsedContainer {
                stanzas,
                header_mac_input: &binary[..mac_input_end],
                mac,
                payload: &binary[payload_start..],
            });
        }

        let after_arrow = rest
            .strip_prefix(b"-> ")
            .ok_or_else(|| DecryptError::Age("expected stanza '-> ' or header MAC '--- '".into()))?;
        let nl = after_arrow
            .iter()
            .position(|&b| b == b'\n')
            .ok_or_else(|| DecryptError::Age("unterminated stanza header line".into()))?;
        let header_line = &after_arrow[..nl];
        offset += 3 + nl + 1;

        if header_line.is_empty() {
            return Err(DecryptError::Age("empty stanza header line".into()));
        }
        let mut parts = header_line.split(|&b| b == b' ');
        let tag_bytes = parts
            .next()
            .ok_or_else(|| DecryptError::Age("missing stanza tag".into()))?;
        if tag_bytes.is_empty() || !tag_bytes.iter().all(|&b| is_vchar(b)) {
            return Err(DecryptError::Age("invalid stanza tag".into()));
        }
        let tag = std::str::from_utf8(tag_bytes)
            .map_err(|_| DecryptError::Age("non-UTF8 stanza tag".into()))?
            .to_string();

        let mut args = Vec::new();
        for arg_bytes in parts {
            if arg_bytes.is_empty() || !arg_bytes.iter().all(|&b| is_vchar(b)) {
                return Err(DecryptError::Age("invalid stanza argument".into()));
            }
            args.push(
                std::str::from_utf8(arg_bytes)
                    .map_err(|_| DecryptError::Age("non-UTF8 stanza argument".into()))?
                    .to_string(),
            );
        }

        let mut body = Vec::new();
        loop {
            let body_rest = &binary[offset..];
            let nl = body_rest
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| DecryptError::Age("unterminated stanza body line".into()))?;
            let line = &body_rest[..nl];
            offset += nl + 1;
            if line.len() > 64 {
                return Err(DecryptError::Age("stanza body line exceeds 64 chars".into()));
            }
            if !line.is_empty() {
                B64_NOPAD
                    .decode_vec(line, &mut body)
                    .map_err(|_| DecryptError::Age("invalid stanza body base64".into()))?;
            }
            if line.len() < 64 {
                break;
            }
        }

        stanzas.push(Stanza { tag, args, body });
    }
}

/// Decode only enough PEM armor lines into `out` to reach the end of the header
/// MAC line (`--- <86>\n`), returning the number of decoded bytes written into
/// `out[..used]`.
fn decode_armored_header_into(bytes: &[u8], out: &mut Vec<u8>) -> Result<usize, DecryptError> {
    let trimmed = trim_ascii_whitespace(bytes);
    let after_begin = trimmed
        .strip_prefix(ARMOR_BEGIN)
        .ok_or_else(|| DecryptError::Age("invalid container header or PEM armor".into()))?;
    let after_begin = after_begin
        .strip_prefix(b"\n")
        .or_else(|| after_begin.strip_prefix(b"\r\n"))
        .ok_or_else(|| DecryptError::Age("missing newline after PEM armor header".into()))?;
    let before_end = after_begin
        .strip_suffix(ARMOR_END)
        .ok_or_else(|| DecryptError::Age("missing PEM armor footer".into()))?;
    let armor_body = before_end
        .strip_suffix(b"\n")
        .map(|s| s.strip_suffix(b"\r").unwrap_or(s))
        .ok_or_else(|| DecryptError::Age("missing newline before PEM armor footer".into()))?;

    if armor_body.is_empty() {
        return Err(DecryptError::Age("empty PEM armor body".into()));
    }

    let initial_cap = ((armor_body.len() / 4) * 3 + 48).min(12_288);
    if out.len() < initial_cap {
        out.resize(initial_cap, 0);
    }

    let mut batch = [0u8; 1024];
    let mut batch_len = 0usize;
    let mut pos = 0usize;
    let mut used = 0usize;
    let mut mac_start: Option<usize> = None;
    let mut seen_short = false;
    let mut seen_pad = false;

    while pos < armor_body.len() {
        let rest = &armor_body[pos..];
        let line: &[u8];
        if rest.len() > 64 && rest[64] == b'\n' && !seen_short && !seen_pad {
            line = &rest[..64];
            pos += 65;
            if line[63] == b'=' {
                seen_pad = true;
            }
        } else {
            let search_len = rest.len().min(66);
            let (l, advance) = match rest[..search_len].iter().position(|&b| b == b'\n') {
                Some(nl) => {
                    let l = if nl > 0 && rest[nl - 1] == b'\r' {
                        &rest[..nl - 1]
                    } else {
                        &rest[..nl]
                    };
                    (l, nl + 1)
                }
                None if rest.len() <= 65 => (rest.strip_suffix(b"\r").unwrap_or(rest), rest.len()),
                None => return Err(DecryptError::Age("malformed PEM armor line".into())),
            };
            pos += advance;
            if l.is_empty() || l.len() > 64 || seen_short {
                return Err(DecryptError::Age("malformed PEM armor line".into()));
            }
            if seen_pad {
                return Err(DecryptError::Age(
                    "PEM armor base64 decode: unexpected trailing data after padding".into(),
                ));
            }
            if l.len() < 64 {
                seen_short = true;
                if pos < armor_body.len() {
                    return Err(DecryptError::Age("malformed PEM armor line".into()));
                }
            }
            if l.ends_with(b"=") {
                seen_pad = true;
            }
            line = l;
        }

        batch[batch_len..batch_len + line.len()].copy_from_slice(line);
        batch_len += line.len();

        let should_flush =
            used == 0 || batch_len + 64 > batch.len() || pos >= armor_body.len() || mac_start.is_some();
        if should_flush {
            let max_decoded = (batch_len / 4) * 3 + 3;
            if used + max_decoded > out.len() {
                let new_len = out.len().saturating_mul(2).max(used + max_decoded);
                out.resize(new_len, 0);
            }
            let prev_used = used;
            let decoded_len = B64_STD
                .decode_slice(&batch[..batch_len], &mut out[used..used + max_decoded])
                .map_err(|e| DecryptError::Age(format!("PEM armor base64 decode: {e}")))?;
            batch_len = 0;
            used += decoded_len;

            if prev_used == 0 && used >= VERSION_LINE.len() {
                if out[..used].starts_with(LEGACY_V1_VERSION_LINE) {
                    return Err(DecryptError::Age(
                        "age v1 containers (age-encryption.org/v1) are not accepted; use ragewarden.org/v2"
                            .into(),
                    ));
                }
                if !out[..used].starts_with(VERSION_LINE) {
                    return Err(DecryptError::Age(
                        "unsupported container version (expected ragewarden.org/v2)".into(),
                    ));
                }
            }

            if mac_start.is_none() {
                let scan_from = prev_used.saturating_sub(4);
                if let Some(mac_rel) = find_mac_marker(&out[scan_from..used]) {
                    mac_start = Some(scan_from + mac_rel);
                }
            }
            if let Some(ms) = mac_start {
                if out[ms..used].contains(&b'\n') {
                    break;
                }
            }
        }
    }

    Ok(used)
}

fn visit_binary_header_stanzas<F>(binary: &[u8], f: &mut F) -> Result<(), DecryptError>
where
    F: FnMut(&str, &[&str]) -> bool,
{
    if binary.starts_with(LEGACY_V1_VERSION_LINE) {
        return Err(DecryptError::Age(
            "age v1 containers (age-encryption.org/v1) are not accepted; use ragewarden.org/v2"
                .into(),
        ));
    }
    if !binary.starts_with(VERSION_LINE) {
        return Err(DecryptError::Age(
            "unsupported container version (expected ragewarden.org/v2)".into(),
        ));
    }
    let mut offset = VERSION_LINE.len();
    let mut stanza_count = 0usize;
    let mut keep_calling = true;

    loop {
        let rest = &binary[offset..];
        if let Some(after_mac) = rest.strip_prefix(b"--- ") {
            let nl = after_mac
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| DecryptError::Age("unterminated header MAC line".into()))?;
            let mac_b64 = &after_mac[..nl];
            if mac_b64.len() != HEADER_MAC_B64_LEN {
                return Err(DecryptError::Age(format!(
                    "header MAC must be {HEADER_MAC_B64_LEN} base64 chars, got {}",
                    mac_b64.len()
                )));
            }
            let mut mac = [0u8; HEADER_MAC_LEN];
            let decoded_len = B64_NOPAD
                .decode_slice(mac_b64, &mut mac)
                .map_err(|_| DecryptError::Age("invalid header MAC base64".into()))?;
            if decoded_len != HEADER_MAC_LEN {
                return Err(DecryptError::Age("invalid header MAC length".into()));
            }
            if stanza_count == 0 {
                return Err(DecryptError::Age(
                    "container header has no recipient stanzas".into(),
                ));
            }
            return Ok(());
        }

        let after_arrow = rest
            .strip_prefix(b"-> ")
            .ok_or_else(|| DecryptError::Age("expected stanza '-> ' or header MAC '--- '".into()))?;
        let nl = after_arrow
            .iter()
            .position(|&b| b == b'\n')
            .ok_or_else(|| DecryptError::Age("unterminated stanza header line".into()))?;
        let header_line = &after_arrow[..nl];
        offset += 3 + nl + 1;

        if header_line.is_empty() {
            return Err(DecryptError::Age("empty stanza header line".into()));
        }
        let mut parts = header_line.split(|&b| b == b' ');
        let tag_bytes = parts
            .next()
            .ok_or_else(|| DecryptError::Age("missing stanza tag".into()))?;
        if tag_bytes.is_empty() || !tag_bytes.iter().all(|&b| is_vchar(b)) {
            return Err(DecryptError::Age("invalid stanza tag".into()));
        }
        let tag = std::str::from_utf8(tag_bytes)
            .map_err(|_| DecryptError::Age("non-UTF8 stanza tag".into()))?;

        let mut stack_args: [&str; 8] = [""; 8];
        let mut stack_len = 0usize;
        let mut heap_args: Vec<&str> = Vec::new();
        for arg_bytes in parts {
            if arg_bytes.is_empty() || !arg_bytes.iter().all(|&b| is_vchar(b)) {
                return Err(DecryptError::Age("invalid stanza argument".into()));
            }
            let arg = std::str::from_utf8(arg_bytes)
                .map_err(|_| DecryptError::Age("non-UTF8 stanza argument".into()))?;
            if heap_args.is_empty() && stack_len < stack_args.len() {
                stack_args[stack_len] = arg;
                stack_len += 1;
            } else {
                if heap_args.is_empty() {
                    heap_args.reserve(16);
                    heap_args.extend_from_slice(&stack_args);
                }
                heap_args.push(arg);
            }
        }

        // Skip body lines without base64-decoding or allocating a body buffer;
        // enforce the 64-char line limit and stop on the < 64-char terminator line.
        loop {
            let body_rest = &binary[offset..];
            let search_len = body_rest.len().min(65);
            let nl = match body_rest[..search_len].iter().position(|&b| b == b'\n') {
                Some(nl) => nl,
                None => {
                    if body_rest[search_len..].contains(&b'\n') {
                        return Err(DecryptError::Age("stanza body line exceeds 64 chars".into()));
                    } else {
                        return Err(DecryptError::Age("unterminated stanza body line".into()));
                    }
                }
            };
            offset += nl + 1;
            if nl < 64 {
                break;
            }
        }

        stanza_count += 1;
        if keep_calling {
            let args_slice: &[&str] = if heap_args.is_empty() {
                &stack_args[..stack_len]
            } else {
                &heap_args
            };
            if !f(tag, args_slice) {
                keep_calling = false;
            }
        }
    }
}

/// Zero-body, zero-allocation header stanza metadata scanner for ASCII-armored
/// or binary `ragewarden.org/v2` blobs.
///
/// Decodes PEM armor only up to the header MAC line, validates the header
/// version, stanza framing, and MAC syntax, and invokes `f(tag, args)` with
/// borrowed slices for each stanza without base64-decoding or allocating stanza
/// bodies. If `f` returns `false`, stops invoking `f` while still validating the
/// remaining header structure so malformed blobs fail closed.
pub fn visit_header_stanzas_bytes<F>(bytes: &[u8], mut f: F) -> Result<(), DecryptError>
where
    F: FnMut(&str, &[&str]) -> bool,
{
    if bytes.starts_with(VERSION_LINE) {
        return visit_binary_header_stanzas(bytes, &mut f);
    }
    if bytes.starts_with(LEGACY_V1_VERSION_LINE) {
        return Err(DecryptError::Age(
            "age v1 containers (age-encryption.org/v1) are not accepted; use ragewarden.org/v2"
                .into(),
        ));
    }

    HEADER_SCRATCH.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            let res = decode_armored_header_into(bytes, &mut guard)
                .and_then(|used| visit_binary_header_stanzas(&guard[..used], &mut f));
            if guard.capacity() > 65_536 {
                guard.clear();
                guard.shrink_to(16_384);
            }
            res
        } else {
            let mut local = Vec::new();
            let used = decode_armored_header_into(bytes, &mut local)?;
            visit_binary_header_stanzas(&local[..used], &mut f)
        }
    })
}

/// Fast header-only stanza parser for ASCII-armored or binary `ragewarden.org/v2`
/// blobs. Decodes only enough PEM armor lines to reach the end of the header MAC.
pub fn parse_header_stanzas_bytes(bytes: &[u8]) -> Result<Vec<Stanza>, DecryptError> {
    if bytes.starts_with(VERSION_LINE) {
        return parse_container(bytes).map(|c| c.stanzas);
    }
    if bytes.starts_with(LEGACY_V1_VERSION_LINE) {
        return Err(DecryptError::Age(
            "age v1 containers (age-encryption.org/v1) are not accepted; use ragewarden.org/v2"
                .into(),
        ));
    }

    HEADER_SCRATCH.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            let res = decode_armored_header_into(bytes, &mut guard)
                .and_then(|used| parse_container(&guard[..used]).map(|c| c.stanzas));
            if guard.capacity() > 65_536 {
                guard.clear();
                guard.shrink_to(16_384);
            }
            res
        } else {
            let mut local = Vec::new();
            let used = decode_armored_header_into(bytes, &mut local)?;
            parse_container(&local[..used]).map(|c| c.stanzas)
        }
    })
}

/// Decrypt the STREAM AES-256-GCM payload of a `ragewarden.org/v2` container
/// after header MAC verification has already succeeded.
pub fn decrypt_payload(file_key: &FileKey, payload: &[u8]) -> Result<Plaintext, DecryptError> {
    if payload.len() < PAYLOAD_NONCE_LEN + GCM_TAG_LEN {
        return Err(DecryptError::Age("truncated payload".into()));
    }
    let (payload_nonce, payload_ct) = payload.split_at(PAYLOAD_NONCE_LEN);

    let num_chunks = payload_ct.len().div_ceil(ENC_CHUNK_SIZE);
    let last_len = payload_ct.len() - (num_chunks - 1) * ENC_CHUNK_SIZE;
    if last_len < GCM_TAG_LEN {
        return Err(DecryptError::Age("truncated final payload chunk".into()));
    }
    if num_chunks > 1 && last_len == GCM_TAG_LEN {
        return Err(DecryptError::Age(
            "empty final chunk is not allowed for non-empty payload".into(),
        ));
    }

    let exact_pt_len = payload_ct
        .len()
        .checked_sub(num_chunks * GCM_TAG_LEN)
        .ok_or_else(|| DecryptError::Age("truncated payload".into()))?;

    let payload_key = derive_payload_key(file_key, payload_nonce);
    let cipher = Aes256Gcm::new((&*payload_key).into());

    let mut plaintext = Zeroizing::new(Vec::with_capacity(exact_pt_len));
    let mut chunk_index: u64 = 0;

    for (i, enc_chunk) in payload_ct.chunks(ENC_CHUNK_SIZE).enumerate() {
        let is_final = i + 1 == num_chunks;
        if !is_final && enc_chunk.len() != ENC_CHUNK_SIZE {
            return Err(DecryptError::Age("non-final payload chunk has invalid size".into()));
        }
        let nonce = stream_nonce(chunk_index, is_final);
        let (ct, tag_slice) = enc_chunk.split_at(enc_chunk.len() - GCM_TAG_LEN);
        let tag = Tag::try_from(tag_slice)
            .map_err(|_| DecryptError::Age("invalid GCM tag length".into()))?;
        let start = plaintext.len();
        plaintext.extend_from_slice(ct);
        cipher
            .decrypt_inout_detached(
                &nonce.into(),
                b"",
                (&mut plaintext[start..]).into(),
                &tag,
            )
            .map_err(|_| DecryptError::Age("payload decryption failed".into()))?;
        if !is_final {
            chunk_index = chunk_index
                .checked_add(1)
                .ok_or_else(|| DecryptError::Age("payload chunk counter overflow".into()))?;
        }
    }

    Ok(plaintext)
}

fn derive_argon2id_key(
    passphrase: &str,
    salt: &[u8; ARGON2ID_SALT_LEN],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = argon2::Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|e| format!("argon2id params: {e}"))?;
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| format!("argon2id derive: {e}"))?;
    Ok(key)
}

pub fn encrypt_argon2id_stanza(file_key: &FileKey, passphrase: &str) -> Result<Stanza, EncryptError> {
    encrypt_argon2id_stanza_with_params(
        file_key,
        passphrase,
        ARGON2ID_DEFAULT_M_KIB,
        ARGON2ID_DEFAULT_T_COST,
        ARGON2ID_DEFAULT_P_COST,
    )
}

pub fn encrypt_argon2id_stanza_with_params(
    file_key: &FileKey,
    passphrase: &str,
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Stanza, EncryptError> {
    if !(ARGON2ID_MIN_M_KIB..=ARGON2ID_MAX_M_KIB).contains(&m_kib)
        || !(ARGON2ID_MIN_T_COST..=ARGON2ID_MAX_T_COST).contains(&t_cost)
        || !(ARGON2ID_MIN_P_COST..=ARGON2ID_MAX_P_COST).contains(&p_cost)
    {
        return Err(EncryptError::Age(format!(
            "argon2id-v2 parameters out of bounds (m={m_kib}, t={t_cost}, p={p_cost})"
        )));
    }
    let mut salt = [0u8; ARGON2ID_SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    let body_key = derive_argon2id_key(passphrase, &salt, m_kib, t_cost, p_cost)
        .map_err(EncryptError::Age)?;
    let cipher = Aes256Gcm::new((&*body_key).into());
    let nonce = [0u8; 12];
    let body = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: file_key.as_slice(),
                aad: TAG_ARGON2ID_V2.as_bytes(),
            },
        )
        .map_err(|_| EncryptError::Age("argon2id-v2 AEAD wrap failed".into()))?;
    debug_assert_eq!(body.len(), WRAPPED_FILE_KEY_LEN);

    Ok(Stanza {
        tag: TAG_ARGON2ID_V2.to_string(),
        args: vec![
            B64_NOPAD.encode(salt),
            m_kib.to_string(),
            t_cost.to_string(),
            p_cost.to_string(),
        ],
        body,
    })
}

pub fn decrypt_argon2id_stanza(
    stanza: &Stanza,
    passphrase: &str,
) -> Result<Option<FileKey>, IdentityError> {
    if stanza.tag != TAG_ARGON2ID_V2 {
        return Ok(None);
    }
    if stanza.args.len() != 4 {
        return Err(IdentityError::Crypto(format!(
            "argon2id-v2 stanza must have 4 args, got {}",
            stanza.args.len()
        )));
    }
    if stanza.body.len() != WRAPPED_FILE_KEY_LEN {
        return Err(IdentityError::Crypto(format!(
            "argon2id-v2 stanza body must be {WRAPPED_FILE_KEY_LEN} bytes, got {}",
            stanza.body.len()
        )));
    }

    let salt_vec = B64_NOPAD
        .decode(stanza.args[0].as_bytes())
        .map_err(|e| IdentityError::Crypto(format!("argon2id-v2 salt base64: {e}")))?;
    let salt: [u8; ARGON2ID_SALT_LEN] = salt_vec.try_into().map_err(|v: Vec<u8>| {
        IdentityError::Crypto(format!(
            "argon2id-v2 salt must be {ARGON2ID_SALT_LEN} bytes, got {}",
            v.len()
        ))
    })?;

    let m_kib: u32 = stanza.args[1]
        .parse()
        .map_err(|_| IdentityError::Crypto("invalid argon2id-v2 m_kib".into()))?;
    let t_cost: u32 = stanza.args[2]
        .parse()
        .map_err(|_| IdentityError::Crypto("invalid argon2id-v2 t_cost".into()))?;
    let p_cost: u32 = stanza.args[3]
        .parse()
        .map_err(|_| IdentityError::Crypto("invalid argon2id-v2 p_cost".into()))?;

    if !(ARGON2ID_MIN_M_KIB..=ARGON2ID_MAX_M_KIB).contains(&m_kib) {
        return Err(IdentityError::Crypto(format!(
            "argon2id-v2 m_kib {m_kib} out of allowed bounds ({ARGON2ID_MIN_M_KIB}..={ARGON2ID_MAX_M_KIB})"
        )));
    }
    if !(ARGON2ID_MIN_T_COST..=ARGON2ID_MAX_T_COST).contains(&t_cost) {
        return Err(IdentityError::Crypto(format!(
            "argon2id-v2 t_cost {t_cost} out of allowed bounds ({ARGON2ID_MIN_T_COST}..={ARGON2ID_MAX_T_COST})"
        )));
    }
    if !(ARGON2ID_MIN_P_COST..=ARGON2ID_MAX_P_COST).contains(&p_cost) {
        return Err(IdentityError::Crypto(format!(
            "argon2id-v2 p_cost {p_cost} out of allowed bounds ({ARGON2ID_MIN_P_COST}..={ARGON2ID_MAX_P_COST})"
        )));
    }

    let body_key = derive_argon2id_key(passphrase, &salt, m_kib, t_cost, p_cost)
        .map_err(IdentityError::Crypto)?;
    let cipher = Aes256Gcm::new((&*body_key).into());
    let nonce = [0u8; 12];
    let (ct, tag_slice) = stanza.body.split_at(FILE_KEY_LEN);
    let tag = Tag::try_from(tag_slice)
        .map_err(|_| IdentityError::Crypto("invalid argon2id-v2 GCM tag".into()))?;
    let mut out = Zeroizing::new([0u8; FILE_KEY_LEN]);
    out.copy_from_slice(ct);
    cipher
        .decrypt_inout_detached(
            &nonce.into(),
            TAG_ARGON2ID_V2.as_bytes(),
            out.as_mut_slice().into(),
            &tag,
        )
        .map_err(|_| IdentityError::Auth("wrong passphrase or corrupted argon2id-v2 stanza".into()))?;
    Ok(Some(out))
}

struct PassphraseIdentity {
    passphrase: Zeroizing<String>,
}

impl Identity for PassphraseIdentity {
    fn try_unwrap_stanza(&self, stanza: &Stanza) -> Result<Option<FileKey>, IdentityError> {
        decrypt_argon2id_stanza(stanza, &self.passphrase)
    }

    fn display(&self) -> &str {
        TAG_ARGON2ID_V2
    }
}

/// Encrypt `plaintext` under a passphrase using `argon2id-v2` (default m=65536 KiB,
/// t=3, p=4) in a `ragewarden.org/v2` ASCII-armored container.
pub fn encrypt_with_passphrase(plaintext: &[u8], passphrase: &str) -> Result<AgeBlob, EncryptError> {
    let file_key = generate_file_key();
    let stanza = encrypt_argon2id_stanza(&file_key, passphrase)?;
    seal(plaintext, &[stanza], &file_key)
}

/// Decrypt an `argon2id-v2` passphrase-encrypted `ragewarden.org/v2` container.
pub fn decrypt_with_passphrase(
    blob: &AgeBlob,
    passphrase: &str,
) -> Result<Plaintext, DecryptError> {
    let id: Box<dyn Identity> = Box::new(PassphraseIdentity {
        passphrase: Zeroizing::new(passphrase.to_string()),
    });
    crate::decrypt(blob, &[id])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_stanza_and_fk(fk: &FileKey) -> Stanza {
        Stanza {
            tag: "test-stanza".into(),
            args: vec!["arg1".into()],
            body: fk.to_vec(),
        }
    }

    #[test]
    fn empty_exact_chunk_and_multi_chunk_round_trip() {
        let fk = generate_file_key();
        let stanzas = [test_stanza_and_fk(&fk)];
        for len in [0usize, 1, 47, 48, 49, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, CHUNK_SIZE * 2, CHUNK_SIZE * 2 + 17] {
            let pt: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
            let blob = seal(&pt, &stanzas, &fk).unwrap();
            let binary = unarmor(blob.as_bytes()).unwrap();
            let parsed = parse_container(&binary).unwrap();
            verify_header_mac(&fk, parsed.header_mac_input, &parsed.mac).unwrap();
            let got = decrypt_payload(&fk, parsed.payload).unwrap();
            assert_eq!(got.as_slice(), pt.as_slice(), "len={len}");
        }
    }

    #[test]
    fn header_mac_tamper_is_rejected_before_payload_decrypt() {
        let fk = generate_file_key();
        let stanzas = [test_stanza_and_fk(&fk)];
        let mut bin = seal_binary(b"secret", &stanzas, &fk).unwrap();
        let pos = find_subslice(&bin, b"arg1").unwrap();
        bin[pos] = b'b';
        let parsed = parse_container(&bin).unwrap();
        assert!(verify_header_mac(&fk, parsed.header_mac_input, &parsed.mac).is_err());
    }

    #[test]
    fn truncated_trailing_and_empty_final_chunk_payloads_are_rejected() {
        let fk = generate_file_key();
        let stanzas = [test_stanza_and_fk(&fk)];

        let bin = seal_binary(b"abc", &stanzas, &fk).unwrap();
        let parsed = parse_container(&bin).unwrap();
        assert!(decrypt_payload(&fk, &parsed.payload[..PAYLOAD_NONCE_LEN + GCM_TAG_LEN - 1]).is_err());

        let mut trailing = parsed.payload.to_vec();
        trailing.extend_from_slice(&[0u8; 4]);
        assert!(decrypt_payload(&fk, &trailing).is_err());

        let exact_chunk = vec![0x42u8; CHUNK_SIZE];
        let bin_exact = seal_binary(&exact_chunk, &stanzas, &fk).unwrap();
        let parsed_exact = parse_container(&bin_exact).unwrap();
        let mut with_extra = parsed_exact.payload.to_vec();
        with_extra.extend_from_slice(&[0u8; GCM_TAG_LEN]);
        assert!(decrypt_payload(&fk, &with_extra).is_err());

        let two_chunks = vec![0x55u8; CHUNK_SIZE + 10];
        let bin_two = seal_binary(&two_chunks, &stanzas, &fk).unwrap();
        let parsed_two = parse_container(&bin_two).unwrap();
        assert!(
            decrypt_payload(&fk, &parsed_two.payload[..PAYLOAD_NONCE_LEN + ENC_CHUNK_SIZE]).is_err(),
            "missing final chunk must fail GCM authentication"
        );
    }

    #[test]
    fn stanza_body_multiple_of_48_bytes_round_trips() {
        let fk = generate_file_key();
        for body_len in [0usize, 1, 47, 48, 49, 96, 97, 1616] {
            let stanza = Stanza {
                tag: "body-len-test".into(),
                args: vec!["x".into()],
                body: vec![0xAB; body_len],
            };
            let blob = seal(b"ok", &[stanza.clone()], &fk).unwrap();
            let parsed = parse_header_stanzas_bytes(blob.as_bytes()).unwrap();
            assert_eq!(parsed, vec![stanza], "body_len={body_len}");
        }
    }

    #[test]
    fn passphrase_argon2id_v2_round_trip_and_bounds_check() {
        let fk = generate_file_key();
        let stanza = encrypt_argon2id_stanza_with_params(&fk, "correct-horse", 1024, 1, 1).unwrap();
        assert_eq!(stanza.tag, TAG_ARGON2ID_V2);
        assert_eq!(stanza.args.len(), 4);
        assert_eq!(stanza.body.len(), WRAPPED_FILE_KEY_LEN);

        let opened = decrypt_argon2id_stanza(&stanza, "correct-horse")
            .unwrap()
            .unwrap();
        assert_eq!(&*opened, &*fk);

        assert!(matches!(
            decrypt_argon2id_stanza(&stanza, "wrong-horse").unwrap_err(),
            IdentityError::Auth(_)
        ));

        let mut huge_m = stanza.clone();
        huge_m.args[1] = "999999999".into();
        assert!(matches!(
            decrypt_argon2id_stanza(&huge_m, "correct-horse").unwrap_err(),
            IdentityError::Crypto(_)
        ));

        let blob = encrypt_with_passphrase(b"passphrase-protected-id", "my-pass").unwrap();
        assert_eq!(
            decrypt_with_passphrase(&blob, "my-pass").unwrap().as_slice(),
            b"passphrase-protected-id"
        );
        assert!(matches!(
            decrypt_with_passphrase(&blob, "not-my-pass").unwrap_err(),
            DecryptError::Identity(IdentityError::Auth(_))
        ));
    }

    #[test]
    fn rejects_age_v1_and_legacy_age_armor_containers() {
        let raw_v1 = b"age-encryption.org/v1\n-> X25519 AAAA\nBBBB\n--- CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\nDDDD";
        let err = unarmor(raw_v1).unwrap_err();
        assert!(err.to_string().contains("age-encryption.org/v1"));
        assert!(parse_header_stanzas_bytes(raw_v1).is_err());

        let armored_v1 = armor(raw_v1);
        let err2 = unarmor(&armored_v1).unwrap_err();
        assert!(err2.to_string().contains("age-encryption.org/v1"));
        assert!(parse_header_stanzas_bytes(&armored_v1).is_err());

        let fk = generate_file_key();
        let bin = seal_binary(b"secret", &[test_stanza_and_fk(&fk)], &fk).unwrap();
        let b64 = B64_STD.encode(&bin);
        let legacy_armor = format!(
            "-----BEGIN AGE ENCRYPTED FILE-----\n{}\n-----END AGE ENCRYPTED FILE-----\n",
            b64.as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert!(unarmor(legacy_armor.as_bytes()).is_err());
        assert!(parse_header_stanzas_bytes(legacy_armor.as_bytes()).is_err());
        assert!(visit_header_stanzas_bytes(legacy_armor.as_bytes(), |_, _| true).is_err());
    }

    #[test]
    fn visit_header_stanzas_matches_parse_header_stanzas_across_valid_and_invalid_blobs() {
        let fk = generate_file_key();

        let many_args: Vec<String> = (0..12).map(|i| format!("a{i}")).collect();
        let stanzas = vec![
            Stanza {
                tag: "mlkem1024x25519-sha512".into(),
                args: vec!["eph1".into(), "tag1".into()],
                body: vec![0x11; 1616],
            },
            Stanza {
                tag: "exact-48".into(),
                args: vec![],
                body: vec![0x22; 48],
            },
            Stanza {
                tag: "empty-body".into(),
                args: many_args,
                body: vec![],
            },
        ];
        let bin = seal_binary(b"payload-bytes", &stanzas, &fk).unwrap();
        let armored = armor(&bin);

        for blob_bytes in [bin.as_slice(), armored.as_slice()] {
            let expected: Vec<(String, Vec<String>)> = parse_header_stanzas_bytes(blob_bytes)
                .unwrap()
                .into_iter()
                .map(|s| (s.tag, s.args))
                .collect();
            let mut visited = Vec::new();
            visit_header_stanzas_bytes(blob_bytes, |tag, args| {
                visited.push((
                    tag.to_string(),
                    args.iter().map(|a| (*a).to_string()).collect(),
                ));
                true
            })
            .unwrap();
            assert_eq!(visited, expected);

            let mut count = 0usize;
            visit_header_stanzas_bytes(blob_bytes, |_, _| {
                count += 1;
                false
            })
            .unwrap();
            assert_eq!(count, 1);
        }

        let mac86 = "A".repeat(HEADER_MAC_B64_LEN);
        let invalid_raws: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"not a container".to_vec(),
            b"age-encryption.org/v1\n-> X25519 AAAA\nBBBB\n--- CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\n".to_vec(),
            format!("ragewarden.org/v2\n--- {mac86}\n").into_bytes(),
            b"ragewarden.org/v2\n-> tag arg\nBBBB\n--- shortmac\n".to_vec(),
            format!("ragewarden.org/v2\n-> tag arg\n{}\n--- {mac86}\n", "A".repeat(65)).into_bytes(),
            b"ragewarden.org/v2\n-> tag arg\nBBBB\n".to_vec(),
            format!("ragewarden.org/v2\n-> bad\x01tag\nBBBB\n--- {mac86}\n").into_bytes(),
            format!("ragewarden.org/v2\n-> tag  double-space\nBBBB\n--- {mac86}\n").into_bytes(),
        ];
        for raw in &invalid_raws {
            assert!(parse_header_stanzas_bytes(raw).is_err(), "expected parse err");
            assert!(
                visit_header_stanzas_bytes(raw, |_, _| true).is_err(),
                "expected visit err for raw"
            );
            assert!(
                visit_header_stanzas_bytes(raw, |_, _| false).is_err(),
                "expected fail-closed visit err for raw"
            );
            let arm = armor(raw);
            assert!(parse_header_stanzas_bytes(&arm).is_err());
            assert!(visit_header_stanzas_bytes(&arm, |_, _| true).is_err());
            assert!(visit_header_stanzas_bytes(&arm, |_, _| false).is_err());
        }
    }
}
