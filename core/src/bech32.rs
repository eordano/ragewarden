use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

/// Fast public-data lookup table mapping both lowercase and uppercase Bech32
/// alphabet characters directly to `0..32`, and all other bytes to `0xff`.
/// Never use on secret keys — use constant-time [`decode`] / [`encode`] instead.
const DECODE_LUT: [u8; 256] = {
    let mut lut = [0xffu8; 256];
    let mut i = 0usize;
    while i < CHARSET.len() {
        let ch = CHARSET[i];
        lut[ch as usize] = i as u8;
        if ch >= b'a' && ch <= b'z' {
            lut[(ch - 32) as usize] = i as u8;
        }
        i += 1;
    }
    lut
};

/// Precomputed 5-bit Bech32 polymod generator XOR table for public data.
const POLYMOD_LUT: [u32; 32] = {
    let mut table = [0u32; 32];
    let mut top = 0usize;
    while top < 32 {
        let mut xor = 0u32;
        if (top & 1) != 0 {
            xor ^= GEN[0];
        }
        if (top & 2) != 0 {
            xor ^= GEN[1];
        }
        if (top & 4) != 0 {
            xor ^= GEN[2];
        }
        if (top & 8) != 0 {
            xor ^= GEN[3];
        }
        if (top & 16) != 0 {
            xor ^= GEN[4];
        }
        table[top] = xor;
        top += 1;
    }
    table
};

#[inline(always)]
fn polymod_step_public(chk: u32, v: u8) -> u32 {
    let top = (chk >> 25) as usize;
    ((chk & 0x01ff_ffff) << 5) ^ u32::from(v) ^ POLYMOD_LUT[top]
}

fn contains_ascii_ignore_case(haystack: &str, needle_lower: &[u8]) -> bool {
    haystack
        .as_bytes()
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Fast non-constant-time Bech32 encoder for **public** data only (e.g. public
/// recipient keys). Matches [`encode`] bit-for-bit without intermediate buffer
/// allocations. Secret keys MUST use constant-time [`encode`].
///
/// # Panics
/// Panics if `hrp` contains `"secret"` (ASCII case-insensitive) as defense in
/// depth against accidentally encoding secret key material on a non-CT path.
pub fn encode_public(hrp: &str, data: &[u8]) -> String {
    assert!(
        !contains_ascii_ignore_case(hrp, b"secret"),
        "bech32::encode_public must never be used for secret keys; use constant-time bech32::encode"
    );
    let payload_chars = data.len().saturating_mul(8).div_ceil(5);
    let mut out = String::with_capacity(hrp.len() + 1 + payload_chars + 6);
    out.push_str(hrp);
    out.push('1');

    let mut chk = 1u32;
    for &b in hrp.as_bytes() {
        chk = polymod_step_public(chk, b >> 5);
    }
    chk = polymod_step_public(chk, 0);
    for &b in hrp.as_bytes() {
        chk = polymod_step_public(chk, b & 0x1f);
    }

    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        acc_bits += 8;
        while acc_bits >= 5 {
            acc_bits -= 5;
            let v = ((acc >> acc_bits) & 0x1f) as u8;
            chk = polymod_step_public(chk, v);
            out.push(CHARSET[v as usize] as char);
        }
    }
    if acc_bits > 0 {
        let v = ((acc << (5 - acc_bits)) & 0x1f) as u8;
        chk = polymod_step_public(chk, v);
        out.push(CHARSET[v as usize] as char);
    }

    for _ in 0..6 {
        chk = polymod_step_public(chk, 0);
    }
    let pm = chk ^ 1;
    for i in 0..6 {
        let v = ((pm >> (5 * (5 - i))) & 0x1f) as usize;
        out.push(CHARSET[v] as char);
    }
    out
}

/// Fast non-constant-time Bech32 decoder for **public** data only (e.g. public
/// recipient keys). Matches [`decode`] bit-for-bit while folding polymod inline
/// with zero intermediate allocations. Secret keys MUST use constant-time [`decode`].
///
/// # Panics
/// Panics if `expected_hrp` contains `"secret"` (ASCII case-insensitive) as
/// defense in depth against accidentally decoding secret key material on a
/// non-CT path.
pub fn decode_public(s: &str, expected_hrp: &str) -> Option<Vec<u8>> {
    assert!(
        !contains_ascii_ignore_case(expected_hrp, b"secret"),
        "bech32::decode_public must never be used for secret keys; use constant-time bech32::decode"
    );
    let trimmed = s.trim();
    let (hrp, data) = trimmed.rsplit_once('1')?;
    if !hrp.eq_ignore_ascii_case(expected_hrp) {
        return None;
    }
    let data_bytes = data.as_bytes();
    if data_bytes.len() < 6 {
        return None;
    }

    let mut chk = 1u32;
    for &b in hrp.as_bytes() {
        let c = b.to_ascii_lowercase();
        chk = polymod_step_public(chk, c >> 5);
    }
    chk = polymod_step_public(chk, 0);
    for &b in hrp.as_bytes() {
        let c = b.to_ascii_lowercase();
        chk = polymod_step_public(chk, c & 0x1f);
    }

    let (payload_chars, checksum_chars) = data_bytes.split_at(data_bytes.len() - 6);
    let mut out = Vec::with_capacity(payload_chars.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;

    for &b in payload_chars {
        let v = DECODE_LUT[b as usize];
        if v == 0xff {
            return None;
        }
        chk = polymod_step_public(chk, v);
        acc = (acc << 5) | u32::from(v);
        acc_bits += 5;
        if acc_bits >= 8 {
            acc_bits -= 8;
            out.push(((acc >> acc_bits) & 0xff) as u8);
        }
    }

    for &b in checksum_chars {
        let v = DECODE_LUT[b as usize];
        if v == 0xff {
            return None;
        }
        chk = polymod_step_public(chk, v);
    }

    if chk != 1 {
        return None;
    }
    Some(out)
}

fn ct_to_ascii_lowercase(b: u8) -> u8 {
    let is_upper = b.wrapping_sub(b'A').ct_lt(&26);
    u8::conditional_select(&b, &(b | 0x20), is_upper)
}

fn ct_ascii_lowercase_string(s: &str) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(s.len()));
    for &b in s.as_bytes() {
        bytes.push(ct_to_ascii_lowercase(b));
    }
    let raw = std::mem::take(&mut *bytes);
    Zeroizing::new(String::from_utf8(raw).expect("ASCII case folding preserves UTF-8"))
}

pub fn encode(hrp: &str, data: &[u8]) -> String {
    let mut bits = Zeroizing::new(Vec::with_capacity(data.len().saturating_mul(8) / 5 + 1));
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        acc_bits += 8;
        while acc_bits >= 5 {
            acc_bits -= 5;
            bits.push(((acc >> acc_bits) & 0x1f) as u8);
        }
    }
    if acc_bits > 0 {
        bits.push(((acc << (5 - acc_bits)) & 0x1f) as u8);
    }
    let cs = Zeroizing::new(checksum(hrp, &bits));
    let mut out = String::with_capacity(hrp.len() + 1 + bits.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &v in bits.iter().chain(cs.iter()) {
        out.push(charset_char(v) as char);
    }
    acc.zeroize();
    out
}

pub fn decode(s: &str, expected_hrp: &str) -> Option<Vec<u8>> {
    let s_lower = ct_ascii_lowercase_string(s.trim());
    let (hrp, data) = s_lower.rsplit_once('1')?;
    let expected_lower = ct_ascii_lowercase_string(expected_hrp);
    if hrp != expected_lower.as_str() {
        return None;
    }
    if data.len() < 6 {
        return None;
    }
    let mut values = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut all_valid = Choice::from(1u8);
    for c in data.bytes() {
        let (v, valid) = charset_value(c);
        all_valid &= valid;
        values.push(v);
    }
    if !bool::from(all_valid) {
        return None;
    }
    if !verify_checksum(hrp, &values) {
        return None;
    }
    let payload_5 = &values[..values.len() - 6];

    let mut out = Zeroizing::new(Vec::with_capacity(payload_5.len() * 5 / 8));
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for &v in payload_5 {
        acc = (acc << 5) | u32::from(v);
        acc_bits += 5;
        if acc_bits >= 8 {
            acc_bits -= 8;
            out.push(((acc >> acc_bits) & 0xff) as u8);
        }
    }
    acc.zeroize();
    Some(std::mem::take(&mut *out))
}

/// `CHARSET[v]` read by scanning all 32 entries, so the memory access does
/// not depend on `v` (a 5-bit chunk of a secret key when encoding one).
fn charset_char(v: u8) -> u8 {
    let mut out = 0u8;
    for (i, &ch) in CHARSET.iter().enumerate() {
        let hit = (i as u8).ct_eq(&v);
        out.conditional_assign(&ch, hit);
    }
    out
}

/// The inverse scan: the value of character `c` and whether it was one.
fn charset_value(c: u8) -> (u8, Choice) {
    let mut acc = 0u8;
    let mut found = Choice::from(0u8);
    for (i, &ch) in CHARSET.iter().enumerate() {
        let hit = ch.ct_eq(&c);
        acc.conditional_assign(&(i as u8), hit);
        found |= hit;
    }
    (acc, found)
}

fn polymod(values: &[u8]) -> u32 {
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            let bit = Choice::from(((top >> i) & 1) as u8);
            chk ^= u32::conditional_select(&0u32, &g, bit);
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for c in hrp.bytes() {
        out.push(c >> 5);
    }
    out.push(0);
    for c in hrp.bytes() {
        out.push(c & 0x1f);
    }
    out
}

fn verify_checksum(hrp: &str, values: &[u8]) -> bool {
    let mut all = Zeroizing::new(hrp_expand(hrp));
    all.extend_from_slice(values);
    bool::from(polymod(&all).ct_eq(&1u32))
}

fn checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = Zeroizing::new(hrp_expand(hrp));
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let mut pm = polymod(&values) ^ 1;
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((pm >> (5 * (5 - i))) & 0x1f) as u8;
    }
    pm.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scanning_charset_lookups_match_the_table() {
        for v in 0u8..32 {
            assert_eq!(charset_char(v), CHARSET[v as usize]);
            let (got_v, valid) = charset_value(CHARSET[v as usize]);
            assert_eq!(got_v, v);
            assert!(bool::from(valid));
        }
        for v in 32u8..=255 {
            assert_eq!(charset_char(v), 0);
        }
        for c in 0u8..=255 {
            let expected = CHARSET.iter().position(|&ch| ch == c).map(|i| i as u8);
            let (got_v, valid) = charset_value(c);
            assert_eq!(bool::from(valid), expected.is_some(), "byte {c}");
            if let Some(w) = expected {
                assert_eq!(got_v, w, "byte {c}");
            }
        }
    }

    #[test]
    fn ct_ascii_case_folding_matches_std_for_every_byte() {
        for b in 0u8..=255 {
            assert_eq!(
                ct_to_ascii_lowercase(b),
                b.to_ascii_lowercase(),
                "lowercase byte {b}"
            );
        }
        let mixed = "Age-Secret-Key-Mlkem1024x25519-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L_é";
        assert_eq!(
            ct_ascii_lowercase_string(mixed).as_str(),
            mixed.to_ascii_lowercase()
        );
    }

    #[test]
    fn round_trip_and_wrong_hrp() {
        let payload = [0xab; 32];
        let s = encode("age1mlkem1024x25519", &payload);
        assert!(s.starts_with("age1mlkem1024x255191"));
        assert_eq!(decode(&s, "age1mlkem1024x25519").as_deref(), Some(payload.as_slice()));
        assert!(decode(&s, "notage").is_none());
    }

    #[test]
    fn polymod_matches_the_branching_reference() {
        fn reference(values: &[u8]) -> u32 {
            let mut chk = 1u32;
            for &v in values {
                let top = chk >> 25;
                chk = ((chk & 0x01ff_ffff) << 5) ^ v as u32;
                for (i, g) in GEN.iter().enumerate() {
                    if (top >> i) & 1 == 1 {
                        chk ^= g;
                    }
                }
            }
            chk
        }
        for len in 0..40usize {
            let values: Vec<u8> = (0..len).map(|i| ((i * 7 + 3) % 32) as u8).collect();
            assert_eq!(polymod(&values), reference(&values), "len={len}");
        }
    }

    fn corrupt_at(s: &str, idx: usize) -> String {
        let mut bytes = s.as_bytes().to_vec();
        let pos = CHARSET.iter().position(|&c| c == bytes[idx]).unwrap();
        bytes[idx] = CHARSET[(pos + 1) % CHARSET.len()];
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn single_character_typo_anywhere_is_rejected() {
        let pk = [0xab; 32];
        let hrp = "age1mlkem1024x25519";
        let good = encode(hrp, &pk);
        assert_eq!(decode(&good, hrp).as_deref(), Some(pk.as_slice()));

        let start = hrp.len() + 1;
        for idx in start..good.len() {
            let bad = corrupt_at(&good, idx);
            assert_ne!(bad, good, "idx={idx} produced no change");
            assert_eq!(
                decode(&bad, hrp),
                None,
                "one-character typo at index {idx} was accepted: {bad}"
            );
        }
    }

    #[test]
    fn payload_typo_never_silently_yields_a_different_key() {
        let pk = [0x11; 32];
        let hrp = "age1mlkem1024x25519";
        let good = encode(hrp, &pk);
        let payload_end = good.len() - 6;
        for idx in (hrp.len() + 1)..payload_end {
            let bad = corrupt_at(&good, idx);
            match decode(&bad, hrp) {
                None => {}
                Some(other) => panic!(
                    "typo at {idx} silently decoded to a different key: {other:?} (expected rejection)"
                ),
            }
        }
    }

    #[test]
    fn checksum_typo_is_rejected() {
        let hrp = "age1mlkem1024x25519";
        let good = encode(hrp, &[0x5c; 32]);
        let last = good.len() - 1;
        assert_eq!(decode(&corrupt_at(&good, last), hrp), None);
    }

    #[test]
    fn truncated_and_extended_strings_are_rejected() {
        let hrp = "age1mlkem1024x25519";
        let good = encode(hrp, &[0x33; 32]);
        assert_eq!(decode(&good[..good.len() - 1], hrp), None);
        assert_eq!(decode(&format!("{good}q"), hrp), None);
    }

    #[test]
    fn bip173_reference_vectors_round_trip_and_reject() {
        assert!(decode("a12uel5l", "a").is_some());
        assert!(decode("abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", "abcdef").is_some());
        assert!(decode("A12UEL5L", "a").is_some());

        assert!(decode("a12uel5m", "a").is_none());
        assert!(decode("abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxx", "abcdef").is_none());
    }

    #[test]
    fn public_encode_and_decode_match_constant_time_bit_for_bit() {
        let hrp = "age1mlkem1024x25519";

        let all_bytes: Vec<u8> = (0u8..=255).collect();
        for len in 0..=64 {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
            let enc_ct = encode(hrp, &payload);
            let enc_pub = encode_public(hrp, &payload);
            assert_eq!(enc_pub, enc_ct, "encode mismatch at len={len}");
            assert_eq!(decode_public(&enc_pub, hrp), decode(&enc_ct, hrp));
            assert_eq!(decode_public(&enc_pub, hrp).as_deref(), Some(payload.as_slice()));
        }
        let enc_all_ct = encode(hrp, &all_bytes);
        let enc_all_pub = encode_public(hrp, &all_bytes);
        assert_eq!(enc_all_pub, enc_all_ct);
        assert_eq!(decode_public(&enc_all_pub, hrp), decode(&enc_all_ct, hrp));

        let id = crate::HybridPqIdentity::generate();
        let raw_pk = id.to_public().to_bytes();
        assert_eq!(raw_pk.len(), 1600);
        let pq_ct = encode(hrp, &raw_pk);
        let pq_pub = encode_public(hrp, &raw_pk);
        assert_eq!(pq_pub, pq_ct);
        assert_eq!(decode_public(&pq_pub, hrp).as_deref(), Some(raw_pk.as_slice()));

        let upper = pq_pub.to_ascii_uppercase();
        let mixed: String = pq_pub
            .chars()
            .enumerate()
            .map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c })
            .collect();
        let padded = format!("  \t{mixed}\r\n ");
        for variant in [&pq_pub, &upper, &mixed, &padded] {
            assert_eq!(decode_public(variant, hrp), decode(variant, hrp));
            assert_eq!(
                decode_public(variant, &hrp.to_ascii_uppercase()),
                decode(variant, &hrp.to_ascii_uppercase())
            );
        }

        let good = encode(hrp, &[0x5a; 32]);
        for idx in (hrp.len() + 1)..good.len() {
            let bad = corrupt_at(&good, idx);
            assert_eq!(decode_public(&bad, hrp), None, "bad checksum at {idx}");
            assert_eq!(decode_public(&bad, hrp), decode(&bad, hrp));
        }

        let invalid_cases = [
            "",
            "no-separator",
            "age1mlkem1024x255191abc",
            "wronghrp1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
            "a12uel5m",
            "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxx",
            "age1mlkem1024x255191b1io!@#é",
        ];
        for s in invalid_cases {
            assert_eq!(decode_public(s, hrp), decode(s, hrp), "invalid case `{s}`");
            assert_eq!(decode_public(s, "a"), decode(s, "a"), "invalid case `{s}` (a)");
        }

        for b in 0u8..=127 {
            let mut bytes = good.as_bytes().to_vec();
            bytes[hrp.len() + 2] = b;
            let s = String::from_utf8(bytes).unwrap();
            assert_eq!(decode_public(&s, hrp), decode(&s, hrp), "byte {b}");
        }
    }

    #[test]
    #[should_panic(expected = "encode_public must never be used for secret keys")]
    fn encode_public_refuses_secret_hrp() {
        let _ = encode_public("age-secret-key-mlkem1024x25519-", &[0u8; 32]);
    }

    #[test]
    #[should_panic(expected = "decode_public must never be used for secret keys")]
    fn decode_public_refuses_secret_hrp() {
        let _ = decode_public("AGE-SECRET-KEY-MLKEM1024X25519-1qqqqqq", "AGE-SECRET-KEY-MLKEM1024X25519-");
    }
}
