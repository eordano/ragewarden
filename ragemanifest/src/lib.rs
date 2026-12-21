#![forbid(unsafe_code)]
#![warn(rust_2018_idioms)]

pub mod batch_rewrap;
pub mod decide;
pub mod prf_identity;
pub mod recipient_select;
pub mod reveal;
pub mod snapshot;

#[cfg(not(target_arch = "wasm32"))]
mod host {
    pub fn ragemanifest_smoke_check() -> &'static str {
        let _no_ids = ragewarden_core::no_hardware_identities();
        "ragemanifest linked"
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use host::ragemanifest_smoke_check;

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn smoke() {
    assert_eq!(ragemanifest_smoke_check(), "ragemanifest linked");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn pairing_ack_vector_matches_js_unit_test() {
    use ragewarden_core::pairing::{
        PAIR_NONCE_LEN, PairingAck, encode_pair_ack_transcript, encode_pairing_nonce,
    };
    let target_fp = "1".repeat(64);
    let scanner_fp = "2".repeat(64);
    let nonce = [0x11u8; PAIR_NONCE_LEN];
    assert_eq!(
        encode_pairing_nonce(&nonce),
        "ERERERERERERERERERERERERERERERERERERERERERE"
    );
    let transcript =
        encode_pair_ack_transcript("dev-b", &target_fp, "dev-a", &scanner_fp, 1_700_000_000_000)
            .expect("encode transcript");
    let expected_hex = "000000167261676577617264656e3a706169722d61636b3a7631\
        000000056465762d62\
        0000004031313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131\
        000000056465762d61\
        0000004032323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232\
        0000018bcfe56800";
    let actual_hex: String = transcript.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(actual_hex, expected_hex);
    let ack = PairingAck::sign(
        "dev-b",
        &target_fp,
        "dev-a",
        &scanner_fp,
        1_700_000_000_000,
        &nonce,
    )
    .expect("sign ack");
    assert_eq!(
        ack.mac,
        "4bb4TLnOkVnNGWKl7xhuMMc5vaVm38qwc3D_d2INOZq95wvgXlQlX36Y5jrVY02r0hw09_Pew2RY5UaT1AqUlw"
    );
}

#[cfg(target_arch = "wasm32")]
mod wasm;

#[cfg(target_arch = "wasm32")]
pub use wasm::*;
