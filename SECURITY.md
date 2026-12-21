# Security Policy

## Reporting a Vulnerability

Use GitHub's private vulnerability reporting (**Security → Advisories → Report a vulnerability**). Do not open public issues for security bugs. Reports are acknowledged within 72 hours and triaged within 7 days.

## Scope

In scope:
- Cryptography and protocol logic in [`core/`](core/DESIGN.md) (`ragewarden.org/v2` container, `mlkem1024x25519-sha512`, `argon2id-v2`, hardware stanzas, KDF pinning, URL/SSRF guards, Type-2 EncStrings, trust/revocation, recipient policy).
- Hardware-identity adapters and consent gates in `rageterm/`, `ragedroid/`, and `ragemanifest/`.
- Session storage, clipboard/autofill/IME delivery paths, and enforcement of [`DESIGN.md`](DESIGN.md) §0a–§0f.
- The passkey relay (`ragemanifest/relay/`, `https://ragewarden.decent.foundation/prf`) and its fail-closed assertion/nonce/tab verification.

Out of scope:
- Upstream Bitwarden / Vaultwarden bugs not amplified by Ragewarden.
- Attacks assuming pre-existing local code execution or root privileges on an unlocked device.
- Residual risks documented below.

## Residual Risks

| risk | effect | mitigation / notes |
|---|---|---|
| `DevicePq` seed in CPU RAM during decapsulation | Consumer Android secure elements do not implement ML-KEM-1024 in silicon; the 32-byte PQ seed is unsealed from Android Keystore AES-256-GCM into RAM during decapsulation (`DevicePqIdentity.kt`) and during a 1-tap QR pairing batch (`ScopedPqBatchIdentity`). | Per-use `BiometricPrompt` `CryptoObject` on the Keystore wrapping key; seed zeroed immediately in `finally`; `ScopedPqBatchIdentity` synchronized and wiped before network I/O. For never-in-CPU PQ keys, use `webauthn-prf-v1` / `fido2-hmac`. |
| Classical PIV stanzas vs. quantum adversaries | `piv-p256` and `piv-x25519-v2` are classical ECDH; because headers are OR-composed, including a PIV stanza weakens harvest-now-decrypt-later PQ confidentiality for that item. | Omit PIV stanzas on PQ-sensitive items; use `fido2-hmac` / `webauthn-prf-v1` + `mlkem1024x25519-sha512`. |
| Software recipients | `rageterm`'s `identity.age`, OS-keyring identity, and 24-word paper phrases hold key material on disk/paper rather than in hardware. | `identity.age` is passphrase-encrypted (`argon2id-v2`) by default; `--yes` is refused on any vault with a real hardware device enrolled. |
| Android platform `String` copies | Android autofill, `commitText`, and clipboard binder IPC parcel `CharSequence` through immutable `String`s that the app cannot wipe. | `ragedroid` zeroes its own `ByteArray`/`CharArray` buffers in `finally` blocks ([`ragedroid/docs/THREAT-MODEL.md`](ragedroid/docs/THREAT-MODEL.md)). |
| Unattested PIV X25519 native-host unwraps | YubiKey X25519 PIV slots cannot sign unwrap proofs (unlike P-256 slots and FIDO2 credentials). | Browser marks them unattested; `rageterm migrate-piv` migrates items to P-256. |

## Trusted Parties & Mock-Hardware Fencing

- **Passkey relay (`https://ragewarden.decent.foundation/prf`):** Required by WebAuthn origin rules to reach a phone passkey from a desktop browser. The relay sees the single-item PRF output for that reveal, so it is part of the trusted base for phone-passkey items. It cannot replay assertions across actions or destinations: challenges bind `{action, destination, cipherId, origin, nonce}`, `verifyRelayAssertion` checks origin, `crossOrigin === false`, `rpIdHash`, `UP+UV`, and signature against the registry's `attestationPublicKey`, and `createRelayBroker` binds each single-use nonce to the tab it opened and a deadline.
- **Mock hardware:** `rageterm`'s `mock-hardware` feature fails to compile in release builds (`build.rs` + `compile_error!`). `ragedroid` folds `BuildConfig.MOCK_HARDWARE_ALLOWED = false` in release. `ragemanifest/build.mjs` strips `glue/dev-only/` and refuses `--zip` with any mock-tap flag. Mock recipients are never published to the registry.

## Reproducible Builds

- **Reproducible builds (`scripts/repro/`):**
  - `verify-rageterm.sh` — stripped release `rageterm` binary
  - `verify-ragemanifest-wasm.sh` — `pkg/ragemanifest_bg.wasm` (`opt-level=z`, `codegen-units=1`)
  - `verify-ragedroid.sh` — normalized unsigned `standard` and `fdroid` APKs

## Manual Release-Gate Checklist

Automated CI covers protocol, virtual CanoKey PIV/FIDO2, Playwright CDP virtual WebAuthn PRF, Firefox BiDi, and Android Robolectric/emulator suites ([`E2E.md`](E2E.md)). Before tagging a release, verify physically:

- [ ] `rageterm enroll-yubikey` (P-256, `--touch-policy always`), `rageterm enroll-fido2`, and live physical touch decrypt.
- [ ] `ragemanifest` real-authenticator PRF enroll, reveal, copy, and autofill on Chromium, Firefox, and Safari ([`firefox-checklist.md`](ragemanifest/tests/manual/firefox-checklist.md)).
- [ ] `ragemanifest` phone-passkey reveal through `https://ragewarden.decent.foundation/prf` (hybrid/QR) confirming tab auto-close.
- [ ] `ragedroid` NFC & USB-OTG YubiKey tap, Credential Manager passkey, `DevicePq` per-use biometric unseal, bidirectional QR pairing (`rw-pair://v1`), and `FLAG_SECURE` screenshot/recording block.
- [ ] Paper recovery: generate 24-word phrase, export 3-frame `rw-pub:` QR, wipe device, restore.
- [ ] Store signing & submissions (Play, F-Droid, CWS, AMO, App Store) and `scripts/repro/` hash verification.
