# RageDroid — Android Design

Android-specific architecture for [Ragewarden](../DESIGN.md). See [`README.md`](README.md) for builds and [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for the full threat model and audit checklist.

## 1. Architecture & JNI Bridge

Two Gradle modules (`app/`, `baselineprofile/`) plus `jni/` (`libragedroid_jni.so`), with zero Bitwarden SDK dependency — outer Type-2, KDF, sync, trust, policy, pairing, and `ragewarden.org/v2` cryptography all come from `ragewarden-core`.

- **Hand-written JNI (`jni/src/lib.rs`, `pq_pairing_jni.rs`, `RageNative.kt`):** ~35 `extern "system"` exports with explicit `ByteArray` zeroing and `catch_unwind` panic translation (`RageNativeException`).
- **Identity callbacks:** Hardware identities implement `KotlinIdentity.tryUnwrap(...)`; Rust calls back synchronously on `Dispatchers.IO` (`runBlocking`).
- **Rayon batch re-wrap (`rewrapBatchWithSeed`):** Single-JNI parallel batch re-encryption used by 1-tap QR pairing (`pairAndSyncAll`), followed by `Semaphore(6)`-pipelined server PUTs. `ScopedPqBatchIdentity` is synchronized and wiped *before* network I/O begins.

## 2. Identities & Enrollment

| identity | Kotlin classes | stanza | notes |
|---|---|---|---|
| **Device PQ (default)** | `DevicePqIdentity`, `DevicePqEnrollment`, `ScopedPqBatchIdentity` | `mlkem1024x25519-sha512` | 32-byte PQ seed sealed with a biometric-bound `AES-256-GCM` key in Android Keystore (StrongBox preferred, TEE fallback); unsealed per use via `BiometricPrompt.CryptoObject` and zeroed immediately |
| **Passkey (Credential Manager)** | `PasskeyIdentity`, `PasskeyEnrollmentReal`, `CredentialManagerPrfTapper` | `webauthn-prf-v1` | Discoverable ES256 passkey on `ragewarden.decent.foundation` (with `attestationPublicKey` SPKI for browser relay); fresh 32-byte `prf_salt` per write (`defaultEncrypt = false` by default). Standard uses Play Services; F-Droid uses Android 14+ built-in providers |
| **YubiKey PIV (NFC / USB-C)** | `YubiKeyPivIdentity`, `YubiKitPivEnrollment`, `PivTouch`, `YubiKitTransport` | `piv-p256` (default), `piv-x25519-v2` | `yubikit-android` 3.2.1; generates `PinPolicy.ONCE, TouchPolicy.ALWAYS`; checks serial and `GET METADATA` touch policy before sending PIN; PIN stored in `CharArray` only (`SecurePinField`) and wiped after `verifyPin` |
| **FIDO2 `hmac-secret`** | `Fido2HmacIdentity` | `fido2-hmac` | Credential Manager / roaming security key `hmac-secret` assertions |
| **24-word PQ recovery** | `RecoveryEnrollment`, `HybridPqUtil` | `mlkem1024x25519-sha512` | Publishes public key only after confirming words; mnemonic never touches disk; supports 3-frame `rw-pub:` QR export/import and `importRecoveryPhrase` backfill |

Mock hardware (`MockHardware.requireEnabled`) is compile-time gated by `BuildConfig.MOCK_HARDWARE_ALLOWED = false` in release builds and never published to the registry.

## 3. Bidirectional QR Pairing & `rw-pub:` Transfer

- **Pair device (`rw-pair://v1`):** Displays or scans (ZXing) the compact pairing URI + SHA-512 `XXXX · XXXX` SAS. Accepting verifies `PairingPayload::verify_entry` in constant time, approves trust locally, unseals `DevicePq` once into `ScopedPqBatchIdentity`, re-wraps vault items in parallel via `rewrapBatchWithSeed`, wipes the batch seed, and pipelines PUTs (`Semaphore(6)`).
- **Offline public-key QR (`rw-pub:`):** Exports or scans balanced 3-frame `rw-pub:<idx>/<total>:<digest8>:<chunk>` QR sequences via `core::pairing::PubkeyFrameAssembler` without exposing any secret seed or recovery phrase.

## 4. Action-Before-Tap Delivery & Tapjacking Defenses

Every secret-bearing Activity (`MainActivity`, `AutofillAuthActivity`, `AutofillUnlockActivity`, `AutofillSaveActivity`, `ImeAuthActivity`) enforces:
- `FLAG_SECURE` (blocks screenshots, screen recording, `MediaProjection`, and Recents thumbnails).
- `filterTouchesWhenObscured = true` plus per-control `rejectObscuredTouches` (`FLAG_WINDOW_IS_OBSCURED` and `FLAG_WINDOW_IS_PARTIALLY_OBSCURED`).

Delivery surfaces:
- **Item detail (`InlineTapReveal`):** Explicit destination buttons (Autofill, Copy with 30 s auto-clear, Send to keyboard, last-resort Reveal) bound to the prompt before tapping.
- **Autofill (`RagewardenAutofillService`):** Cold datasets with empty values pointing to `AutofillAuthActivity` (supports Android 11+ inline suggestions and `SaveInfo` via `AutofillSaveActivity` / `PendingSaves` zeroed after 2 min). Public-suffix-aware `HostMatcher` prevents shared-suffix leakage. When locked, offers only `"Unlock Ragewarden to fill"`.
- **Keyboard (`RagewardenInputMethodService`):** Renders Compose inside the IME, offers nothing while locked, opens `ImeAuthActivity` for protected items, returns plaintext through single-use nonced `ImeAuthChannel`, verifies same package/field focus and unlocked state before `commitText`, zeroes buffers in `finally`, and switches back to the previous IME.

## 5. Persistence, Offline Queue & Build Distribution

- **Encrypted storage (`KeystorePrefs`):** `RecipientStore` (`ragewarden.recipients.v2`) and `SessionStore` (`ragewarden.session.v2`) encrypt values with `AES/GCM/NoPadding` under non-exportable Keystore keys and HMAC-obfuscate pref keys. `SessionStore` holds tokens + `protectedUserKey` (never plaintext user keys); locking drops user keys and decrypted vault from RAM.
- **Offline cache & queue (`VaultCache`, `OfflineQueue`):** Sealed `/sync` cache enables offline unlock and reveal; offline writes queue allowlisted requests via `core::offline::Recorder` and replay with optimistic revision checks before the next online sync.
- **Key trust & KDF pin:** `TrustedKeys` (monotonic `revoked` set) and per-`(server, email)` KDF pins persist across sign-out.
- **Distribution & profiles:** `minSdk = 31`, `targetSdk = 36`, `compileSdk = 37`, `standard` & `fdroid` flavors, reproducible builds (`scripts/repro/verify-ragedroid.sh`), and AOT baseline profiles in `baselineprofile/` ([`docs/PERFORMANCE-TESTING.md`](docs/PERFORMANCE-TESTING.md)).
