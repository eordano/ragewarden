# RageDroid Threat Model

Scope: Android client (`ragedroid/app`), Rust core (`core/`), and JNI bridge (`ragedroid/jni/`) talking to a Bitwarden / Vaultwarden server.

## 1. Zero-Knowledge Layers

Two independent authenticated layers protect every Ragewarden secret:
1. **Outer Bitwarden Type-2 `EncString`:** `AES-256-CBC` + `HMAC-SHA256` under the user's symmetric key (derived from the master password via PBKDF2-SHA256 or Argon2id).
2. **Inner `ragewarden.org/v2` container:** 256-bit `FileKey`, `HMAC-SHA512` header MAC, and 64 KiB STREAM `AES-256-GCM` payload wrapped to one or more recipients (`mlkem1024x25519-sha512`, `webauthn-prf-v1`, `fido2-hmac`, `piv-p256`, `piv-x25519-v2`).

A compromised server can observe account email, KDF params, cipher counts, folder mapping, and `revisionDate`, or mount rollback/DoS attacks (mitigated by optimistic `lastKnownRevisionDate` concurrency, monotonic KDF pins, and local monotonic `TrustedKeys::revoked`). It cannot read protected plaintext, forge stanzas, or resurrect revoked keys.

## 2. Trust Boundaries per Recipient Kind

- **`DevicePq` (`mlkem1024x25519-sha512`, Keystore-sealed):** A 32-byte PQ master seed is sealed at rest with a non-exportable `AES-256-GCM` key in Android Keystore (StrongBox preferred, TEE fallback) configured with `setUserAuthenticationRequired(true)` and validity `0` (per-use `BiometricPrompt.CryptoObject` on API 31+, invalidated on biometric re-enrolment). The seed enters CPU RAM only during decapsulation (or inside synchronized `ScopedPqBatchIdentity` during a 1-tap QR pairing batch, wiped *before* network I/O) and is immediately zeroed.
- **Passkey / FIDO2 (`webauthn-prf-v1`, `fido2-hmac`):** Symmetric 256-bit `HMAC-SHA256` secret confined inside the authenticator TEE / YubiKey; master secret never enters CPU RAM. Every write uses a fresh 32-byte `prf_salt` + non-zero 32-byte `wrap_salt`, so one captured PRF output opens only that single secret. Post-quantum resistant (~128-bit Grover security).
- **YubiKey PIV (`piv-p256`, `piv-x25519-v2`):** Private key never leaves the YubiKey (`PinPolicy.ONCE, TouchPolicy.ALWAYS`). Serial and `GET METADATA` touch policy are verified before sending the PIN (`CharArray` only, wiped after `verifyPin`). Classical ECDH — omit from items requiring harvest-now-decrypt-later PQ confidentiality.
- **24-word PQ recovery (`mlkem1024x25519-sha512`):** Only the armored public key is stored on device; the 24-word phrase never touches disk and is skipped during routine reveals so paper keys never weaken hardware-tap UX.

## 3. Attacker Capability Matrix

Answers *"can the attacker decrypt a cipher whose ONLY recipient is this kind?"*

| capability | Recovery | `DevicePq` | YubiKey PIV | FIDO2 / Passkey |
|---|---|---|---|---|
| 1. Network observer / compromised server | No | No | No | No |
| 2. Harvest ciphertext now, quantum computer later | **No** (ML-KEM-1024) | **No** (ML-KEM-1024) | **Yes** (classical ECDH) | **No** (symmetric 256-bit PRF) |
| 3. Lost phone, locked | No | No | No | No |
| 4. Lost phone, unlocked vault | No | No* (per-use biometric) | No | No* (platform UV) |
| 5. Malicious app on same device | No | No | No | No |
| 6. Stolen hardware token (no PIN) | n/a | n/a | No (3-strike PIN block) | No (UV required) |
| 7. Rooted phone (idle / at rest) | No | No (Keystore AES-GCM) | No | No |
| 8. Rooted phone (live memory dump *at instant of tap*) | n/a | **Yes** (seed in RAM during decapsulation) | No (key stays on token) | No (master secret stays in authenticator; only 1 item's PRF exposed) |

\* If the attacker also knows the device PIN/passcode, `AUTH_DEVICE_CREDENTIAL` satisfies the OS prompt.

## 4. On-Device Confidentiality & Local Storage

- **`KeystorePrefs` (`RecipientStore`, `SessionStore`):** Plain `MODE_PRIVATE` prefs with per-value `AES-256-GCM` under non-exportable StrongBox/TEE keys and HMAC-SHA256 obfuscated key names (`allowBackup="false"`, excluded from cloud backup/device transfer). Unreadable stores raise `StoreUnreadableException` instead of silently resetting to empty.
- **Never stored in `RecipientStore`:** Mnemonic, PQ secret seed (stored only as Keystore AES-GCM ciphertext in `DevicePq`), PRF outputs, master password, plaintext user keys, or PIV PINs.
- **App lock (`LockState`):** Fail-closed on process start (`lockOnLaunch` default true), 5-minute idle timeout, and screen-off. Locking drops user keys and the decrypted snapshot from memory; `RageApp`, `RagewardenInputMethodService`, `RagewardenAutofillService`, `AutofillAuthActivity`, and `AutofillSaveActivity` all re-check `LockState` before and after async work.
- **Screen capture & tapjacking:** All five secret-bearing Activities set `FLAG_SECURE`, `filterTouchesWhenObscured = true`, and per-control `rejectObscuredTouches`.
- **Plaintext lifetime:** Delivered as `CharBuffer` views over zeroed `CharArray`/`ByteArray` buffers in `finally`. Residual Android platform limit: binder IPC (`AutofillValue`, `commitText`, `ClipData`) and Compose `Text` allocate transient immutable `String` copies reclaimed by GC.

## 5. Multi-Recipient Fail-Closed Rules

- `encryptForActiveRecipients` throws `NoRecipientsConfiguredException` if no active recipient is configured, and `PrfTapperNotConfiguredException` if a PRF recipient has no tapper.
- Re-wraps check `core::trust::lost_between` so unrevoked recipients are never dropped silently.
- Weakest-stanza rule: any single stanza unwraps `FileKey`, so PQ-sensitive items must exclude classical PIV stanzas.

## 6. Out-of-Scope Threats

Elevated system-wide keyloggers/screen-recorders, hardware side-channels inside StrongBox/TEE/YubiKey silicon, compromised OS/Rust PRNG (`SecureRandom`/`OsRng`), malicious authenticator firmware, and loss of all recipients including the 24-word recovery phrase.

## 7. Auditor File Map

Review outside-in:
1. **Encryption & pairing chokepoint:** `data/BitwardenVaultRepository.kt` (`encryptForActiveRecipients`, `pairAndSyncAll`) and `data/RecipientStore.kt`.
2. **Identities:** `identities/DevicePqIdentity.kt` (`ScopedPqBatchIdentity`), `identities/DevicePqEnrollment.kt`, `identities/YubiKeyPivIdentity.kt`, `identities/PivTouch.kt`, `identities/PasskeyIdentity.kt`, `identities/Fido2HmacIdentity.kt`, `identities/RecoveryEnrollment.kt`.
3. **JNI boundary:** `ragedroid/jni/src/lib.rs`, `pq_pairing_jni.rs`, `trust_jni.rs`, `lock_jni.rs`, `offline_jni.rs`.
4. **Core crypto & policy:** `core/src/container.rs`, `hybrid_pq.rs`, `stanza_format.rs`, `pairing.rs`, `recovery.rs`, `trust.rs`, `policy.rs`, `sync.rs`.
5. **Lock & UI surfaces:** `data/LockState.kt`, `data/SessionStore.kt`, `data/KeystorePrefs.kt`, `ui/SecureWindow.kt`, `ui/components/SecurePinField.kt`, `autofill/`, `ime/`.
