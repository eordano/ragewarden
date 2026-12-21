# Ragewarden — Ecosystem Design

Ragewarden layers a post-quantum, multi-recipient encrypted container (`ragewarden.org/v2`) inside standard Bitwarden / Vaultwarden ciphers. Three frontends ([`ragedroid`](ragedroid/DESIGN.md), [`ragemanifest`](ragemanifest/DESIGN.md), [`rageterm`](rageterm/DESIGN.md)) share one Rust library ([`core/`](core/DESIGN.md)) so cryptography, sync, key trust, recipient selection, and revision history have a single audit surface.

---

## 0. Non-Negotiable Principles

Every frontend honors all six invariants below.

### 0a. Action chosen before tap; tap consents to that action
There is no "decrypt first, decide later" state. The user selects a concrete delivery action (autofill into `github.com`, copy to clipboard, `ssh-agent` load, `exec`, or last-resort reveal), sees the item and destination in the prompt, and taps to authorize that single delivery. WebAuthn/native-host challenges hash `{action, destination, cipherId, origin, nonce}` so a tap receipt cannot be replayed across actions or destinations.

### 0b. Strict tap per use
Decrypted plaintext is never cached between uses. Repeated autofill or reveal of the same secret requires a repeated hardware tap / biometric prompt. (Only the outer Bitwarden vault session cache persists while unlocked.)

### 0c. Shortest plaintext lifetime
Plaintext is decrypted, delivered, and zeroized immediately:
- `ragewarden-core` wraps file keys, plaintext, and user keys in `zeroize::Zeroizing`.
- `rageterm` installs a zeroizing global allocator (`zalloc.rs`) and clears clipboard values after 30 s via a detached helper child.
- `ragemanifest` hides reveals after 10 s and clears the clipboard after 30 s via a worker alarm.
- `ragedroid` passes `CharBuffer` views zeroed in `finally` blocks, sets `FLAG_SECURE` on all secret-bearing Activities, and clears the clipboard after 30 s.

### 0d. Server opacity
Even under full Bitwarden / Vaultwarden compromise, the server holds only double-encrypted blobs: outer Bitwarden Type-2 `EncString` (AES-256-CBC + HMAC-SHA256 under the user's symmetric key) wrapping an inner `ragewarden.org/v2` container (64 KiB STREAM AES-256-GCM + HMAC-SHA512 header MAC). Compromising the server alone — or phishing the master password alone — yields no protected secret.

### 0e. Strictly greenfield v2 cryptography
All clients read and write only `ragewarden.org/v2` (`-----BEGIN RAGEWARDEN ENCRYPTED FILE-----`) with 256-bit `FileKey`, SHA-512 / HKDF-SHA512 / HMAC-SHA512, and AES-256-GCM. Legacy `age-encryption.org/v1` (128-bit `FileKey`, ChaCha20-Poly1305, `scrypt`, standalone classical `X25519` keys, `ragedroid-keystore` StrongBox P-256, PIV v1, and 3-argument PRF stanzas) is removed. Every PRF stanza carries a fresh per-secret 32-byte `prf_salt` plus a non-zero 32-byte CSPRNG `wrap_salt`.

### 0f. Per-device key trust & monotonic revocation
Because the cross-device recipient registry (`__ragedroid_recipients_v1__`) is a vault item, anyone holding the master password or server can inject an entry. Therefore (`core::trust`):
- Each device stores its own local `TrustedKeys` (`trusted` + monotonic `revoked` fingerprint sets, persisted across sign-out). Fingerprints hash key material only — renaming a label does not invalidate trust, while swapping key material under a familiar ID marks the key **pending**.
- First sight of an account trusts listed keys (TOFU); own keys are trusted; any later key stays **pending** (never encrypted to) until approved on that device.
- Revoking a key records a revocation in `WireDocument::revoked` and permanently inserts its fingerprint into local `TrustedKeys::revoked`. Replaying a stale pre-revocation registry can never resurrect a revoked key as trusted or pending, and `WireDocument::publish` refuses to re-publish revoked keys.
- Re-wraps run `trust::lost_between` to refuse silently dropping any unrevoked recipient, and all writes use optimistic revision concurrency (`lastKnownRevisionDate`). Two registry ciphers in one vault are an error, never a guess.

---

## 1. Threat Model & Post-Quantum Boundaries

| threat | vanilla Bitwarden | Ragewarden |
|---|---|---|
| Server database dump | Safe (outer Type-2) | Safe (outer Type-2 + inner v2 container) |
| Master password phished / reused | All secrets exposed | Protected secrets stay opaque; attacker-added registry keys stay pending per device (§0f) |
| Harvest-now, decrypt-later (quantum) | Master-key / RSA risk | Safe when every stanza on the item is PQ (`mlkem1024x25519-sha512`, `webauthn-prf-v1`, `fido2-hmac`, or `argon2id-v2`) |
| Compromised page / autofill phishing | Risk of silent fill | Explicit tap prompt names destination origin & frame embedder; origin-matcher blocks IP/shared-suffix/localhost-port confusion |
| Stolen unlocked phone / desktop | Full access | Hardware tap / per-use biometric required per secret |

### Post-quantum vs. hardware-confined trade-off
- **Never-in-CPU hardware + PQ:** `fido2-hmac` (YubiKey) and `webauthn-prf-v1` (passkeys) use hardware-confined symmetric 256-bit `HMAC-SHA256` -> `HKDF-SHA512` -> `AES-256-GCM` (~128-bit PQ security against Grover; master secret never enters CPU RAM). Trade-off: requires physical presence at encrypt time.
- **Asynchronous cross-device PQ:** `mlkem1024x25519-sha512` (hybrid ML-KEM-1024 + X25519 with transcript-binding SHA-512 combiner) allows any device to encrypt asynchronously using only public keys. Because consumer secure elements do not yet implement ML-KEM in silicon, Android `DevicePq` seals the 32-byte PQ seed under a biometric-bound `AES-256-GCM` key in Android Keystore, unsealing into CPU RAM only during decapsulation and immediately wiping it.
- **Weakest-stanza rule:** Because a container header is an OR over stanzas (any one stanza unwraps `FileKey`), adding classical `piv-p256` or `piv-x25519-v2` stanzas alongside PQ stanzas exposes `FileKey` to a future quantum attacker who harvests ciphertext. Omit PIV stanzas on items requiring harvest-now-decrypt-later PQ confidentiality.
- **RSA-4096 registration:** Account signup uploads an RSA-4096 keypair solely because the Bitwarden / Vaultwarden registration API requires `keys.{publicKey,encryptedPrivateKey}`. Ragewarden never encrypts or decrypts vault secrets with RSA (`core::type2` rejects Bitwarden RSA EncStrings).

---

## 2. Cipher Storage Layout

Every Ragewarden-protected Bitwarden cipher stays compatible with stock Bitwarden / Vaultwarden servers:

- **`rage:v1`** (custom `HIDDEN` field): ASCII-armored `ragewarden.org/v2` blob.
- **`rage:fields`** (custom field, optional): comma-separated protected field names when protecting multiple fields (e.g., card number + CVV, SSH private key + passphrase). Absent for single-primary-field items.
- **Outer Type-2 fields:** Protected fields are blanked in the outer Type-2 layer (except SSH keys, which carry benign marker text because Vaultwarden drops SSH blocks with missing fields). Unprotected metadata (name, username, URIs, folder) stays readable for search and origin-matched autofill.
- **Notes marker:** Items without notes receive `"⛓ Protected with Ragewarden"` so non-Ragewarden clients display an informative hint.
- **Internal meta ciphers:** `__ragedroid_recipients_v1__` (cross-device recipient registry) and `__ragewarden_history_v2__` (revision history) are hidden from normal item lists.

---

## 3. Identities, QR Pairing & Recovery Key Tree

| client | identities |
|---|---|
| **`ragedroid`** | `DevicePq` (Keystore AES-256-GCM-sealed `mlkem1024x25519-sha512`), `PasskeyIdentity` (Credential Manager `webauthn-prf-v1`), `YubiKeyPivIdentity` (`piv-p256` / `piv-x25519-v2` over NFC/USB), `Fido2HmacIdentity` (`fido2-hmac`), 24-word PQ recovery import |
| **`ragemanifest`** | WebAuthn PRF passkeys (`webauthn-prf-v1`, browser-local + phone passkeys via `https://ragewarden.decent.foundation/prf` relay), PRF-wrapped `mlkem1024x25519-sha512` software twin, PIV & FIDO2 via `rageterm` native host, 24-word PQ recovery |
| **`rageterm`** | `PivIdentity` (PC/SC), `Fido2Identity` (CTAP2 `hmac-secret`), passphrase-encrypted `mlkem1024x25519-sha512` (`identity.age`) & OS-keyring PQ identity, 24-word PQ recovery & child key derivation |

- **Bidirectional QR pairing (`rw-pair://v1`):** Any client displays a compact ~95-byte QR URI carrying `entry_id`, 64-hex SHA-256 `fingerprint`, and `device_name`, plus a deterministic SHA-512 visual SAS (`XXXX · XXXX`). Scanning on an existing device verifies the registry entry in constant time, approves trust, and runs a 1-tap pipelined batch re-wrap (`wasm_batch_rewrap`, Rayon `rewrapBatchWithSeed`, or streaming `rageterm pair accept`).
- **24-word hardened PQ key tree & `rw-pub:` QR:** A 24-word BIP39 phrase derives a hardened HKDF-SHA512 hierarchy of independent `mlkem1024x25519-sha512` keys (slot 0 = vault recovery; slots 1..N = derived child keys via `rageterm recovery derive` / extension Derive drawer). Public keys export offline without exposing seed/words as balanced 3-frame `rw-pub:<idx>/<total>:<digest8>:<chunk>` QR codes.

---

## 4. Architecture & Shared Decisions

| topic | decision |
|---|---|
| Workspace | Single Cargo workspace (`core`, `ragedroid/jni`, `ragemanifest`, `rageterm`); thin frontends share `ragewarden-core`. No official Bitwarden SDK dependency. |
| Container & crypto | Native `ragewarden.org/v2` in `core/src/container.rs` + `hybrid_pq.rs` (zero `age`/`chacha20poly1305` crates). Strict constant-time secret operations; fast LUTs strictly restricted to public data. |
| Canonical recipient policy | `core::policy::select_for_encrypt` is the single selection rule across all clients (`LocalAuthenticators` is the only sanctioned per-client difference). |
| Out of scope | Replacing Vaultwarden/Bitwarden servers, Bitwarden Sends, organization/family sharing, and a native iOS app (iOS Safari uses `ragemanifest` Safari extension). |

## 5. Distribution

| product | channels |
|---|---|
| `ragedroid` | Google Play (`ragewarden.ragedroid`), F-Droid (`ragewarden.ragedroid.fdroid`), reproducible APK |
| `ragemanifest` | Chrome Web Store, Firefox Add-ons (AMO), macOS Safari host app (`Ragewarden.app`) |
| `rageterm` | Nix flake package (`.#rageterm`), GitHub release binaries (Linux x86_64/aarch64, macOS, Windows x86_64) |
