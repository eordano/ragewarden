# ragewarden-core — Wire Formats & API Specification

Shared Rust library linked by `rageterm`, `ragemanifest` (WASM), and `ragedroid` (JNI). See [`../DESIGN.md`](../DESIGN.md) for the ecosystem architecture.

## 1. Public API & Feature Gates

```rust
pub fn encrypt(plaintext: &[u8], recipients: &[Recipient]) -> Result<AgeBlob, EncryptError>;
pub fn encrypt_with_prf(plaintext: &[u8], recipients: &[Recipient], prf: &[PrfEntry]) -> Result<AgeBlob, EncryptError>;
pub fn prepare_recipients(recipients: &[Recipient]) -> Result<PreparedRecipients, EncryptError>;
pub fn encrypt_prepared(plaintext: &[u8], prepared: &PreparedRecipients, prf: &[PrfEntry]) -> Result<AgeBlob, EncryptError>;
pub fn decrypt(blob: &AgeBlob, identities: &[Box<dyn Identity>]) -> Result<Plaintext, DecryptError>;

pub trait Identity: Send + Sync { ... }
pub enum Recipient { YubiKeyPiv, YubiKeyPivP256, Fido2HmacSecret, PasskeyPrf, SoftwarePassphrase }
```

- **Default features (`bitwarden`, `sync`, `history`, `registry`, `policy`):** Full Bitwarden/Vaultwarden client, KDF, Type-2 EncStrings, offline recorder, cross-device registry, canonical recipient policy, and revision history.
- **`default-features = false`:** Pure v2 container, stanzas, hybrid PQ, QR pairing, recovery key tree, TOTP, password generator, and audit log (hardware- and Bitwarden-free).
- **Synchronous core:** `encrypt`/`decrypt` are synchronous; frontends block on async hardware ceremonies (Android `runBlocking` on `Dispatchers.IO`; WASM reads header stanzas, awaits JS WebAuthn/relay/native-host, then calls `decrypt`).
- **Constant-time discipline:** Secret-key Bech32 (`bech32::encode`/`decode`), Base64, TOTP, ML-KEM-1024, X25519, AES-256-GCM, HMAC-SHA512, and `PairingPayload::verify_entry` are strictly constant-time. Fast LUT paths (`bech32::encode_public`/`decode_public`, cached `EncapsulationKey`, zero-alloc `visit_header_stanzas_bytes`) are restricted to public data (with a panic guard rejecting any HRP containing `"secret"`).

## 2. Container Format (`ragewarden.org/v2`)

Implemented in `core/src/container.rs` (zero `age` or `chacha20poly1305` crate dependencies; legacy `age-encryption.org/v1` and `AGE ENCRYPTED FILE` armor are rejected).

- **Version line:** `ragewarden.org/v2\n`
- **PEM armor:** `-----BEGIN RAGEWARDEN ENCRYPTED FILE-----` … `-----END RAGEWARDEN ENCRYPTED FILE-----`
- **File key:** 256-bit (`32` bytes) CSPRNG `FileKey` (wrapped in `Zeroizing`). Empty stanza lists are refused (`EncryptError::NoRecipients`).
- **Header MAC:** `HMAC-SHA512` keyed by `HKDF-SHA512(salt=None, ikm=file_key, info="ragewarden-v2-header")` (64-byte MAC, 86-char unpadded Base64). Verified in constant time before decrypting any payload chunk.
- **Payload STREAM AEAD:** 16-byte random `payload_nonce`, payload key `HKDF-SHA512(salt=payload_nonce, ikm=file_key, info="ragewarden-v2-payload")`, encrypted in 64 KiB `AES-256-GCM` chunks. Each 96-bit nonce encodes `(chunk_index: u64 BE, is_final: u8)` — proven injective across chunks and final flags (`C24`).

## 3. Recipient Stanza Wire Formats

All six stanza tags wrap the 32-byte `FileKey` with `AES-256-GCM` (`48`-byte ciphertext+tag, zero nonce under a fresh per-stanza key derived via `HKDF-SHA512`):

### 3a. `mlkem1024x25519-sha512` (Hybrid Post-Quantum — Software, `DevicePq`, Recovery)
- **Public key (`age1mlkem1024x255191...`):** `1,568`-byte ML-KEM-1024 encapsulation key || `32`-byte X25519 public key (all-zero X25519 rejected; ML-KEM-768 and retired `-sha256` rejected).
- **Secret key (`AGE-SECRET-KEY-MLKEM1024X25519-1...`):** 32-byte master seed expanding via HKDF-SHA512 into ML-KEM `(d, z)` and X25519 scalar.
- **Stanza:** `-> mlkem1024x25519-sha512 <eph_x25519_b64> <tag4_b64>` with body `mlkem_ct (1568 B) || wrapped_file_key (48 B)`.
- **Combiner:** `HKDF-SHA512(salt=SHA-512(mlkem_ct || eph_x25519 || mlkem_ek || recip_x25519), ikm=ss_mlkem || ss_x25519, info="mlkem1024x25519-sha512")`, `ad="mlkem1024x25519-sha512"`.

### 3b. `argon2id-v2` (Passphrase Protection)
- Used to protect local `identity.age` files (replaces retired `scrypt`).
- **Stanza:** `-> argon2id-v2 <salt16_b64> <m_kib> <t_cost> <p_cost>` (default `65536 KiB`, `t=3`, `p=4`; bounded `1024..=1048576 KiB`, `t=1..=16`, `p=1..=16`).

### 3c. `piv-p256` and `piv-x25519-v2` (YubiKey PIV)
- `-> piv-p256 <tag4_b64> <eph_p256_compressed_b64>` (33-byte SEC1 P-256, `salt = eph || recip`, `info = "piv-p256"`, `ad = ""`).
- `-> piv-x25519-v2 <eph_x25519_b64> <tag4_b64>` (32-byte X25519, `salt = eph || recip`, `info = "piv-x25519-v2"`, `ad = "piv-x25519-v2"`). Legacy PIV v1 is removed.

### 3d. `fido2-hmac` and `webauthn-prf-v1` (Symmetric Hardware PRF)
- `-> fido2-hmac <cred_id_b64url> <prf_salt32_b64> <rp_id> <wrap_salt32_b64>`
- `-> webauthn-prf-v1 <cred_id_b64> <rp_id> <prf_salt32_b64> <wrap_salt32_b64>`
- **Key derivation:** `HKDF-SHA512(salt = prf_salt || wrap_salt, ikm = prf_output, info = tag)`, `ad = tag`.
- Every write draws a fresh 32-byte `prf_salt` (`prf_requests_for`) AND a fresh non-zero 32-byte `wrap_salt` (all-zero `wrap_salt` and legacy 3-argument stanzas are rejected). One captured `prf_output` opens only that single secret.

## 4. QR Pairing (`rw-pair://v1`) & Recovery Key Tree (`rw-pub:`)

- **Device pairing (`core/src/pairing.rs`):** `rw-pair://v1?id=<pct>&fp=<64-hex>&name=<pct>` (~95 bytes, ISO/IEC 18004 Byte-mode ECC-L V5 QR). Visual SAS is `SHA-512("ragewarden:pair-sas:v1" || id || ":" || fp)` formatted as `XXXX · XXXX`. `PairingPayload::verify_entry` compares ID and canonical fingerprint in constant time.
- **24-word hardened PQ key tree (`core/src/recovery.rs`):** 24 BIP39 words derive a master seed → hardened HKDF-SHA512 children (`slot 0` = vault recovery `ragewarden-recovery-mlkem1024x25519-v2`; arbitrary named/indexed child keys via `derive_child`).
- **Offline public-key transfer (`rw-pub:`):** `encode_pubkey_frames` splits an `age1mlkem1024x255191...` public key into balanced frames (`rw-pub:<idx>/<total>:<digest8>:<chunk>`, default 3 frames for V21 QR). `PubkeyFrameAssembler` locks `(total, digest8)` on the first valid frame, rejects conflicting slots, is idempotent on duplicates, and verifies SHA-512 `digest8` + ML-KEM-1024 validity in `finish()` (`C25`).

## 5. Bitwarden Protocol, Transport, KDF, Trust & Policy

- **Transport chokepoint (`sync.rs`):** Every outbound HTTP call passes through private `send(&SecureUrl, ...)`. `is_secure_url` / `authority_host` allows only `https://` or `http://` to true loopback (`localhost`, `127.0.0.0/8`, `::1`), rejecting control chars, `\`, `@` userinfo, empty hosts, and malformed ports including bracketed IPv6 (`C15`). `ReqwestClient` blocks `https → http` redirects.
- **Registration & KDF (`bitwarden.rs`, `kdf.rs`, `sync.rs`):**
  - Account registration generates an **RSA-4096** keypair (`MIN_RSA_BITS = 4096`) required by the Bitwarden/Vaultwarden API; Ragewarden never encrypts vault secrets with RSA.
  - `check_server_kdf` enforces valid KDF discriminator (`0 = PBKDF2`, `1 = Argon2id`), parameter bounds (`PBKDF2 5_000..=2_000_000`, `Argon2id t=2..=10, m=16..=1024 MiB, p=1..=16`), explicit consent for legacy PBKDF2 `< 100_000`, and monotonic KDF pinning (`weaker_than` rejects unknown KDFs and Argon2id → PBKDF2 downgrades; `C11`–`C13`). New accounts require ≥ 600,000 PBKDF2 or Argon2id `t=3, m=64 MiB`.
- **Key trust & drop-guard (`trust.rs`, `registry.rs`):** `TrustedKeys` maintains `initialized`, `trusted`, and a monotonic `revoked` set (`C01`–`C04`). `lost_between` checks multiset descriptor differences minus revoked descriptors (`C05`).
- **Canonical recipient policy (`policy.rs`):** `merge_entries` deduplicates registry entries first-wins and applies local device overrides authoritatively (`C06`–`C07`); `select_encrypt_recipients` excludes unknown kinds, `default_encrypt = false`, malformed keys, and unreachable PRF authenticators while remaining client-invariant for all non-PRF keys (`C08`–`C10`).
- **Offline writes (`offline.rs`):** `Recorder` executes writes against the cached `/sync` copy and queues only five allowlisted cipher/folder write shapes (`C23`), replayed with optimistic `baseRevision` concurrency.
- **TOTP & generator (`totp.rs`, `generator.rs`):** Constant-time RFC 6238 TOTP (`SHA1`/`SHA256`/`SHA512`) and rejection-sampled password / BIP39 passphrase generators returning `Zeroizing` strings.
