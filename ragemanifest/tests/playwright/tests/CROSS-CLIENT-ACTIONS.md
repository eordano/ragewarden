# Cross-Client Action Surface & E2E Invariants

Actions exercised across clients by the Tier-2 Playwright suite (`cross-client-fuzz.spec.ts` and sibling specs).

## Actions

| action | `rageterm` | `ragemanifest` | `ragedroid` |
|---|---|---|---|
| register, login, logout | ✓ CLI (RSA-4096, KDF pin) | ✓ onboarding tab | ✓ onboarding |
| sync | ✓ `sync` | implicit (`vault.fetch`) | implicit |
| create / edit typed items | ✓ `set --type --protect --field` | ✓ Edit screen (`saveItem`) | ✓ per-field Protect |
| rotate / batch re-wrap | ✓ `reencrypt` / `restrict` | ✓ `rotateCipher` / `wasm_batch_rewrap` | ✓ Rayon `rewrapBatchWithSeed` |
| QR device pairing | ✓ `pair show` / `pair accept` | ✓ Pair device sheet (`rw-pair://v1`) | ✓ ZXing QR pairing + 1-tap sync |
| delete, folders, audit | ✓ `delete`, `folders`, `mv`, `audit` | ✓ Delete, Folders, Audit | ✓ Delete, Move, Audit |
| copy, reveal, autofill, TOTP | ✓ `copy`, `reveal`, `fill`, `totp`, `get`, `exec`, `agent add` | ✓ Copy (30 s), Reveal (10 s), chip → `tap.html`, TOTP | ✓ Copy (30 s), Reveal, Autofill + IME, TOTP |
| key trust & revocation | ✓ `recipients list/pending/approve/reject/remove` | ✓ Recipients & pending approval | ✓ Keys & `KeyApprovalScreen` |
| 24-word PQ recovery & `rw-pub:` | ✓ `enroll-recovery`, `recover`, `recovery export-pub/derive` | ✓ Paper backup, 3-frame `rw-pub:` QR, Derive drawer | ✓ Paper backup, 3-frame `rw-pub:` import/export |

## Identities & Stanzas (`ragewarden.org/v2`)

| identity | stanza tag | enrolled by | opened by |
|---|---|---|---|
| Software / `DevicePq` / Recovery (hybrid PQ) | `mlkem1024x25519-sha512` | term, droid (`DevicePq`), manifest (PRF-wrapped twin), all (recovery) | holder of secret / Keystore-unsealed `DevicePq` / 24-word phrase |
| YubiKey PIV | `piv-p256`, `piv-x25519-v2` | term, droid | term, droid, manifest (native host) |
| FIDO2 `hmac-secret` | `fido2-hmac` | term, droid | term, droid, manifest (native host) |
| WebAuthn PRF passkey | `webauthn-prf-v1` | manifest, droid | manifest (own + phone via relay), droid |
| Passphrase-protected local key | `argon2id-v2` | term (`identity.age`) | term with passphrase |

## Invariants Checked (`I1`–`I14`)

- **I1–I4:** Cross-client round-trip decrypt, list parity, server Type-2 opacity, and registry coherence across clients.
- **I5–I8:** Multi-recipient redundancy, rotation to current set, idempotent enrolment, and removal/revocation stopping future wraps.
- **I9–I12 (§0a–§0d):** Action/item/destination shown before tap, strict tap per use, no plaintext left after reveal/clear, opaque server storage.
- **I13:** 24-word PQ recovery phrase enrolled on one client opens items on another.
- **I14:** Phone passkey (`ragewarden.decent.foundation`) opens phone-wrapped items in the browser through the relay with verified assertion, single-use nonce, and tab binding.
