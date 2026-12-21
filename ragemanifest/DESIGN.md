# RageManifest — Browser Extension Design

Browser-specific architecture for [Ragewarden](../DESIGN.md). See [`README.md`](README.md) for layout, build flags, and tests.

## 1. Browser Targets & Permissions

| browser | background | PRF minimum | distribution |
|---|---|---|---|
| Chromium (Chrome / Edge / Brave / Arc / Vivaldi) | module service worker | 116 | Chrome Web Store package / sideload |
| Firefox | event page (`background.scripts`) | 132 | AMO-signed `.xpi` / sideload |
| Safari | non-persistent background page | 18 | macOS `Ragewarden.app` |

- Permissions: `storage`, `activeTab`, `clipboardWrite`, `alarms`, `nativeMessaging`, plus `idle` and `offscreen` on Chromium/Firefox (Safari drops both and relies on `alarms` for auto-lock).
- Zero install-time host permissions: sign-in requests only the user's server origin. Content scripts match `<all_urls>` to place the in-page autofill chip.

## 2. Identities & Fail-Closed Verification

- **WebAuthn PRF passkey (primary):** Enrols a passkey with `prf` under the extension origin, stores credential ID, salt, and SPKI public key, and publishes `PasskeyPrf`. Every decrypt evaluates the stanza's per-secret `prf_salt` and verifies the receipt in `receipt-check.js`: no `mock: true` unless `allowMock`, exact purpose challenge match, `UP+UV` flags in `authenticatorData`, own-property SPKI key lookup, and WebCrypto signature verification.
- **PQ software twin:** Enrolment also creates an `mlkem1024x25519-sha512` identity sealed under the passkey's PRF output (`Software` entry) so other clients can write to this browser asynchronously; opening it still requires the passkey tap.
- **Phone passkey relay (`prf-relay.js`):** Phone passkeys (`rpId = ragewarden.decent.foundation`) are reached via `https://ragewarden.decent.foundation/prf#<nonce>` (`relay-content.js`). `createRelayBroker` binds each single-use nonce to the exact relay origin/path, the tab it opened, and a deadline; `verifyRelayAssertion` checks origin, `crossOrigin === false`, `rpIdHash`, `UP+UV`, and signature against the registry's `attestationPublicKey`, then closes the tab immediately.
- **Native host (`native-host.js`, `native-proof.js`):** Routes `piv-p256`, `piv-x25519-v2`, and `fido2-hmac` stanzas to `rageterm native-host` (via `SafariWebExtensionHandler.swift` on Safari) and verifies signed touch proofs against published `attestationPublicKey`s.
- **24-word PQ recovery & key tree:** Generates/imports 24-word hardened `mlkem1024x25519-sha512` keys, displays animated 3-frame `rw-pub:` SVGs (pre-rendered & cached by zero-dep `glue/qr.js`), and exposes a **Derive key** drawer for child keys.

## 3. Core Flows & Guards

- **Origin-pinned autofill (`origin-match.js`):** Restricts matches to `http:`/`https:`, never fills explicit `https://` credentials into `http:`, blocks subdomain matching on single-label hosts, IP literals, and multi-tenant shared suffixes (`s3.amazonaws.com`, `github.io`, `supabase.co`, etc.), and enforces exact port on loopback hosts when saved. In-page autofill always opens the dedicated `tap.html` window naming item, action, frame host, and embedder.
- **Monotonic KDF pin (`kdf-pin.js`):** Persists per-`(origin, email)` KDF pins across sign-out, rejects unknown KDF discriminators outside `{0, 1}`, and refuses downgrades (including Argon2id → PBKDF2).
- **QR pairing & batched re-wrap (`pairing.js`, `src/batch_rewrap.rs`):** Bidirectional `rw-pair://v1` QR sheet with SHA-512 SAS. `bulkProtect` and `pairAndSync` call `wasm_batch_rewrap`: one `/sync`, 6-way pipelined PUTs, and one batched v2 history write, enforcing `NeedsPrf` refusal, optimistic revision conflict skip, multi-field overwrite refusal, and `trust::lost_between` drop-guard.
- **Local lock & offline queue (`storage.js`, `offline.js`):** Session envelope and IndexedDB `/sync` cache are sealed under a random data key wrapped with PBKDF2-SHA256 (600k) of the master password; data key lives in `storage.session` and is wiped on lock, 15 min idle, or OS screen lock. Offline writes queue sealed requests replayed under a Web Lock before the next online `/sync`.
- **Onboarding in a tab:** Sign-in and enrollment always hand off from the toolbar popup to a dedicated tab (reusing an open one) so WebAuthn sheets and permission prompts never dismiss half-done onboarding.
