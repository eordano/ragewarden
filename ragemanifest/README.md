# RageManifest — Browser Extension

Cross-browser MV3 extension (Chromium, Firefox, Safari) for [Ragewarden](../DESIGN.md). See [`DESIGN.md`](DESIGN.md) for security model, identities, and browser-specific flows.

## Layout

- `src/` — Rust crate compiled to WASM: `src/wasm/` bindings, plus host-tested decision modules (`batch_rewrap.rs`, `decide.rs`, `snapshot.rs`, `reveal.rs`, `prf_identity.rs`, `recipient_select.rs`).
- `ext/popup/` — ES-module popup (`app.js`, `ui.js`, `popup.css`, 25 drawn SVG icons) using tokens/fonts copied from [`../design/`](../design/README.md).
- `ext/glue/` — JS bridge to WASM: `vault.js`, `storage.js`, `unlock.js`, `hardware-tap.js`, `passkey.js`, `assertion.js`, `receipt-check.js`, `prf-relay.js`, `native-host.js`, `native-proof.js`, `pairing.js`, `qr.js`, `kdf-pin.js`, `origin-match.js`, `offline.js`, `onboarding.js`, `clipboard.js`, `audit.js`.
- `ext/background.js`, `ext/content.js`, `ext/tap.{html,js}`, `ext/relay-content.js` — worker/event page, in-page autofill chip, dedicated tap consent window, and passkey relay bridge.
- `safari-host-app/` — macOS Swift host app ([`safari-host-app/README.md`](safari-host-app/README.md)).

## Build

Enter `nix develop .#ragemanifest` (or build offline via `nix build .#ragemanifest`):

```sh
wasm-pack build --target web .          # -> pkg/ (wasm-bindgen 0.2.130, opt-level=z)
node build.mjs chromium                 # -> dist/chromium/ (also firefox, safari)
node build.mjs chromium --zip           # release zip (refused with any test/mock flag)
```

`build.mjs` copies popup, glue, WASM, and manifests into `dist/<browser>/` and verifies release invariants (no mock backend, no test hooks, no install-time host permissions, no `design/` prototype code). Flags: `--with-wasm`, `--watch`, `--test-hooks`, `--allow-mock-tap` (requires `RAGEWARDEN_UNSAFE_MOCK_TAP=1`), `--force-mock-tap`, `--vm`, and `RAGEWARDEN_EXT_VERSION=x.y.z`.

## Install

- **Chromium:** `chrome://extensions` → Developer mode → Load unpacked → `dist/chromium`.
- **Firefox:** `about:debugging#/runtime/this-firefox` → Load Temporary Add-on → `dist/firefox/manifest.json` (or AMO-signed `.xpi`).
- **Safari:** On macOS, `node build.mjs safari && safari-host-app/build.sh`, then open `Ragewarden.app`.

Sign-in requests permission for your Vaultwarden server origin only. Hardware PIV/FIDO2 keys connect through `rageterm install-native-host --browser chromium|firefox` (Safari bundles/relays `rageterm` inside `Ragewarden.app`).

## Tests

| command | coverage |
|---|---|
| `nix develop .#rageterm -c cargo test --manifest-path projects/ragewarden/Cargo.toml -p ragemanifest` | Rust snapshot, reveal, decide, PRF, and `batch_rewrap` tests |
| `node --test projects/ragewarden/ragemanifest/tests/unit/*.test.mjs` | JS glue unit tests (KDF pin monotonicity, origin matching, QR encoder, lock, receipts, relay, native proofs, audit) |
| `node projects/ragewarden/ragemanifest/tests/smoke-firefox.mjs --static-only` | Firefox manifest & `web-ext lint` |
| `node projects/ragewarden/ragemanifest/tests/firefox-bidi.mjs` | Real headless Firefox over WebDriver BiDi |
| Playwright Chromium E2E (see [`../E2E.md`](../E2E.md#tier-2----the-browser-extension)) | Full extension + CDP virtual WebAuthn PRF + real `rageterm` + Vaultwarden ([`CROSS-CLIENT-ACTIONS.md`](tests/playwright/tests/CROSS-CLIENT-ACTIONS.md)) |

Manual real-authenticator sign-off: [`tests/manual/firefox-checklist.md`](tests/manual/firefox-checklist.md).
