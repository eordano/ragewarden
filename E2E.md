# End-to-End Verification Harness

Three automated tiers cover the ecosystem without manual testing. Physical-hardware sign-offs live in [`SECURITY.md`](SECURITY.md#manual-release-gate-checklist).

## Tier 1 — Rust Workspace & Live Vaultwarden

Files: `rageterm/tests/e2e_vaultwarden.rs`, `rageterm/tests/e2e_protocol.rs`, `rageterm/tests/support/`.

- `e2e_vaultwarden.rs` — RSA-4096 registration, login, `ragewarden.org/v2` encrypt/decrypt, batch `pair accept` & `reencrypt --all`, cross-frontend `ragemanifest::snapshot`, and `ragedroid-jni` wire interop.
- `e2e_protocol.rs` — KDF upgrades (PBKDF2 100k → 600k → Argon2id), downgrade pin refusal, token refresh, field-preserving typed-item CRUD, folders, history v2, wrong-key detection.

```sh
# Full workspace unit + integration suite (non-TTY so interactive scrollback guards pass)
nix develop .#rageterm -c cargo test --manifest-path projects/ragewarden/Cargo.toml --workspace | cat

# Live Vaultwarden E2E against a pre-running server (or RAGEWARDEN_VAULTWARDEN_BIN / RAGEWARDEN_E2E=1)
VAULTWARDEN_URL=http://127.0.0.1:8222 \
  nix develop .#rageterm -c cargo test --manifest-path projects/ragewarden/Cargo.toml -p rageterm --test e2e_vaultwarden --test e2e_protocol -- --test-threads=1
```

NixOS checks (`ragewarden-e2e`, `ragewarden-canokey`, `ragewarden-canokey-touch`) additionally exercise `rageterm` under Xvfb + Secret Service and against a virtual CanoKey with touch sensor.

## Tier 2 — Browser Extension (`ragemanifest`)

- **Host Rust & JS unit tests:**
  ```sh
  nix develop .#rageterm -c cargo test --manifest-path projects/ragewarden/Cargo.toml -p ragemanifest
  node --test projects/ragewarden/ragemanifest/tests/unit/*.test.mjs
  ```
- **Playwright Chromium E2E** (`ragemanifest/tests/playwright/`, Playwright 1.64.1): loads the unpacked `--test-hooks` Chromium build with a CDP virtual WebAuthn PRF authenticator, real `rageterm`, and Vaultwarden. Specs and invariants are catalogued in [`CROSS-CLIENT-ACTIONS.md`](ragemanifest/tests/playwright/tests/CROSS-CLIENT-ACTIONS.md).
  ```sh
  # Build fresh extension & rageterm offline, stage WASM, then run Playwright
  nix build --no-link --print-out-paths .#rageterm .#ragemanifest
  cp --no-preserve=mode,timestamps <ragemanifest-out>/share/ragemanifest/chromium/wasm/* projects/ragewarden/ragemanifest/pkg/
  RAGETERM_BIN=<rageterm-out>/bin/rageterm \
  BROWSER_PATH=/run/current-system/sw/bin/chromium \
  VAULTWARDEN_URL=http://127.0.0.1:8222 \
  setsid -w nix develop .#ragemanifest -c \
    projects/ragewarden/ragemanifest/tests/playwright/node_modules/.bin/playwright test \
    --config projects/ragewarden/ragemanifest/tests/playwright/playwright.config.ts
  ```
  *(Run under `setsid -w` when invoked from a PTY so `rageterm delete --yes` exercises its no-controlling-terminal refusal path.)*
- **Firefox:** `node tests/smoke-firefox.mjs --static-only` and `tests/firefox-bidi.mjs` (WebDriver BiDi). Real-authenticator PRF on Firefox/Safari is verified manually via [`firefox-checklist.md`](ragemanifest/tests/manual/firefox-checklist.md).

## Tier 3 — Android (`ragedroid`)

- **JVM / Robolectric / Roborazzi & JNI tests:**
  ```sh
  nix develop .#rageterm -c cargo test --manifest-path projects/ragewarden/Cargo.toml -p ragedroid-jni
  nix develop .#android -c gradle -p projects/ragewarden/ragedroid :app:testStandardDebugUnitTest :app:testFdroidDebugUnitTest
  ```
- **Emulator instrumented & cross-client journey tests** (`ragedroid/app/src/androidTest/`):
  - `RageNativeShapeTest`, `RecipientStoreInstrumentedTest` — run on Pixel 6 API 34 Gradle Managed Device in CI (`e2e-android`).
  - `JourneyTest`, `DeliveryFlowsTest`, `KeyTrustJourneyTest`, `RegistryPushInstrumentedTest` — driven by `tests/journey/run.sh` (starts throwaway Vaultwarden, runs `adb reverse`, executes phone + browser `android-recovery.spec.ts`; add `JOURNEY_BENCH=1` for macrobenchmarks & baseline profile generation).
  - `tests/journey/two-device.sh` — runs phone (`TwoDeviceTest`) and browser (`two-device.spec.ts`) concurrently against one Vaultwarden via event handoffs.
  - Because `MainActivity` enforces `FLAG_SECURE`, screenshots are blank by design; journey tests capture the Compose semantics tree instead.

## Vaultwarden Test-Harness Conventions

Every test harness launching Vaultwarden (native binary, Docker, or podman) **must** disable rate limits (test-only — never in production) so rapid multi-user test suites do not flake:

```sh
SIGNUPS_ALLOWED=true
WEB_VAULT_ENABLED=false
LOGIN_RATELIMIT_MAX_BURST=1000
LOGIN_RATELIMIT_SECONDS=1
ADMIN_RATELIMIT_MAX_BURST=1000
ADMIN_RATELIMIT_SECONDS=1
```
