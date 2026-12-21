# Ragewarden

A Bitwarden-compatible secrets ecosystem that wraps each credential in a post-quantum, hardware-tap encryption layer (`ragewarden.org/v2`) on top of Bitwarden's master-password encryption.

If your Bitwarden master password or server database leaks, secrets remain opaque. Every individual use of a protected credential — autofill, clipboard copy, `ssh-agent` load, `exec`, or last-resort reveal — requires a deliberate physical action with the destination named before the tap.

## Components

| component | runtime | docs |
|---|---|---|
| [`core/`](core/DESIGN.md) | Shared Rust library (`ragewarden-core`) | Container v2, stanzas, QR pairing, recovery tree, Bitwarden `sync`/`kdf`/`trust`/`policy` |
| [`ragedroid/`](ragedroid/README.md) | Android (Kotlin Compose + Rust JNI) | [README](ragedroid/README.md) · [DESIGN](ragedroid/DESIGN.md) · [THREAT-MODEL](ragedroid/docs/THREAT-MODEL.md) |
| [`ragemanifest/`](ragemanifest/README.md) | Browser MV3 extension (Rust WASM + ES modules) | [README](ragemanifest/README.md) · [DESIGN](ragemanifest/DESIGN.md) · [Safari host](ragemanifest/safari-host-app/README.md) |
| [`rageterm/`](rageterm/README.md) | Native CLI & TUI (Rust) | [README](rageterm/README.md) · [DESIGN](rageterm/DESIGN.md) |
| [`design/`](design/README.md) | Read-only design tokens & fonts | [README](design/README.md) |

## Documentation Map

- **[`DESIGN.md`](DESIGN.md)** — Ecosystem architecture, non-negotiable principles (§0a–§0f), threat model & post-quantum boundaries, cipher layout, QR pairing, and key decisions.
- **[`core/DESIGN.md`](core/DESIGN.md)** — Authoritative wire specification for `ragewarden.org/v2`, all six stanza formats, `rw-pair://v1`, `rw-pub:`, and the shared Rust API.
- **[`SECURITY.md`](SECURITY.md)** — Vulnerability reporting, security scope, residual risks, reproducible builds, and manual hardware release checklist.
- **[`E2E.md`](E2E.md)** — Automated verification tiers (Vaultwarden, Playwright Chromium, Firefox BiDi, Android Robolectric/emulator/journey) and Vaultwarden test conventions.

## Quick Start (Nix DevShells)

All workspace crates and frontends build and test inside the repository's Nix devShells (bare `cargo` on Linux lacks `libpcsclite` and `libudev`):

```sh
# Rust workspace (core, ragemanifest, ragedroid-jni, rageterm)
nix develop .#rageterm -c cargo test --manifest-path projects/ragewarden/Cargo.toml --workspace

# Browser extension JS unit tests & WASM/Chromium/Firefox build
nix develop .#ragemanifest -c node --test projects/ragewarden/ragemanifest/tests/unit/*.test.mjs

# Android unit tests & debug APKs
nix develop .#android -c gradle -p projects/ragewarden/ragedroid :app:testStandardDebugUnitTest :app:testFdroidDebugUnitTest

# Offline Nix package builds
nix build .#rageterm .#ragemanifest .#ragedroid-fdroid-unsigned
```

On macOS, build with Apple's Command Line Tools (`/usr/bin/cc`) or `nix develop .#ragewarden` so `-liconv` resolves cleanly. See each frontend's `README.md` for target-specific install and E2E commands.
