# rageterm — Terminal Client

Native CLI and `--tui` client for [Ragewarden](../DESIGN.md). See [`DESIGN.md`](DESIGN.md) for architecture, consent gate, and native-messaging internals.

## Build & Test

```sh
nix develop .#rageterm -c cargo build --manifest-path projects/ragewarden/Cargo.toml --release -p rageterm
nix develop .#rageterm -c cargo test --manifest-path projects/ragewarden/Cargo.toml -p rageterm | cat
nix build .#rageterm
```

`tests/clipboard.rs` and `tests/keyring.rs` require a display and Secret Service and are exercised by the NixOS `ragewarden-e2e` check (`-- --include-ignored`). Virtual hardware tests run in `ragewarden-canokey` and `ragewarden-canokey-touch`.

## Storage (`~/.config/ragewarden/`, mode `0700` / files `0600`)

Override with `RAGEWARDEN_CONFIG_DIR` (Windows uses owner-only ACLs):

| file | contents |
|---|---|
| `identity.age` | Local `mlkem1024x25519-sha512` software identity, `argon2id-v2` passphrase-encrypted by default (`--plaintext` keeps it bare; `protect-identity` encrypts later) |
| `identity.pub` | Public `age1mlkem1024x255191...` key |
| `identities.json` | Enrolled PIV, FIDO2, OS-keyring, and recovery entries |
| `session.json` | OAuth tokens + user-key halves (encrypted to `identity.age` when passphrase-protected; auto-refreshes on 401) |
| `kdf-pins.json` / `trusted-keys.json` | Per-account KDF pin and local `TrustedKeys` (`trusted` + monotonic `revoked` fingerprints; both kept across `logout`) |
| `vault.json` / `store.json` | Cached server-encrypted `/sync` snapshot and offline-created items |
| `audit.jsonl` | Delivery & mutation audit trail (`rageterm audit`) |
| `recovery.age` | Only created by `recover --save` |

## Command Reference

Every delivery command names where plaintext goes — there is no generic `decrypt`:

| command | action |
|---|---|
| `register [--kdf argon2id]`, `login [--allow-weak-kdf]`, `logout`, `sync` | Account & vault lifecycle (`--password-stdin` supported; legacy PBKDF2 `< 100k` requires consent and upgrades automatically) |
| `set <name> [--type login\|card\|identity\|ssh-key] [--protect F,...] [--with K=V...] [--field F] [--folder F] [--offline] [--generate]` | Create or edit protected items while preserving server fields |
| `get` / `pipe <name> [--field F]` | Raw plaintext to stdout (refused on interactive terminal inside tmux/screen/ssh) |
| `copy <name> [--clear 30]` | Clipboard via detached `__clipboard-serve` child (clears after timeout if unchanged) |
| `reveal <name> [--force]` | On-screen reveal until Enter, then clears scrollback (refused under tmux/screen/ssh without `--force`) |
| `exec <name> -- <cmd...>` | Secret on FD 3 (`--via-env` for `$RAGEWARDEN_SECRET`; `--clean-env [--keep VAR]`) |
| `agent add <name>`, `fill <name> [--to ...]`, `totp <name>` | Direct `ssh-agent` load, autotype, RFC 6238 TOTP |
| `generate [--length N] [--no-symbols] [--words N]` | Password or BIP39 passphrase |
| `list`, `folders`, `mv <name> [--folder F]`, `delete <name>`, `audit [--limit N]` | Vault management (names only; `delete` requires TTY confirmation and records history v2 first) |
| `enroll-software-identity`, `protect-identity`, `enroll-keyring` | Local `mlkem1024x25519-sha512` software & OS-keyring identities |
| `enroll-yubikey --public-key <pem\|hex> [--slot 0x95] [--x25519]` | YubiKey PIV slot (P-256 default; refuses non-`always` touch policy) |
| `enroll-fido2`, `migrate-piv`, `attest-fido2 [id]` | FIDO2 `hmac-secret`, X25519→P-256 PIV migration, FIDO2 attestation key recovery |
| `pair show`, `pair accept <rw-pair://v1?...>` | Display Unicode ASCII QR + SHA-512 SAS, or verify/trust a peer and batch re-wrap vault items |
| `enroll-recovery`, `recover [--save]` | Generate or restore 24-word hardened PQ recovery identity |
| `recovery export-pub [--qr]`, `recovery derive <purpose> [--index N]` | Export public-only key (with 3-frame `rw-pub:` QR) or derive a child PQ key |
| `recipients list \| remove <id> \| pending \| approve <id> \| reject <id>` | Manage local trust and cross-device revocations |
| `reencrypt [<name> \| --all \| --only a,b]` (alias `rotate`), `restrict <name> --to ids` | Pipelined batch re-wrap (refuses silent recipient drops without `--allow-revoke`) |
| `pass-import`, `install-native-host --browser chromium\|firefox\|safari`, `native-host` | `pass` migration and browser native-messaging bridge |
| `--tui` | Full-screen ratatui list (`/` search, `c` copy, `r` reveal, `a` agent, `x` exec) |

## Platforms

- **Linux / macOS:** PC/SC PIV, CTAP2 FIDO2, Secret Service / Keychain, `xdotool`/`ydotool` (Linux) or in-process CoreGraphics Unicode events (`cliclick` fallback) on macOS.
- **Windows (`#ragewarden-windows` cross-compile):** SCard, Credential Manager, owner-only ACLs, PowerShell `SendKeys`, inherited pipe handle `$RAGEWARDEN_SECRET_HANDLE`, OpenSSH named pipe (`\\.\pipe\openssh-ssh-agent`), and registry native-host manifests.

## Live Vault Test

```sh
RAGEWARDEN_LIVE_TEST=1 RAGEWARDEN_LIVE_SERVER=https://vault.example.com \
RAGEWARDEN_LIVE_EMAIL=... RAGEWARDEN_LIVE_PASSWORD=... \
cargo test -p rageterm --test live_vault -- --ignored --nocapture
```
