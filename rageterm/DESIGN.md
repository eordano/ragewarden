# rageterm — Architecture & Internals

Terminal client design for [Ragewarden](../DESIGN.md). See [`README.md`](README.md) for commands and storage layout.

## 1. Module Layout

- `main.rs` / `commands.rs`: CLI dispatch and vault operations.
- `consent.rs` / `ceremony.rs`: Mandatory delivery consent gate (`ConsentGuard`) and ceremony announcements.
- `piv.rs` / `piv_apdu.rs` / `piv_pcsc.rs` & `fido.rs` / `fido_ctap.rs`: Hardware security key drivers behind a process-reentrant lock (`$XDG_RUNTIME_DIR/ragewarden.lock`; `--no-wait` fails fast).
- `idfile.rs` / `keyring_id.rs` / `recovery.rs`: `mlkem1024x25519-sha512` software, OS-keyring, and 24-word PQ key-tree identities.
- `recipients.rs` / `trust_store.rs` / `history_helper.rs`: Cross-device registry, persistent `TrustedKeys`, and batched v2 history recording.
- `native_host.rs` / `native_proof.rs` / `install_native_host.rs`: Length-prefixed stdio bridge for browser extensions.
- `output.rs` / `agent_add.rs` / `fill.rs` / `tui.rs` / `zalloc.rs`: Delivery consumers, ratatui TUI, and zeroizing global allocator.
- `build.rs` / `hw.rs`: Compile-time fence forbidding `--features mock-hardware` in release builds.

## 2. Consent Gate (`consent.rs`)

Every plaintext delivery goes through `consent::require` (or `require_after_confirm` from the TUI Enter handler), returning an opaque `ConsentGuard` bound to one item:
- When a real hardware identity is enrolled (`HardwareState::Real`), `decrypt_named` offers the header to hardware identities first. If the header names an enrolled device, hardware failure/cancellation is final — software keys are never tried.
- `--yes` is **unconditionally refused** (`YesRefusedOnHardwareVault`) when a real device is enrolled, and prints `SOFTWARE-ONLY` otherwise.
- Interactive prompts read `/dev/tty` (never stdin) and fail closed with `NoConsentSurface` when no controlling terminal exists. `delete` always requires `/dev/tty` confirmation even with `--yes`.

## 3. Hardware Identities & Native-Messaging Host

- **PIV (`piv.rs`):** Selects PIV AID, verifies enrolled serial, checks `GET METADATA` (`INS 0xF7`) for `TouchPolicy::Always`, verifies PIN (terminal prompt or `pinentry`), and runs `GENERAL AUTHENTICATE` for P-256 (`0x11`, `piv-p256`) or X25519 (`0xE1`, `piv-x25519-v2`). P-256 slots also sign native-host challenges in the same session (`0x81`).
- **FIDO2 (`fido.rs`):** Runs `getAssertion` with `hmac-secret` (`fido2-hmac`), requiring `UP` and preserving enrolment UV policy. For native-host requests, `clientDataHash = SHA-256(proof_message)` so the same touch signs the proof.
- **Native host protocol (`native_host.rs`):**
  - `probe` → available hardware backends and attestation capability.
  - `unwrap_stanza` → returns only the 32-byte `file_key` and signed `tap.proof` (never plaintext; browser WASM decrypts). Refuses software stanzas unless `RAGEWARDEN_NATIVE_HOST_ALLOW_SOFTWARE=1`, and refuses devices that cannot attest a touch.

## 4. Streaming Batch Re-Wrap & Pairing (`commands.rs`, `recipients.rs`)

`reencrypt --all` and `pair accept` share `rewrap_batch`:
1. Fetches the vault once, builds cached identities and `PreparedRecipients` once.
2. Enforces `trust::lost_between` drop-guard and optimistic revision concurrency per item.
3. Pipelines `PUT /ciphers/{id}` up to `BATCH_PUT_CONCURRENCY = 8` in flight.
4. Writes all prior blobs in one `history_helper::record_revisions_batch` update.

`pair accept` verifies the peer's `rw-pair://v1` URI against the live registry in constant time (`PairingPayload::verify_entry`), approves its fingerprint locally, and runs `rewrap_batch` in one flow.
