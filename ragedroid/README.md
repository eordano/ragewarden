# RageDroid — Android Client

Native Jetpack Compose + Rust JNI client for [Ragewarden](../DESIGN.md). See [`DESIGN.md`](DESIGN.md) for architecture and [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for the Android security model.

## Layout

- `jni/` — Rust crate compiled to `libragedroid_jni.so` via `cargo-ndk` (`lib.rs`, `jni_identity.rs`, `pq_pairing_jni.rs`, `sync_jni.rs`, `lock_jni.rs`, `items_jni.rs`, `offline_jni.rs`, `trust_jni.rs`, `http.rs`, `error.rs`). Every JNI export runs under `catch_unwind` so Rust panics throw `RageNativeException.Internal` rather than aborting.
- `app/` — Compose app under `app/src/main/kotlin/ragewarden/ragedroid/` (`jni/`, `data/`, `identities/`, `autofill/`, `ime/`, `di/`, `model/`, `ui/`), with `standard` (Play Services Credential Manager) and `fdroid` (zero Play Services, `.fdroid` suffix) flavors.
- `baselineprofile/` — AndroidX Macrobenchmark & Baseline Profile producer ([`docs/PERFORMANCE-TESTING.md`](docs/PERFORMANCE-TESTING.md)).
- `version-code` — Monotonic F-Droid / Android `versionCode` (bumped automatically by `bin/android-version-codes` on APK-affecting commits).

## Build & Test

Use the repository's `#android` devShell (JDK 21, SDK 37 / build-tools 37.0.0, NDK 26.3.11579264, Gradle 9.9.3, `cargo-ndk`, Android Rust targets, AVD helpers):

```sh
# Rust JNI unit tests (no Android SDK needed)
nix develop .#rageterm -c cargo test --manifest-path projects/ragewarden/Cargo.toml -p ragedroid-jni

# JVM / Robolectric unit tests & debug APKs
nix develop .#android -c gradle -p projects/ragewarden/ragedroid :app:testStandardDebugUnitTest :app:testFdroidDebugUnitTest
nix develop .#android -c gradle -p projects/ragewarden/ragedroid :app:assembleStandardDebug :app:assembleFdroidDebug

# Offline reproducible F-Droid APK via Nix
nix build .#ragedroid-fdroid-unsigned
```

`gradle` triggers `cargoNdkBuild` automatically, cross-compiling `ragedroid-jni` (`--profile android`) for `arm64-v8a` and `x86_64` (API 31) into `app/src/main/jniLibs/<abi>/`. Release builds require signing env vars (`RAGEDROID_KEYSTORE*`) or explicit `-PunsignedBuild=true` for `scripts/repro/verify-ragedroid.sh`.

## Troubleshooting

- **`cargo` / linker not found during `cargoNdkBuild`:** Run inside `nix develop .#android` or export `ANDROID_HOME`, `ANDROID_NDK_HOME`, and `~/.cargo/bin`.
- **`UnsatisfiedLinkError`:** Verify device ABI (`adb shell getprop ro.product.cpu.abi`) matches `arm64-v8a` or `x86_64`.
- **`found staticlib instead of cdylib`:** Clean `projects/ragewarden/target/` and rebuild.
