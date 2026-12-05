# MASS EUS v5.2.0 — What Changed & How to Upgrade

**EUS (Easy Update Script) v5.2.0** upgrades an existing MASS Portal installation (anywhere from v2.9 through v5.1.0) to **v5.2.0** in place. It locates your installation, backs up every file it is about to touch, applies only the files whose SHA-256 hash actually changed, rebuilds the C++20 binaries, refreshes existing version markers and Linux `systemd` unit descriptions, and restarts your services cleanly—without touching your certificates, database, or licenses.

A copy of this document is also embedded directly inside `MASS_EUS_v5.2.0.sh` and `MASS_EUS_v5.2.0.bat`: you can preview the release notes before upgrading with `--readme` (or `--notes`), and the updater writes `EUS_v5.2.0_README.md` into your backend folder during install (with automatic `--rollback` support).

---

## What Changed in v5.2.0

v5.2.0 resolves all four static-analysis findings reported by GitHub CodeQL across the C++20 backend and Android Kotlin app, and introduces **single-source-of-truth versioning** across the entire architecture so every binary, endpoint, APK, UI label, launcher script, and EUS updater stays in sync.

### Security Fixes (0 Open CodeQL Alerts)

- **Zero-Shell Remote Desktop Process Execution (`backend/src/node/remote_desktop.cpp` — `cpp/command-line-injection`):**
  Removed every `std::system()` and `popen()` call from the remote desktop subsystem on both Linux and Windows. Linux screen capture (`grim`, `ffmpeg`, `scrot`), monitor enumeration (`xrandr`, `wlr-randr`), persistent `xdotool -` piping, and Wayland input injection (`wtype`, `ydotool`) now invoke binaries directly via `fork()` / `execvp()` (and `PATH` lookup via `access(..., X_OK)`); Windows uses `SearchPathA()` and `CreateProcessA()`. The `DISPLAY` environment variable is also strictly validated (`sanitize_x11_display`) across single-frame JPEG, H.264, and MJPEG capture paths.

- **Standard JCA `TrustManagerFactory` Pinning (`MassApiClient.kt` — `java/insecure-trustmanager`):**
  Removed the custom `compositeTm` `X509TrustManager` wrapper in `buildSslSocketFactory()`. System CA roots and the user's pinned `ca.crt` are now combined in an in-memory `KeyStore` and validated through Android's standard `TrustManagerFactory`. In `pairDeviceWithTofu()`, public/tunnel hosts bypass TOFU entirely and use the platform trust store directly, while private LAN first-time pairing enforces certificate validity (`checkValidity()`) and `CN=mass-master` during handshake before verifying the returned CA signature and optional SHA-256 fingerprint.

- **Hardware-Backed `BiometricPrompt.CryptoObject` (`MassSecurity.kt` & `MainActivity.kt` — `java/android/insecure-local-authentication`):**
  High-privilege Android prompts (Full Access toggle, system action approval, command signing confirmation) now initialize a per-use AES-256-GCM key inside `AndroidKeyStore` (`timeout = 0` with `AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL` on API 30+, `-1` with `BIOMETRIC_STRONG` on API 28–29, invalidated on new biometric enrollment, with automatic `KeyPermanentlyInvalidatedException` recovery). `onAuthenticationSucceeded` fails closed unless `result.cryptoObject.cipher.doFinal(challenge)` seals a fresh 32-byte random nonce. Removed the deprecated `setUserAuthenticationValidityDurationSeconds(30)` branch on the EC P-256 signing key for API < 30.

- **CI & CodeQL Hardening (`.github/workflows/ci.yml` & `.github/codeql/codeql-config.yml`):**
  Moved the CodeQL C++ build out of tree (`${RUNNER_TEMP}/build-codeql`) and added `paths-ignore` for `_deps/**` so third-party `FetchContent` headers (e.g. `httplib.h`) are excluded as external dependencies. Added explicit per-language SARIF categories (`category: "/language:${{ matrix.language }}"`), forced clean non-incremental `in-process` Kotlin compilation for reliable CodeQL extraction (`-Pkotlin.compiler.execution.strategy=in-process -Pkotlin.incremental=false`), and updated GitHub Actions to Node 24-compatible major versions (`checkout@v6`, `setup-java@v5`, `setup-python@v6`, `setup-gradle@v6`, `codeql-action@v4`).

### Unified Architecture-Wide Versioning (`backend/VERSION`)

- **CMake & C++20:** `backend/CMakeLists.txt` reads `backend/VERSION` directly (`CMAKE_CONFIGURE_DEPENDS`) and defines `MASS_VERSION`, `MASS_VERSION_SHORT`, and `MASS_VERSION_TAG`. Replaced all legacy `[MASS Master V3]` / `[MASS Node V3]` logs and `"V5"` in `/v1/health` with `MASS_VERSION_TAG` (`V5.2.0`), and added version headers to `mass-cli` (including `mass-cli status`) and `mass_keygen`.
- **Android APK & Compose UI:** Added `android/VERSION` and wired `android/app/build.gradle.kts` (`providers.fileContents`, Gradle configuration-cache safe) to read `../backend/VERSION` (falling back to `android/VERSION` for standalone Android folders). Automatically computes monotonic `versionCode` (`major * 10000 + minor * 100 + patch` → `50200`), `versionName` (`V5.2.0`), and generated Compose `resValues` (`mass_version_short = "v5.2"`, `mass_version_tag = "V5.2.0"`), replacing hardcoded `v4.1` UI labels in `MainActivity.kt` and `SettingsScreen.kt`.
- **Launcher & Service Scripts:** Updated `start_mass_v3.{bash,bat}`, `setup_mass_node_v3.{bash,bat}`, `install_mass_service_win.bat`, `scripts/mass_server.sh`, and `scripts/mass_node.sh` to read `VERSION` dynamically at runtime (replacing stale `V3` / `V3.3` / `V4` / `V4.1.0` strings while keeping script filenames stable so existing shortcuts, tasks, and services keep working).
- **EUS Updater Improvements:** Both `MASS_EUS_v5.2.0.sh` and `MASS_EUS_v5.2.0.bat` now derive short version labels dynamically from `TARGET_VERSION`, write and roll back `android/VERSION` alongside `backend/VERSION`, embed `src/cli/keygen_main.cpp` and `EUS_v5.2.0_README.md`, print a concise bilingual TR/EN changelog notice at startup (`--readme` / `--notes` for the full notes), and refresh `Description=MASS Backend V...` lines in existing Linux `systemd` units during cutover.
- **Dynamic E2E Contract Checks:** `tests/e2e/test_tier1_v4_features.py` validates `/v1/health`, `backend/VERSION`, `android/VERSION`, `build.gradle.kts`, and `CMakeLists.txt` directly against `backend/VERSION`.

> **Carried forward from v5.1.0 (still enforced by default):** Mandatory CA-bound application-layer E2E encryption (`X-MASS-E2E: v1`), dedicated per-node mTLS certificates with strict `CN == node_id` isolation, agent-side ECDSA P-256 command signatures (`require_cmd_sig = true`), IP rate limiting + global SQLite 5-attempt pair-code lockout, out-of-band Master CA SHA-256 fingerprint output, interpreter/wrapper blocking in `--shell-allowlist`, and public quick tunnels disabled by default.

---

## Files EUS Never Touches

Before writing anything, EUS creates a timestamped backup under `.eus_backups/pre_v5.2.0_<timestamp>/`. The following user data and secrets are **explicitly excluded** and left untouched:

- `certs/` (`ca.crt`, `ca.key`, `master.crt`, `master.key`, `node.crt`, `node.key`, `ide.crt`, `ide.key`)
- `license.mass` and `vendor_*.pem`
- `mass_state.db` (plus `-wal` / `-shm`)
- `android/local.properties` and any `*.keystore` signing files

---

## How to Run EUS

### Linux & Raspberry Pi

```bash
chmod +x eus/MASS_EUS_v5.2.0.sh
./eus/MASS_EUS_v5.2.0.sh
```

### Windows

```bat
eus\MASS_EUS_v5.2.0.bat
```

Both scripts support Turkish and English interactive prompts, and can also be driven non-interactively:

| Flag | What It Does |
| :--- | :--- |
| `--readme` / `--notes` | Prints the embedded `EUS_v5.2.0_README.md` release notes and exits |
| `--check` | Shows the installed and target version without modifying any files |
| `--lang tr\|en` | Sets the interface language upfront |
| `--dir <path>` | Points EUS at a specific MASS backend directory |
| `--android-dir <path>` | Points EUS at a companion Android project directory |
| `--yes` / `-y` | Skips confirmation prompts (useful for scripted upgrades) |
| `--rollback` | Restores the most recent backup from `.eus_backups/` |

---

## Verifying Integrity (SHA-256)

Always verify the script checksum and inspect the updater before running it on your machines:

```bash
# Linux / macOS
sha256sum -c eus/SHA256SUMS.txt
```

```powershell
# Windows
Get-FileHash .\eus\MASS_EUS_v5.2.0.bat -Algorithm SHA256
```

> **Trust Boundary Note:** Because `eus/SHA256SUMS.txt` lives alongside the scripts in the same GitHub Release, matching these hashes catches download corruption and third-party mirror tampering, not a compromise of the GitHub account itself. For higher assurance, inspect the script contents, verify against a signed Git commit, or build directly from source.

Expected hashes (also stored in `eus/SHA256SUMS.txt`):

| File | SHA-256 |
| :--- | :--- |
| `eus/MASS_EUS_v5.2.0.sh` | `97062336bbd422da1d729266915463d1afca79c7f4f6314412e49addbe56d1c5` |
| `eus/MASS_EUS_v5.2.0.bat` | `1a2ac8858cea1e4f10e8fae996512c6e17b93d317d3b6ec2bd09b5def11c4a48` |
