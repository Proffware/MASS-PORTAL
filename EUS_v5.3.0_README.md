# MASS EUS v5.3.0 — All-in-One Installer, Updater & Manager

**EUS (Easy Update Script) v5.3.0** turns `MASS_EUS_v5.3.0.bat` (Windows) and `MASS_EUS_v5.3.0.sh` (Linux / Raspberry Pi) into a **single entry point** for both **brand-new installations** and **in-place upgrades** (v2.9 through v5.2.0). End users no longer need to clone the repository, install Visual Studio / `vcpkg` / Android Studio, or run multiple separate scripts.

A copy of this document is embedded directly inside both scripts (`--readme` / `--notes`) and extracted to `<backend>/EUS_v5.3.0_README.md` during install/upgrade (with full `--rollback` support).

---

## What Changed in v5.3.0

### 1. Single-File All-in-One Installer, Updater & Control Menu (EUS)
- **Fresh Install + Upgrade in One File:** Running `MASS_EUS.bat` / `MASS_EUS.sh` (or the versioned `MASS_EUS_v5.3.0.*`) on a clean PC offers one-click **Main Server (Master + Node)** or **Secondary PC (Node Only)** installation into a clean ASCII path (`C:\MASS-Portal\backend` on Windows, `~/mass-portal/backend` on Linux — avoiding non-ASCII path issues with SQLite on Windows). On an existing setup, it opens a unified bilingual (TR / EN) menu covering:
  - Prebuilt binary update (recommended) or `--from-source` offline compile
  - 6-digit Android pairing code generation (`--pair-code`, with safe confirmation before revoking an active device)
  - Dedicated per-node mTLS certificate issuance (`--issue-cert`)
  - Verified Android APK download (`--download-apk`, plus optional one-tap `adb install -r` when a phone is attached via USB)
  - Service status, start/restart, stop, and autostart task/systemd setup (`--status`, `--stop`, `--install-service`)
  - Instant rollback (`--rollback`), release notes (`--readme`), and GitHub self-update check (`--self-update`)
- **Automatic Prebuilt Binary Download + SHA-256 Verification:** Downloads the matching release archive (`mass-backend-windows-x64.zip`, `mass-backend-linux-x64.tar.gz`, or `mass-backend-linux-arm64.tar.gz`) over HTTPS (TLS 1.2+), strictly checks SHA-256 against `SHA256SUMS.txt`, rejects path-traversal entries, verifies runtime libraries (installing only lightweight runtime deps on Linux or `Microsoft.VCRedist.2015+.x64` via `winget` on Windows if missing), and runs a binary smoke test before cutover.
- **Complete Offline / Source Fallback:** Embedded all remaining C++ source files (`license.{hpp,cpp}`, `machine_id.{hpp,cpp}`, `raii.hpp`, `discovery.cpp`, `test_license.cpp`, `test_replay_auth.cpp`, `.gitignore`) so EUS automatically falls back to a full local CMake build if offline, on an unsupported architecture, or on an older `glibc` distro (`--from-source` / `--offline`).
- **Prebuilt-Aware Launcher Scripts:** Updated `start_mass_v3.{bat,bash}`, `setup_mass_node_v3.{bat,bash}`, and `scripts/mass_server.sh` to detect prebuilt binary installations without requiring `CMakeLists.txt`, to locate the bundled `openssl.exe` on clean Windows PCs, and to prefer newer `cmake` versions on Windows when `PATH` has a newer release than Visual Studio's bundled copy.

### 2. Automated GitHub Releases Workflow (`.github/workflows/release.yml`)
- Pushing a release tag (`EUS-*`, `EUS_*`, or `v*.*.*`) or triggering `workflow_dispatch` automatically tests, builds, packages, checksums, and publishes:
  - `mass-backend-windows-x64.zip` (all 4 C++20 binaries + OpenSSL/SQLite DLLs + bundled `openssl.exe` + scripts)
  - `mass-backend-linux-x64.tar.gz` (built on Debian Bookworm for `glibc 2.36+` compatibility; older distros automatically fall back to `--from-source`)
  - `mass-backend-linux-arm64.tar.gz` (built on Debian Bookworm for Raspberry Pi OS / ARM64 compatibility)
  - `MASS-Portal-v5.3.0-release.apk` (when signing secrets `MASS_KEYSTORE_B64` are configured) or installable `MASS-Portal-v5.3.0-debug.apk`
  - `MASS_EUS_v5.3.0.{bat,sh}` plus evergreen `MASS_EUS.{bat,sh}` download aliases
  - Combined `SHA256SUMS.txt` and machine-readable `latest.json` manifest

### 3. Carried Forward from v5.2.0 (`be875f6`)
- Android `ResetLocalPairing` clears the pinned `caCertPem`, resets `usingRemoteRoute`, and flushes cached E2E/SSL state; Settings displays the active target route (`[LAN]`/`[REMOTE]`), pinned CA SHA-256 fingerprint, a one-tap **Clear CA** button, and explicit TLS pairing diagnostics.
- Zero open CodeQL alerts across C++ and Kotlin (`fork/execvp` zero-shell remote desktop, standard JCA `TrustManagerFactory`, `AndroidKeyStore` `BiometricPrompt.CryptoObject`).

---

## Files EUS Never Touches

Before writing anything, EUS creates a timestamped backup under `.eus_backups/pre_v5.3.0_<timestamp>/` (including previous binaries for instant rollback). The following user data and secrets are **explicitly excluded**:

- `certs/` (`ca.crt`, `ca.key`, `master.crt`, `master.key`, `node.crt`, `node.key`, `ide.crt`, `ide.key`, `certs/nodes/*`)
- `license.mass` and `vendor_*.pem`
- `mass_state.db` (plus `-wal` / `-shm`)
- `.mass_win_config.cmd`, `.mass_win_node_config.cmd`, `.mass_linux_node_config.sh`
- `android/local.properties` and any `*.keystore` signing files

---

## How to Run EUS (1 File, Fresh Install or Upgrade)

### Windows
Double-click `MASS_EUS.bat` (or `MASS_EUS_v5.3.0.bat`), or run from PowerShell/CMD:
```bat
MASS_EUS_v5.3.0.bat
```

### Linux & Raspberry Pi
```bash
chmod +x MASS_EUS_v5.3.0.sh
./MASS_EUS_v5.3.0.sh
```

### CLI Flags (Scriptable / Non-Interactive)

| Flag | What It Does |
| :--- | :--- |
| `--install` | Fresh install into `--dir` (default: `C:\MASS-Portal\backend` / `~/mass-portal/backend`) |
| `--master` / `--node` | Select Master + local Node or Node-only role |
| `--master-ip <IP>` | Set Master IP (implies `--node`) |
| `--from-source` / `--offline` | Skip prebuilt download; compile from embedded source payloads |
| `--download-apk` | Download SHA-256 verified Android APK (and offer ADB install if attached) |
| `--self-update` | Check GitHub Releases for a newer EUS script and download with SHA-256 verification |
| `--pair-code` | Generate a 6-digit single-use Android pairing code + Master CA SHA-256 |
| `--issue-cert` | Issue a dedicated per-node mTLS bundle (`--node-id <ID> --node-ip <IP>`) |
| `--status` / `--stop` | Inspect service/port status or stop MASS processes |
| `--install-service` | Configure OS autostart (`MASS_Portal_Autostart` / `systemd`) |
| `--release-tag <TAG>` | Download prebuilt assets from a specific GitHub Release tag |
| `--readme` / `--notes` | Print embedded release notes and exit |
| `--check` | Show installed vs. target version without modifying files |
| `--rollback` | Restore the latest backup (including binaries) from `.eus_backups/` |
| `--lang tr\|en` | Set UI language upfront |
| `--dir <path>` | Target backend directory |
| `--android-dir <path>` | Optional companion Android source directory |
| `--yes` / `-y` | Non-interactive mode (skips menu and confirmation prompts) |

---

## Verifying Integrity (SHA-256)

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt
```

```powershell
# Windows
Get-FileHash .\MASS_EUS_v5.3.0.bat -Algorithm SHA256
```

> **Trust Boundary Note:** Because `SHA256SUMS.txt` is published in the same GitHub Release as the binaries and EUS scripts, matching these hashes catches download corruption and third-party mirror tampering, not a compromised GitHub account. For higher assurance, inspect the script contents, verify against a signed Git commit, or run with `--from-source`.

Expected hashes (repository EUS scripts — GitHub Release publishes hashes for all archives and APK too):


| File | SHA-256 |
| :--- | :--- |
| `eus/MASS_EUS_v5.3.0.sh` | `18206fb23c1c77dfd756aaf934791f5190cb9d79bfe79b5f72ae6c14124e24db` |
| `eus/MASS_EUS_v5.3.0.bat` | `c7c4f0ee2daf1158d8a5d8db959dd13f4406ee7618456760b821ec13e4c947c3` |
