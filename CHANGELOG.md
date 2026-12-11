# Changelog

## [6.0.0] - 2026-12-12

### Master WebUI Control Panel & Distributed AGI Compute Mesh
- **Full Master WebUI (`:6280`, `webui_server.cpp`, `webui/index.html`):** Built a complete browser-based Master Control Panel with 1:1 Android parity across **System Overview**, **Remote Desktop** (live MJPEG stream + direct mouse/drag/scroll/keyboard/clipboard), **Persistent Console** (multi-tab stateful shell with ECDSA P-256 origin signing & sudo scrubbing), **File Manager** (browse, upload, download, edit, node-to-node SHA-256 transfers), **System & Windows** (processes, window tiling/snapping, diagnostics), **AGI Compute Mesh**, **Action Approvals**, and **Settings & Audit**.
- **End-User Master Password Auth:** Added PBKDF2-HMAC-SHA256 (210,000 iterations, 16-byte random salt) first-time setup and sign-in (`POST /api/auth/setup`, `/api/auth/login`, `/api/auth/change-password`), CLI `--reset-webui-password`, and fallback `webui_token.txt` recovery token.
- **Distributed AGI Compute Mesh & Multi-Runtime Local AI Discovery:** Run local LLMs on Master or any connected Edge-Node while targeting actions on any chosen machine or the whole cluster. Auto-discovers Ollama (`:11434`), `llama.cpp` (`:18080` / `:8080`), LM Studio (`:1234`), vLLM/OpenAI (`:8000`), and custom HTTP endpoints configured in Settings; deduplicates loopback endpoints between Master and local `mass_node`.
- **Per-Chat Persistent `mem.md` Memory:** Each AGI Mesh chat session maintains its own disk-persisted `si_memory/<session_id>/mem.md` automatically injected into every turn and updated after each turn (preserving `## Pinned Notes`), with an interactive in-UI `mem.md` Edit/Preview modal (`GET/POST /api/mesh/memory`, `/api/mesh/memory/clear`).
- **Offline Markdown & Diagram Rendering:** Full GFM Markdown renderer in AGI Mesh with locally bundled offline `mermaid.min.js` (`/vendor/mermaid.min.js`), sanitized SVG drawing rendering, crisp non-wrapping ASCII box diagrams, tables, task lists, Source/Preview toggle, Copy, and full-size Expand modal.
- **Warm Obsidian & Cream Design System (+ Editorial Light Mode):** Matte `#0B0A08` / `#131210` / `#1B1916` surfaces with `#F3EBDA` cream accent, zero gradients/glows/shadows, single unified threshold helper (`warn >= 80%`, `danger >= 92%`), crisp vector SVG status dots/hollow rings, corner-accent active navigation, configurable Dashboard sorting/grouping/column grid (`Auto / 1–4 cols`), collapsible Recent Activity and AGI Sessions panels, and a `Dark / Light` editorial theme switcher.
- **Unlimited Node Capacity (Base 16):** Removed hard 16-node cap in `db.cpp` and `master_server.cpp` (`max_nodes <= 0` enables unlimited fleet scaling with Base 16 baseline) and updated both WebUI and Android (`MainActivity.kt`) status displays.
- **EUS v6.0.0 (`MASS_EUS_v6.0.0.{sh,bat}`):** Updated single-file installer/updater and `.github/workflows/release.yml` to package and embed the WebUI (`webui/index.html` + compressed offline `webui/vendor/mermaid.min.js`) while preserving `si_memory/` and `webui_token.txt` across upgrades.

## [5.3.0] - 2026-12-05

### All-in-One EUS Installer, Auto-Download & Release Automation
- **Unified Single-File EUS (`MASS_EUS_v5.3.0.{bat,sh}`):** Upgraded EUS from an existing-install updater into a complete all-in-one installer, updater, and control menu supporting both fresh installs (`C:\MASS-Portal\backend` / `~/mass-portal/backend`) and in-place upgrades (`v2.9–v5.2`).
- **Prebuilt Binary & APK Auto-Download with SHA-256 Verification:** Automatically downloads OS/arch-matched prebuilt runtime packages (`mass-backend-windows-x64.zip`, `mass-backend-linux-x64.tar.gz`, `mass-backend-linux-arm64.tar.gz`) and the Android APK (`--download-apk`, with optional USB `adb install -r`) over HTTPS (TLS 1.2+), strictly checks `SHA256SUMS.txt`, blocks archive path traversal, ensures lightweight runtime deps (`libssl3`/`libsqlite3-0`/`openssl` or `Microsoft.VCRedist.2015+.x64`), and preserves all user secrets/state (`certs/`, `license.mass`, `mass_state.db*`, `*.keystore`).
- **Complete Offline Source Fallback:** Embedded the remaining backend source files (`license.{hpp,cpp}`, `machine_id.{hpp,cpp}`, `raii.hpp`, `discovery.cpp`, `test_license.cpp`, `test_replay_auth.cpp`, `.gitignore`) so EUS automatically falls back to a full local CMake compile when offline, on older `glibc`, or via `--from-source` / `--offline`.
- **Interactive Menu & Management Flags:** Added `--install`, `--from-source`, `--download-apk`, `--self-update`, `--pair-code`, `--issue-cert`, `--status`, `--stop`, `--install-service`, and `--release-tag` alongside binary-inclusive `--rollback`.
- **Prebuilt-Aware Launchers:** Updated `start_mass_v3.{bat,bash}`, `setup_mass_node_v3.{bat,bash}`, and `scripts/mass_server.sh` to work without `CMakeLists.txt`, use the bundled Windows `openssl.exe`, and prefer newer `PATH` `cmake` over older bundled VS CMake.
- **Automated GitHub Releases (`.github/workflows/release.yml`):** Tag pushes (`EUS-*`, `EUS_*`, `v*.*.*`) and manual `workflow_dispatch` automatically test, compile, checksum, and publish Windows x64 (with bundled `openssl.exe`), Linux x64 & ARM64 (`debian:bookworm` / `glibc 2.36+`), Android APK (signed release when keystore secrets exist, else installable debug APK), `MASS_EUS_v<VER>.{bat,sh}`, evergreen `MASS_EUS.{bat,sh}`, `SHA256SUMS.txt`, and `latest.json`.
- **Android Pairing TLS Diagnostics & Reset:** `ResetLocalPairing` clears pinned `caCertPem`, `usingRemoteRoute`, and cached SSL/E2E state; Settings displays active target route (`[LAN]`/`[REMOTE]`), pinned CA SHA-256 fingerprint, one-tap **Clear CA**, and actionable TLS pairing errors.

## [5.2.0] - 2026-12-05

> **Upgrade recommended for `v5.1.0` and earlier:** Closes Linux remote-desktop command injection (`cpp/command-line-injection`), custom `TrustManager` (`java/insecure-trustmanager`), and unbacked biometric callback (`java/android/insecure-local-authentication`) findings.

### Security & Static Analysis (0 Open CodeQL Alerts)
- **Zero-Shell Remote Desktop (`remote_desktop.cpp`):** Replaced all `std::system()` and `popen()` calls with direct `fork()` / `execvp()` and `PATH` + `access()` on Linux and `SearchPathA()` / `CreateProcessA()` on Windows; added strict `sanitize_x11_display()` validation across JPEG, H.264, and MJPEG capture paths (fixes `cpp/command-line-injection`).
- **Standard JCA TLS Trust (`MassApiClient.kt`):** Removed custom `compositeTm` `X509TrustManager` in favor of a combined `KeyStore` + standard `TrustManagerFactory`; public hosts in `pairDeviceWithTofu()` now use platform roots directly, and private LAN TOFU validates `checkValidity()` + `CN=mass-master` during handshake (fixes `java/insecure-trustmanager`).
- **Hardware-Backed Biometric `CryptoObject` (`MassSecurity.kt`, `MainActivity.kt`):** Bound `BiometricPrompt` confirmations to a per-use AES-256-GCM key in `AndroidKeyStore` (`timeout = 0` on API 30+, `-1` on API 28–29) sealing a random 32-byte challenge inside `onAuthenticationSucceeded` with `KeyPermanentlyInvalidatedException` recovery; removed deprecated `setUserAuthenticationValidityDurationSeconds(30)` on the EC signing key for API < 30 (fixes `java/android/insecure-local-authentication`).
- **CI & CodeQL Hardening:** Moved CodeQL C++ builds out of tree (`${RUNNER_TEMP}/build-codeql`), added `.github/codeql/codeql-config.yml` excluding `_deps/**`, added per-language SARIF `category: "/language:${{ matrix.language }}"`, enabled clean `in-process` non-incremental Kotlin compilation for CodeQL tracing, and upgraded GitHub Actions to Node 24-ready versions (`checkout@v6`, `setup-java@v5`, `setup-python@v6`, `setup-gradle@v6`, `codeql-action@v4`).

### Versioning & EUS Updater
- **Single-Source-of-Truth Versioning (`backend/VERSION`):** Wired CMake (`MASS_VERSION*` definitions), C++ logs/banners/`/v1/health` (`V5.2.0`), `mass-cli`/`mass_keygen`, Android (`android/VERSION`, `build.gradle.kts` `versionCode = 50200` / `versionName = "V5.2.0"`, Compose `resValues`), all 7 bash/bat launcher & service scripts, and E2E contract tests to derive version labels directly from `VERSION`.
- **Self-Contained EUS Release Notes:** Updated `MASS_EUS_v5.2.0.{sh,bat}` to embed and extract `EUS_v5.2.0_README.md` (with `--readme` / `--notes` preview and `--rollback` support), display bilingual TR/EN changelog highlights at startup, write/roll back `android/VERSION`, include `src/cli/keygen_main.cpp`, and refresh `Description=MASS Backend V...` in existing Linux `systemd` units.

## [5.1.0] - 2026-12-04

### Security Hardening
- **Secure-by-Default Enforcement:** Enabled `require_e2e = true`, `require_ide_sig = true`, `enforce_node_cert_cn = true`, and `pair_rate_limit_per_min = 5` by default on `mass_master`, plus `require_cmd_sig = true` by default on `mass_node` (with explicit dev/migration opt-out flags only).
- **CA-Bound Application-Layer E2E Encryption (`X-MASS-E2E: v1`):** Added ECDH P-256 + HKDF-SHA256 + AES-256-GCM payload encryption across C++ (`crypto.cpp`, `master_server.cpp`) and Android (`MassSecurity.kt`, `MassApiClient.kt`). Master signs `"MASS-E2E-KEY-V1\n" + e2e_public_key_pem` with `master.key` and serves `e2e_key_signature_b64` + `master.crt`; clients verify the chain against the pinned `ca.crt` (`CN=mass-master`) and refuse plaintext fallback.
- **Dedicated Per-Node mTLS Certificates & Strict `CN` Role Isolation:** Added `mass-cli node issue-cert --node-id <ID> --ip <IP>` to mint unique per-host ECDSA P-256 certs (`CN=<ID>`, rejecting reserved controller CNs). Enforced `peer_cn == node_id` on `/internal/nodes/register` and `/internal/nodes/telemetry`, outbound node CN checks on Master->Node mTLS, and controller-only CN isolation on `:8444` / `:8445` (`403 Forbidden`).
- **Pairing Brute-Force Lockout & CA Fingerprint:** Added global SQLite 5-attempt lockout on `/v1/device/pair` (burns active 6-digit codes after 5 wrong guesses across any IP) alongside 5 req/min/IP rate limiting, and printed Master CA SHA-256 fingerprint in `mass-cli device pair-code`.
- **Agent-Side Command Signature Verification:** Enabled ECDSA P-256 command authority verification and replay-protected nonce caching on `mass_node` by default, extended Android command signing to `/v1/files/delete` and `/v1/nodes/power`, and synced trusted signers via `POST /node/sync-signers`.
- **Android Key Attestation & Biometrics:** Added X.509/ASN.1 Android Key Attestation verification (`OID 1.3.6.1.4.1.11129.2.1.17`, `--require-attestation`, `--attestation-roots`) and StrongBox/TEE + `BiometricPrompt` key protection.
- **Tunnel & Hardened `--shell-allowlist`:** Disabled public `*.trycloudflare.com` quick tunnels by default in favor of VPN (Tailscale/WireGuard) or Named Cloudflare Tunnel (`MASS_TUNNEL_TOKEN`, `--origin-ca-pool`) + Cloudflare Access headers. Hardened `--shell-allowlist` to reject shells, script interpreters, and exec wrappers (`sh`, `bash`, `powershell`, `pwsh`, `cmd`, `python*`, `perl*`, `ruby*`, `node`, `awk`, `env`, `xargs`, `sudo`, etc.) at both startup and runtime.

### Cross-Platform & Installer Fixes
- Fixed Linux/ARM64 (including Raspberry Pi 5) C++20 compilation in `pc_control.cpp` (`::environ` namespace linkage and strict warning cleanup).
- Fixed `setup_mass_node_v3.bash` (`--master-host` flag, pre-build service stop) and `MASS_EUS_v5.1.0.bat` (PowerShell newline quoting, UAC auto-elevation, running process lock detection).
- Added unit tests (`test_security_hardening.cpp`, `MassE2eCryptoUnitTest.kt`) and libFuzzer harnesses (`fuzz/fuzz_auth_parser.cpp`, `fuzz/fuzz_action_json.cpp`).

## [5.0.0] - 2026-11-26

### SI Backend & Tooling Updates
- Added `web.fetch`, `web.read_html`, `data.read_json`, `input.mouse_move`, `input.click`, and RAM-only `screen.watch` (`1..60s`).
- Added configurable `LlmGenerationConfig` (`num_ctx` `4096..1000000`, `max_tokens` `256..65536`, `temperature`) with RAM availability clamping (`check_and_clamp_context_window()`).
- Bumped backend version to `5.0.0`.
