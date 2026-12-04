# Changelog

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
