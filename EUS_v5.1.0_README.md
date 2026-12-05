# MASS EUS v5.1.0 — What Changed & How to Upgrade

**EUS (Easy Update Script) v5.1.0** upgrades an existing MASS Portal installation (anywhere from v2.9 through v5.0) to **v5.1.0** in place. It locates your installation, backs up every file it is about to touch, applies only the files whose SHA-256 hash actually changed, rebuilds the C++20 binaries, and restarts your services cleanly—without touching your certificates, database, or licenses.

---

## What Changed in v5.1.0

v5.1.0 is primarily a security hardening release, alongside a set of cross-platform build and installer fixes collected from real Linux, Raspberry Pi 5, and Windows deployments.

### Security Hardening (Secure by Default)

- **Mandatory Application-Layer E2E Encryption (`X-MASS-E2E: v1`) Bound to the Pinned CA:**
  Transport TLS alone stops being end-to-end as soon as traffic passes through a reverse proxy or tunnel edge. v5.1.0 enables `ECDH P-256` + `HKDF-SHA256` + `AES-256-GCM` payload encryption **by default** (`require_e2e = true`; plaintext requests are rejected with `426`). To prevent a MITM proxy from swapping the server's E2E key, the Master signs `"MASS-E2E-KEY-V1\n" + e2e_public_key_pem` with `master.key` and serves `e2e_key_signature_b64` alongside `master.crt`; the Android client verifies that `master.crt` chains to the user's pinned `ca.crt` with `CN=mass-master` before trusting the E2E key.

- **Dedicated Per-Node mTLS Certificates & Strict `CN` Isolation:**
  Sharing one `node.crt`/`node.key` across multiple hosts would let a compromised machine impersonate the rest of the fleet. `mass-cli node issue-cert --node-id <ID> --ip <IP>` now mints a dedicated ECDSA P-256 keypair and X.509 v3 certificate per host (`CN=<ID>`, rejecting reserved controller CNs). Both `:8444` and `:8445` enforce strict `CN` checks **by default**: nodes can only register and report telemetry for their own `CN == node_id`, outbound Master-to-node calls verify the target node's `CN`, and node certificates are blocked (`403 Forbidden`) from controller/IDE endpoints and peer nodes.

- **Agent-Side Command Signature Verification (On by Default):**
  Nodes no longer blindly trust the Master. `require_cmd_sig` is now **enabled by default** on `mass_node` (and `require_ide_sig = true` on `mass_master`). Every shell execution and privileged action (`files.delete`, `power.control`, `process.kill`, `files.write`, `files.edit`) must carry a valid, non-replayed ECDSA P-256 signature from the paired phone or registered IDE.

- **Pairing Brute-Force Lockout & Out-of-Band CA Fingerprint:**
  `/v1/device/pair` enforces both an IP rate limit (`5 requests/min/IP` by default) and a **global 5-attempt lockout** in SQLite: after 5 wrong guesses across any number of IPs, the active 6-digit code is immediately burned. `mass-cli device pair-code` also prints the Master CA's SHA-256 fingerprint so you can verify or import `ca.crt` out of band instead of relying on blind TOFU.

- **Android Key Attestation & Biometric Key Gating:**
  Added X.509/ASN.1 Android Key Attestation verification (`OID 1.3.6.1.4.1.11129.2.1.17`, `--require-attestation` / `--attestation-roots`) along with StrongBox/TEE hardware backing and `BiometricPrompt` gating on Android devices with a screen lock configured.

- **Tunnel & Hardened `--shell-allowlist`:**
  Unauthenticated public `*.trycloudflare.com` quick tunnels are disabled by default (prefer a VPN such as Tailscale/WireGuard, or a Named Cloudflare Tunnel with `--origin-ca-pool` and Cloudflare Access). Under `--shell-allowlist`, `mass_node` executes allowlisted binaries directly (blocking shell metacharacters) and **refuses at startup and runtime** to allow shells, script interpreters, or exec trampolines (`sh`, `bash`, `powershell`, `pwsh`, `cmd`, `python*`, `perl*`, `ruby*`, `node`, `awk`, `env`, `xargs`, `sudo`, etc.) that would otherwise defeat allowlisting.

### Cross-Platform, Build & Installer Fixes

- **Linux & Raspberry Pi 5 (ARM64):** Fixed a C++20 `::environ` linkage issue and strict compiler warnings in `pc_control.cpp` that previously broke builds on ARM64 and newer GCC/Clang toolchains.
- **Node Installer (`setup_mass_node_v3.bash`):** Fixed the `--master-host` flag passed into the systemd unit and ensured any running `mass-node` process is stopped cleanly before recompiling.
- **Windows Updater (`MASS_EUS_v5.1.0.bat`):** Fixed PowerShell `VERSION` newline quoting (`[char]10`), added automatic UAC elevation when needed, and added lock checks for running `mass_master.exe` / `mass_node.exe` processes.
- **Testing & Fuzzing:** Added dedicated hardening unit tests (`test_security_hardening.cpp`, `MassE2eCryptoUnitTest.kt`) and libFuzzer harnesses for auth header and action JSON parsing (`fuzz/fuzz_auth_parser.cpp`, `fuzz/fuzz_action_json.cpp`).

---

## Files EUS Never Touches

Before writing anything, EUS creates a timestamped backup under `.eus_backups/pre_v5.1.0_<timestamp>/`. The following user data and secrets are **explicitly excluded** and left untouched:

- `certs/` (`ca.crt`, `ca.key`, `master.crt`, `master.key`, `node.crt`, `node.key`, `ide.crt`, `ide.key`)
- `license.mass` and `vendor_*.pem`
- `mass_state.db` (plus `-wal` / `-shm`)
- `android/local.properties` and any `*.keystore` signing files

---

## How to Run EUS

### Linux & Raspberry Pi

```bash
chmod +x eus/MASS_EUS_v5.1.0.sh
./eus/MASS_EUS_v5.1.0.sh
```

### Windows

```bat
eus\MASS_EUS_v5.1.0.bat
```

Both scripts support Turkish and English interactive prompts, and can also be driven non-interactively:

| Flag | What It Does |
| :--- | :--- |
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
Get-FileHash .\eus\MASS_EUS_v5.1.0.bat -Algorithm SHA256
```

> **Trust Boundary Note:** Because `eus/SHA256SUMS.txt` lives alongside the scripts in the same GitHub Release, matching these hashes catches download corruption and third-party mirror tampering, not a compromise of the GitHub account itself. For higher assurance, inspect the script contents, verify against a signed Git commit, or build directly from source.

Expected hashes (also stored in `eus/SHA256SUMS.txt`):

| File | SHA-256 |
| :--- | :--- |
| `eus/MASS_EUS_v5.1.0.sh` | `bc960d23dec0c45d5f7e435a14984bf2330843f240de00ddeaee1b52a14b0ba8` |
| `eus/MASS_EUS_v5.1.0.bat` | `14cecabb5ede2d6216fc913ef9772ad8d666cefec4b35e3e167e97aef3393305` |
