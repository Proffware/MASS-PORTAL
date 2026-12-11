# MASS Portal (`v6.0.0`)

MASS Portal is a self-hosted remote management, desktop control, and distributed local AI orchestration stack built for direct control over your own machines without routing traffic through a third-party cloud. It pairs a C++20/CMake backend (`mass_master`, `mass_node`, `mass-cli`) with a **Master WebUI Control Panel** (`:6280`) and a Jetpack Compose Android app — providing live telemetry, interactive remote desktop streaming, a persistent remote shell, SHA-256 verified file transfers, unlimited node scaling (Base 16), and a **Distributed AGI Compute Mesh** with per-chat persistent `mem.md` memory and full Markdown/diagram rendering.

> **Pre-Audit Alpha Notice:** MASS Portal is a young, solo-developed project and has **not** undergone an independent third-party security audit. Review the security notes below and [SECURITY.md](SECURITY.md) before exposing it outside a trusted LAN.
>
> **Upgrade Recommended (`v5.3.0` and earlier):** Upgrading to `v6.0.0` adds the full Master WebUI Control Panel (`:6280`) with PBKDF2-HMAC-SHA256 Master Password authentication, Distributed AGI Compute Mesh (Ollama, `llama.cpp`, LM Studio, vLLM/OpenAI endpoints), per-session `mem.md` memory, offline Mermaid/SVG/ASCII Markdown rendering, Warm Obsidian & Cream + Editorial Light themes, and unlimited node scaling (Base 16). See [EUS_v6.0.0_README.md](EUS_v6.0.0_README.md) or run EUS with `--readme`.

## How It Fits Together

A typical setup runs one **Master** host on your network and one or more **Node** agents on Linux, Raspberry Pi, or Windows machines (the Master host usually runs a local Node agent for itself too).

- `backend/` — Core C++20 libraries and binaries: the Master coordinator (`:6277` Portal API, `:8444` internal mTLS), the Node agent (`:8445` mTLS), `mass-cli` for administration and per-node certificate issuance, GoogleTest unit tests, and libFuzzer targets.
- `android/` — The Android Portal client written in Kotlin and Jetpack Compose. Signing keys stay in Android Keystore (StrongBox/TEE when available), requests are signed with ECDSA P-256, payloads are end-to-end encrypted with AES-256-GCM, and remote desktop supports H.264/MJPEG with touch input.
- `tests/e2e/` — Isolated Python end-to-end and security regression suites.
- `eus/` — All-in-one Easy Update & Setup Scripts (`MASS_EUS_v6.0.0.sh` / `.bat`, published with evergreen `MASS_EUS.sh` / `.bat` links on GitHub Releases) for **both** fresh installs and in-place upgrades (`v2.9–v5.3`) with automatic prebuilt binary download, SHA-256 verification, and offline source-build fallback. See [EUS_v6.0.0_README.md](EUS_v6.0.0_README.md) (also embedded via `--readme`).

## Ports & Network Layout

| Port | Service | Scope | What It Handles |
| :--- | :--- | :--- | :--- |
| `6280` | `mass_master` | Localhost / LAN | Master WebUI Control Panel — PBKDF2 Master Password auth, fleet dashboard, remote desktop, console, files, system, and AGI Compute Mesh |
| `6277` | `mass_master` | LAN / VPN | Android Portal HTTPS API — TLS 1.3, per-request 30 s ECDSA P-256 nonce auth, and CA-bound `X-MASS-E2E: v1` encryption |
| `8444` | `mass_master` | Internal LAN only | Internal Node & IDE coordinator — TLS 1.3 mTLS with strict `CN` role and per-node identity checks |
| `8445` | `mass_node` | Internal LAN only | Node control server — TLS 1.3 mTLS for shell sessions, file transfers, remote desktop, and system actions |
| `11434` / `18080` / `1234` | Local LLMs *(optional)* | Localhost / LAN | Ollama, `llama.cpp`, LM Studio, or OpenAI-compatible runtimes discovered by the AGI Compute Mesh |

> **Network Exposure Note:** Ports `8444` and `8445` must stay strictly on your internal network and should never be exposed to the internet. Even for `:6277`, accessing your Master over a VPN like **Tailscale** or **WireGuard** is safer than opening ports through router port forwarding.

## Security Model & Honest Trade-Offs

To save you from having to dig through the source just to check the fundamentals, here is where v5.2.0 stands in code today—including the parts that still carry real trade-offs:

1. **Project maturity:** This is a new, solo-developed project with no independent security audit yet. Treat it as pre-audit alpha software and follow least privilege.
2. **Enforced by default vs. opt-in:** Starting in v5.1.0 and carried into v5.2.0, core defenses are **on by default**—not just documentation recommendations: `mass_master` enforces `require_e2e = true` (rejecting plaintext portal requests with `426`), `require_ide_sig = true`, `enforce_node_cert_cn = true`, pairing rate limits (`5 req/min/IP`), and a global 5-attempt pair-code lockout; `mass_node` enforces `require_cmd_sig = true`; and public `*.trycloudflare.com` quick tunnels are disabled by default. Two controls remain opt-in by necessity: `--require-attestation` / `--attestation-roots` (because emulators and non-GMS Android devices lack Google hardware attestation roots) and `--shell-allowlist` (because which leaf binaries are allowed depends on the host).
3. **Transport TLS vs. E2E key binding & first-pairing trust (TOFU):** Transport TLS validation depends on the address scope: **public / tunnel URLs** validate the outer HTTPS certificate against Android's **system CA trust store** (skipping TOFU on first pairing), while **private LAN addresses** validate the Master's self-signed certificate against your **pinned `ca.crt`**. At the application layer (`X-MASS-E2E: v1`), to stop a TLS-terminating proxy or MITM from swapping the server's E2E key, the Master signs `"MASS-E2E-KEY-V1\n" + e2e_public_key_pem` with `master.key` and returns `e2e_key_signature_b64` alongside `master.crt`; whenever `ca.crt` is pinned (imported manually or saved during pairing), the Android app verifies that `master.crt` is valid, chains to that pinned `ca.crt`, and carries `CN=mass-master`—refusing plaintext fallback. If you rely on first-use **LAN TOFU** instead of copying `ca.crt` manually, that initial pairing moment is the weakest point: prefer pasting `backend/certs/ca.crt` directly or verifying the Master CA SHA-256 fingerprint printed by `mass-cli device pair-code` out of band.
4. **6-digit pairing code protection:** A 6-digit code is valid for 60 seconds and single-use. To prevent brute-forcing (1-in-1,000,000 space), `/v1/device/pair` applies **both** per-IP rate limiting (`5 req/min/IP` default) and a global SQLite lockout that burns active codes immediately after **5 failed guesses** across any number of IPs.
5. **Dedicated per-node certificates (`CN=<node_id>`):** Never copy a single shared `node.crt`/`node.key` across multiple hosts—if one machine were compromised, it would hold every node's identity and weaken lateral-movement isolation. Issue a dedicated keypair and certificate per machine with `mass-cli node issue-cert --node-id <ID> --ip <IP>`. By default, the Master enforces `peer_cn == node_id` (`403 Forbidden` on mismatch) and checks the target node's `CN` on outbound mTLS connections.
6. **`--shell-allowlist` interpreter pitfall:** Putting shells or script interpreters (`bash`, `sh`, `powershell`, `pwsh`, `cmd`, `python*`, `perl*`, `ruby*`, `node`, `awk`, `env`, `xargs`, `sudo`, etc.) into `--shell-allowlist` effectively voids the restriction. List only specific leaf binaries (such as `systemctl`, `df`, `uptime`). `mass_node` enforces this by refusing interpreters and exec wrappers both at startup and at runtime by default.
7. **`sudo` passwords over the network:** The protocol still allows sending a `sudo` password for interactive convenience (protected inside the E2E envelope and zeroed from memory immediately after use), but this is not recommended in production. Prefer narrow `NOPASSWD:` entries in `/etc/sudoers.d/mass-node` scoped to only the exact commands you need.
8. **Ports & remote access:** Keep `8444` and `8445` LAN-only, and prefer Tailscale or WireGuard over forwarding `6277` on your router.
9. **SHA-256 verification caveat:** Verifying EUS scripts against `eus/SHA256SUMS.txt` hosted in the **same** GitHub Release catches corrupted downloads and third-party mirror tampering, not a compromised GitHub account that modifies both files together. Inspect the script before running it, check against a signed commit, or build directly from source.

For full threat-model details, flags, and revocation commands, see [SECURITY.md](SECURITY.md).

## Building from Source

### Linux & Raspberry Pi (x86_64 / ARM64)

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libssl-dev libsqlite3-dev nlohmann-json3-dev

cmake -S backend -B backend/build -DCMAKE_BUILD_TYPE=Release
cmake --build backend/build -j"$(nproc)"
ctest --test-dir backend/build --output-on-failure
```

For remote desktop capture and input injection on X11 hosts, also install `scrot`, `xdotool`, `wmctrl`, and `ffmpeg`.

### Windows (MSVC + vcpkg)

```powershell
vcpkg install openssl:x64-windows sqlite3:x64-windows nlohmann-json:x64-windows

cmake -S backend -B backend/build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build backend/build --config Release --parallel
ctest --test-dir backend/build -C Release --output-on-failure
```

### Android Client

Requires JDK 21 (or the JBR bundled with Android Studio) and the Android SDK:

```bash
cd android
./gradlew testDebugUnitTest assembleDebug
```

## Quick Start — 1-File Install & Manager (Recommended)

You do **not** need Visual Studio, `vcpkg`, CMake, Android Studio, or a full repo clone. Download the single **EUS** file for your OS from the [latest GitHub Release](https://github.com/Proffware/MASS-PORTAL/releases/latest) — it downloads the prebuilt binaries, verifies their SHA-256 against `SHA256SUMS.txt` (falling back to embedded source compile if offline/incompatible), generates TLS certs and `license.mass`, configures autostart, downloads the Android APK, and opens one interactive control menu:

- **Windows:** Double-click `MASS_EUS.bat` *(or run `MASS_EUS_v6.0.0.bat`)* — installs cleanly to `C:\MASS-Portal\backend` by default.
- **Linux / Raspberry Pi:**
  ```bash
  chmod +x MASS_EUS.sh && ./MASS_EUS.sh
  ```
  *(Installs cleanly to `~/mass-portal/backend` by default. Verify checksums first with `sha256sum -c SHA256SUMS.txt`.)*

### Manual Start (from a cloned repo)

### 1. Start the Master (plus local Node)

The launcher scripts handle compilation, X.509 v3 TLS/mTLS certificate generation, local `license.mass` generation, firewall rules, and service startup, then print a 6-digit pairing code and the Master CA's SHA-256 fingerprint:

> *Notes:*
> - **Node Capacity:** Base capacity starts at `16` nodes with **unlimited** fleet scaling enabled (no hard cap on registered nodes). The local offline Ed25519 machine-binding file is generated automatically on first run with no phone-home or cloud activation.
> - **About the `v3` script names:** The `v3` suffix in `start_mass_v3.{bash,bat}` and `setup_mass_node_v3.{bash,bat}` is kept strictly for backward compatibility with existing shortcuts, Windows Scheduled Tasks, and `systemd` units—it does **not** indicate the software version (`v5.3.0`, read dynamically from `backend/VERSION`).

- **Linux:**
  ```bash
  cd backend
  chmod +x start_mass_v3.bash && ./start_mass_v3.bash
  ```
- **Windows:**
  ```bat
  cd backend
  start_mass_v3.bat
  ```

### 2. Add Additional Nodes

Each node needs its own unique ECDSA P-256 certificate (`CN=<NODE_ID>`) signed by the Master's internal CA. No private keys are shipped in this repository.

1. On the Master host, issue a dedicated certificate bundle for the new machine:
   ```bash
   ./backend/build/mass-cli node issue-cert --node-id <NODE_ID> --ip <NODE_IP>
   ```
   *(Windows: `backend\build\Release\mass-cli.exe node issue-cert --node-id <NODE_ID> --ip <NODE_IP>`)*
2. Transfer the generated `certs/nodes/<NODE_ID>/{ca.crt,node.crt,node.key}` files into `backend/certs/` on that host over an **encrypted channel** (for example `scp` or SFTP, setting `chmod 600 node.key` on Linux), and **delete the `certs/nodes/<NODE_ID>/` copy from the Master** afterward so the Master does not retain every node's private key.
3. Run the node setup script with the matching `--node-id` and your Master's LAN or VPN address:
   - **Linux / Raspberry Pi:** `chmod +x setup_mass_node_v3.bash && ./setup_mass_node_v3.bash --node-id <NODE_ID> --master-ip <MASTER_IP>`
   - **Windows:** `setup_mass_node_v3.bat --node-id <NODE_ID> --master-ip <MASTER_IP>`

### 3. Pair the Android App

Open **Settings** in the Android app, set the Master URL (`https://<MASTER_IP>:6277`), paste `backend/certs/ca.crt` directly (or verify the Master CA SHA-256 fingerprint printed by `mass-cli device pair-code` instead of blind TOFU), and enter the 6-digit code.

## Further Reading

- [SECURITY.md](SECURITY.md) — Threat model, trust boundaries, default protections, and known limitations
- [EUS_v6.0.0_README.md](EUS_v6.0.0_README.md) — Detailed v6.0.0 changelog and Easy Update Script guide (also embedded in `MASS_EUS_v6.0.0.{sh,bat}`)
- [backend/starter_guide.md](backend/starter_guide.md) — Step-by-step setup, pairing, and daily administration
- [backend/README.md](backend/README.md) — Backend build options and `mass-cli` reference
- [CHANGELOG.md](CHANGELOG.md) — Release history
