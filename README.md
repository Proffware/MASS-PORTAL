# MASS Backend (`v5.1.0` — Linux & Windows, C++20 / CMake)

This directory contains the native C++20 server and node agent behind MASS Portal. It compiles cleanly on Linux (x86_64 and ARM64 / Raspberry Pi) and Windows (MSVC + vcpkg), providing fleet telemetry, persistent remote shells, remote desktop streaming (X11/Wayland and Win32 GDI+/SendInput), SHA-256 verified file transfers, and local LLM (**SI**) integration via Ollama.

## Ports

| Port | Binary | Protocol & Role |
| :--- | :--- | :--- |
| `6277` | `mass_master` | Android Portal HTTPS API (TLS 1.3, ECDSA P-256 + 30 s nonce + `X-MASS-E2E: v1`) |
| `8444` | `mass_master` | Internal Node & IDE Coordinator (TLS 1.3 mTLS + `CN` role isolation) |
| `8445` | `mass_node` | Node mTLS control endpoint (shell, remote desktop, file transfers, actions) |
| `11434` | Ollama *(optional)* | Local LLM runtime (`/api/tags`, `/api/ps`, `/api/generate`) |

> For off-LAN access, prefer connecting over a VPN like **Tailscale** or **WireGuard** rather than exposing these ports via router port forwarding.

## Quick Launch

### Windows

```bat
REM Start Master + local Node:
start_mass_v3.bat

REM Join an additional Windows Node (copy certs\ca.crt, node.crt, node.key from Master first):
setup_mass_node_v3.bat --master-ip <MASTER_IP>
```

### Linux & Raspberry Pi

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libssl-dev libsqlite3-dev nlohmann-json3-dev scrot xdotool wmctrl ffmpeg

chmod +x start_mass_v3.bash setup_mass_node_v3.bash scripts/mass_server.sh scripts/mass_node.sh
./start_mass_v3.bash

# Join an additional Linux Node (copy certs/ca.crt, node.crt, node.key from Master first):
./setup_mass_node_v3.bash --master-ip <MASTER_IP>
```

## Manual Build & Unit Tests

### Linux

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

To build with `-Werror` and ASan/UBSan enabled (as run in CI):

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=RelWithDebInfo -DMASS_WERROR=ON -DMASS_ENABLE_SANITIZERS=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure
```

### Windows (MSVC + vcpkg)

```powershell
vcpkg install openssl:x64-windows sqlite3:x64-windows nlohmann-json:x64-windows
cmake -S . -B build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

## Managing Devices & Keys (`mass-cli`)

```bash
# Generate a fresh 6-digit pairing code (valid for 60 seconds)
./build/mass-cli --db mass_state.db device pair-code

# Show paired device and cluster status
./build/mass-cli --db mass_state.db status

# Revoke a lost phone or IDE key
./build/mass-cli --db mass_state.db device revoke
./build/mass-cli --db mass_state.db ide revoke
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model and hardening flags (`--require-e2e`, `--require-cmd-sig`, `--require-attestation`, Named Cloudflare Tunnel, and `--shell-allowlist`).
