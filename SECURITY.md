# Security Policy & Threat Model (Pre-Audit Alpha)

> **Warning (Pre-Audit Alpha):** MASS Portal (`mass_master`, `mass_node`, `mass-cli`, and the Android Portal client) is currently an **alpha release** and has not undergone an independent third-party security audit. If you deploy it on machines with sensitive data or expose it beyond a private LAN, apply least-privilege defaults and review the hardening guidance below carefully.

---

## 1. Threat Model & Trust Boundaries

MASS Portal splits traffic across two distinct trust boundaries so that a compromised client or worker node cannot trivially escalate across the entire fleet.

### Boundary A: Android Client <-> Master (`:6277`)
- **Transport & Pinning:** TLS 1.3 with CA certificate pinning (manually imported `ca.crt` or Trust-On-First-Use verification during initial pairing).
- **Per-Request Signed Nonces:** Every privileged request fetches a single-use 32-byte nonce (`/v1/auth/challenge`, 30-second TTL) and signs the request with an ECDSA P-256 key stored inside Android Keystore (StrongBox or TEE, gated by biometric/device credential when configured) via `X-MASS-Nonce` and `X-MASS-Signature`.
- **Application-Layer End-to-End Encryption (`X-MASS-E2E: v1`):** Payloads are encrypted using `ECDH P-256 + HKDF-SHA256 + AES-256-GCM`. Even if an intermediate proxy or tunnel edge terminates TLS, shell commands, `sudo` credentials, and command outputs remain unreadable to the proxy.

### Boundary B: Master (`:8444`) & IDE Client <-> `mass_node` (`:8445`)
- **Mutual TLS + `CN` Role Isolation:** All internal connections require TLS 1.3 mTLS signed by the cluster's internal CA. Beyond basic certificate chain checks, control endpoints validate the peer certificate's X.509 Common Name (`CN`): only authorized controller identities (`mass-master`, `mass-ide`, plus `mass-e2e-client` in test suites) may invoke control APIs. A stolen node certificate (`CN=<node_id>`) is rejected (`403 Forbidden`) if it attempts to dispatch actions on `:8444 /internal/nodes/action` or pivot laterally to another node's `:8445` port.
- **IDE Signing:** Desktop IDE clients (such as DynaMicPlato) pair mTLS with a DPAPI-protected persistent ECDSA P-256 key (`/internal/auth/challenge`) to sign every remote action through the Master rather than talking directly to `:8445`.
- **Node-Side Command Verification (`--require-cmd-sig`):** Nodes do not blindly trust the Master. With `--require-cmd-sig` enabled, `mass_node` verifies the originating phone or IDE's signature over the command payload and tracks used nonces locally to prevent replay.

---

## 2. Recommended Production Configuration

1. **Prefer a VPN over Router Port Forwarding:**
   - For remote access outside your local network, running over **Tailscale** or **WireGuard** is safer than opening ports on your router.
   - If you use Cloudflare Tunnel instead, keep public `*.trycloudflare.com` quick tunnels disabled (the default in v5.1.0). Use a Named Tunnel (`MASS_TUNNEL_TOKEN` stored in a `chmod 600` `certs/tunnel.env` file loaded via systemd `EnvironmentFile=`) together with Cloudflare Access service tokens (`--cf-access-client-id` / `--cf-access-client-secret`).
   - Point `cloudflared` at your internal CA with `--origin-ca-pool certs/ca.crt` instead of `--no-tls-verify`, and start `mass_master` with `--require-e2e`.

2. **Android Key Attestation & Biometrics:**
   - Enable `--require-attestation` (and `--attestation-roots` for device root chains) on `mass_master` to verify hardware-backed Android Keystore keys (`OID 1.3.6.1.4.1.11129.2.1.17`).
   - Keep a screen lock or biometric credential enabled on your Android device so Keystore signing keys remain protected by StrongBox/TEE and `BiometricPrompt`.

3. **Run Unprivileged & Avoid Passing `sudo` Passwords:**
   - Run Linux systemd services under a dedicated non-root user (`User=...`, `NoNewPrivileges=yes`, `PrivateTmp=yes`).
   - Rather than sending `sudo_password` over the network, grant narrow `NOPASSWD:` rules in `/etc/sudoers.d/mass-node` for only the specific commands you actually need, and restrict executable binaries with `mass_node --shell-allowlist ...`.

4. **Revoking Lost Devices or IDE Keys:**
   - Revoke a paired phone: `mass-cli --db mass_state.db device revoke`
   - Revoke a paired IDE key: `mass-cli --db mass_state.db ide revoke`

---

## 3. Reporting Vulnerabilities

If you find a security issue, please report it privately to the repository maintainer rather than opening a public GitHub issue. Include reproduction steps and affected versions/platforms if possible so it can be investigated and patched before disclosure.
