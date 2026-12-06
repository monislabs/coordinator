<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/server-hero-en-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/server-hero-en-light.svg">
    <img alt="Monis Server" src="docs/assets/server-hero-en-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://github.com/monislabs/coordinator/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/monislabs/coordinator/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/License-Apache_2.0-2563EB.svg"></a>
  <a href="go.mod"><img alt="Go 1.25+" src="https://img.shields.io/badge/Go-1.25+-00ADD8.svg"></a>
  <a href="https://monislabs.com"><img alt="Website" src="https://img.shields.io/badge/Website-monislabs.com-0F172A.svg"></a>
</p>

**Monis Server** (`monis-server`) is the official open-source signaling and STUN discovery server for **[Monis](https://monislabs.com)**—native remote Mac access from iPhone, iPad, and Mac.

Monis works out of the box with the default connection service, so self-hosting is completely optional. Deploy **Monis Server** on your own Linux VPS or private network when you want device discovery and session handshakes hosted strictly on infrastructure you control. Compiled as a single static Go binary (`< 15 MB` memory footprint), it never relays or inspects your screen, audio, input, terminal sessions, clipboard, or files.

---

## How It Works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/server-architecture-en-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/server-architecture-en-light.svg">
    <img alt="Monis Server Architecture" src="docs/assets/server-architecture-en-light.svg" width="100%">
  </picture>
</p>

- **Direct Peer-to-Peer Media:** Once NAT discovery completes, desktop video, system audio, keyboard/trackpad events, native PTY terminal streams, and file transfers travel directly between your devices over end-to-end encrypted WebRTC (`DTLS-SRTP` / `SCTP`).
- **Closed Allowlist Admission:** Unrecognized devices cannot register on `/v1/ws`. Only devices admitted through a short-lived, single-use invitation code (or explicitly added by the administrator) are accepted.
- **Post-Quantum Hybrid Authentication:** Device registration and signaling envelopes use dual **NIST FIPS 204 (`ML-DSA-65 + Ed25519`)** signatures, while peers establish session keys end-to-end with **NIST FIPS 203 (`X25519MLKEM768`)** and a `256-bit` paired secret.
- **Bare-IP or Domain TLS with Zero Certificate Hassle:** Works immediately on a bare public IPv4/IPv6 server without buying a domain. `quickstart` generates a dedicated P-256 Root CA pinned inside your connection code—no manual trust profile installation on macOS or iOS. Public Let's Encrypt / ACME certificates are also supported.

---

## Quick Start in 3 Steps

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/server-workflow-en-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/server-workflow-en-light.svg">
    <img alt="3-Step Self-Hosting Workflow" src="docs/assets/server-workflow-en-light.svg" width="100%">
  </picture>
</p>

### Requirements & Firewall Ports

Any Linux server (`x86_64` or `arm64`, `512 MB+` RAM) or macOS host with a reachable public IPv4/IPv6 or private VPN/Tailscale IP. Open two inbound ports in your cloud firewall:

| Port | Protocol | Purpose |
| :--- | :--- | :--- |
| **`8443`** | **TCP** | TLS 1.2/1.3 WebSocket signaling (`/v1/ws`) and health check (`/healthz`) |
| **`3478`** | **UDP** | Built-in RFC 5389 STUN responder for direct P2P NAT hole-punching |

### Option 1: One-Line Automated Install (Recommended on Linux VPS)

Builds `monis-server`, initializes TLS keys and `/var/lib/monis-coordinator/config.json`, enables the hardened `systemd` service (or Docker Compose fallback), verifies `/healthz`, and prints your ready-to-paste **Mac Connection Code**:

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash
```

To bind a custom domain or custom ports:

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash -s -- --host coord.example.com --port 8443 --stun-port 3478
```

### Option 2: Docker Compose

Runs as an unprivileged user (`65532:65532`) on a read-only root filesystem:

```bash
git clone https://github.com/monislabs/coordinator.git monis-server
cd monis-server

# 1. Build the container image
docker compose -f deploy/docker-compose.yml build

# 2. Initialize PKI + config.json and print connection codes
#    (Omit --host to auto-detect public IPv4, or specify your IP / domain)
docker compose -f deploy/docker-compose.yml run --rm coordinator \
  quickstart --host YOUR_SERVER_IP

# 3. Start in the background and verify health
docker compose -f deploy/docker-compose.yml up -d
curl -fsSk https://127.0.0.1:8443/healthz
```

### Option 3: Build from Source (`Go 1.25+`)

```bash
git clone https://github.com/monislabs/coordinator.git monis-server
cd monis-server
make build

./bin/monis-server quickstart --state-dir /var/lib/monis-coordinator --host YOUR_SERVER_IP
./bin/monis-server serve --state-dir /var/lib/monis-coordinator
```

---

## Connecting Your Devices

1. **Connect Your Mac:**
   - Copy the single-line **`[Mac Connection Code]`** (`{"version":1,"kind":"mac_server_invitation",...}`) printed in your terminal.
   - Open **Monis on Mac -> Settings -> Connection Service -> Self-Hosted**, paste the code, and click **Connect**.
2. **Pair Your iPhone or iPad:**
   - **Recommended (Scan Pairing Code):** Click **Add Device** in Monis on your Mac and scan the circular Nebula Code from **Monis on iPhone or iPad**. Your enrolled Mac automatically authorizes the client on your self-hosted server during pairing—no second server command required.
   - **Optional (Separate Client Enrollment):** To admit an iPhone or iPad independently beforehand, paste **`[iPhone / iPad Connection Code]`** (`client_server_invitation`) in **Monis on iPhone/iPad -> Settings -> Connection Service -> Self-Hosted**.

> **Invitation Lifetime:** Connection codes are single-use and expire after **9 minutes 50 seconds** (`--ttl 590s`, max `10m`). Issue a fresh code anytime with `monis-server invite`.

---

## Administration & CLI Reference

*(Note: Both `monis-server` and `monis-coordinator` binary aliases are installed for backward compatibility. With Docker Compose, prefix commands with `sudo docker exec monis-coordinator`.)*

| Task | Command |
| :--- | :--- |
| Mint a new Mac host connection code | `sudo monis-server invite --role host` |
| Mint a new iPhone / iPad connection code | `sudo monis-server invite --role client` |
| List or revoke active invitations | `sudo monis-server invite list`<br>`sudo monis-server invite revoke --invitation-id <id>` |
| List admitted devices | `sudo monis-server allowlist list` |
| Revoke a device immediately (hot-reload, zero restart) | `sudo monis-server allowlist remove --device-id <64-hex-id>` |
| Validate config, permissions & TLS SAN chain offline | `sudo monis-server validate --state-dir /var/lib/monis-coordinator` |
| Export secret-free public service profile JSON | `sudo monis-server export-profile --state-dir /var/lib/monis-coordinator --print-digest` |

### Using Let's Encrypt / Public Domain Certificates

Supply `--tls-cert` and `--tls-key` during `quickstart` and `serve`. Renewed certificates on disk are reloaded automatically without restarting the service:

```bash
sudo monis-server quickstart \
  --state-dir /var/lib/monis-coordinator \
  --host coord.example.com \
  --tls-cert /etc/letsencrypt/live/coord.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/coord.example.com/privkey.pem
```

---

## Security Architecture Summary

| Layer | Mechanism | Guarantee |
| :--- | :--- | :--- |
| **Peer Key Establishment** | `X25519MLKEM768` (NIST FIPS 203) + `256-bit` Paired Key (`HKDF-SHA256`) | Harvest-now-decrypt-later resistance for session and paired keys |
| **Identity & Signaling** | `ML-DSA-65` (NIST FIPS 204) + `Ed25519` dual signatures | Tamper-evident admission and SDP/ICE routing with downgrade pinning |
| **Media & Control Plane** | Direct WebRTC `DTLS-SRTP` / `SCTP` (`a=fingerprint:sha-256` authenticated via `HMAC-SHA256(sessionKey)`) | End-to-end encrypted media; even a compromised coordinator cannot MITM |
| **Transport TLS** | TLS 1.2/1.3 with pinned ECDSA P-256 CA (`pinned_ca_der`) or public ACME CA | Strict origin and SAN verification on bare IPs and domains |
| **Server Persistence** | `0600` atomic writes + exclusive `flock` + hashed `SHA-256` invitation verifiers | Raw invitation secrets are never stored in `config.json` |

For full cryptographic details and vulnerability reporting, see **[SECURITY.md](SECURITY.md)**.

---

## Repository Structure

```text
.
├── cmd/
│   ├── monis-server/        # Primary CLI entrypoint
│   └── monis-coordinator/   # Backward-compatible CLI alias
├── internal/
│   ├── auth/                # ML-DSA-65 + Ed25519 identities, challenge-response & HKDF-SHA256 proofs
│   ├── cli/                 # quickstart, serve, invite, allowlist, validate & export-profile commands
│   ├── config/              # Atomic 0600 JSON persistence, flock, P-256 PKI & certificate auto-renewal
│   ├── protocol/            # Canonical binary transcripts, wire envelopes & PublicServiceProfile
│   ├── rendezvous/          # Bounded zero-knowledge optical pairing rendezvous store
│   ├── server/              # TLS 1.2/1.3 WebSocket signaling server (/v1/ws, /healthz) & rate limiters
│   └── stun/                # Zero-dependency RFC 5389 UDP STUN responder (:3478/udp)
├── deploy/                  # Hardened Docker Compose & systemd unit
└── scripts/install.sh       # Idempotent 1-line Linux/macOS installer
```

## Links & License

- **Monis Website:** [monislabs.com](https://monislabs.com)
- **App Feedback & Releases:** [github.com/monislabs/monis](https://github.com/monislabs/monis)
- **Security Policy:** [SECURITY.md](SECURITY.md) (`security@monislabs.com`)
- **License:** [Apache License 2.0](LICENSE) — Copyright 2026 Monis Labs LLC.
