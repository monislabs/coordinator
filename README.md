# Monis Coordinator

[English](README.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/monislabs/coordinator/actions/workflows/ci.yml/badge.svg)](https://github.com/monislabs/coordinator/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go 1.25+](https://img.shields.io/badge/Go-1.25+-00ADD8.svg)](go.mod)

**`monis-coordinator`** is the official open-source, self-hosted peer-to-peer signaling and STUN discovery server for **[Monis](https://monislabs.com)** (native macOS companion + iOS/iPadOS remote desktop client).

It compiles to a single static Go binary (`< 15 MB` RAM footprint) with **zero media relay** and **NIST FIPS 203 / FIPS 204 post-quantum hybrid cryptography**: screen video, audio, input, terminal sessions, clipboard text, and file transfers flow directly peer-to-peer between your Apple devices using end-to-end DTLS-SRTP / SCTP encryption anchored by `X25519MLKEM768` key establishment and `ML-DSA-65 + Ed25519` dual signatures.

---

## Architecture Overview

```
┌──────────────────┐         TLS 1.3 WSS (/v1/ws)         ┌──────────────────┐
│   Monis on Mac   │◄─ ML-DSA-65 + Ed25519 Signed SDP/ICE ►│ Monis on iPhone  │
│    (Host Role)   │         + UDP :3478 STUN             │   (Client Role)  │
└────────┬─────────┘                                      └─────────┬────────┘
         │                                                          │
         └═══════ Direct End-to-End Encrypted P2P (DTLS-SRTP) ══════┘
            (X25519MLKEM768 Key Establishment + VideoToolbox + PTY)
```

- **Post-Quantum Hybrid Admission & Dual Signatures (`ML-DSA-65 + Ed25519`):** Only devices explicitly enrolled via single-use cryptographic invitations (or added by the operator) can register on `/v1/ws`. Enrolled devices pin both a 32-byte `Ed25519` anchor key and a 1,952-byte NIST FIPS 204 `ML-DSA-65` public key; both signatures are verified on registration, host invitation issuance, and every routed handshake/signaling envelope, while peers derive session and paired keys end-to-end using NIST FIPS 203 `X25519MLKEM768` (`ML-KEM-768 + X25519`).
- **Zero-Touch Bare-IP or Domain TLS:** Works out of the box on a bare public IPv4/IPv6 VPS without owning a domain. `quickstart` generates a pinned P-256 Root CA (`pinned_ca_der`) + 800-day leaf certificate embedded directly into your connection code—no manual trust profile installation on macOS or iOS. Public ACME / Let's Encrypt certificates are also supported.
- **Built-In RFC 5389 UDP STUN (`:3478/udp`):** Single-binary NAT `srflx` candidate discovery with zero external dependencies. Relay `Allocate` (`0x0003`) requests are immediately rejected with `403 Forbidden`.
- **Zero-Knowledge Optical Rendezvous:** Supports Monis Nebula Codes over cellular 4G/5G using short-lived ChaCha20-Poly1305 sealed rendezvous blobs that the coordinator cannot decrypt.

---

## Requirements & Firewall Ports

Any Linux VPS (`x86_64` or `arm64`, 512 MB+ RAM) or macOS host with a reachable IP address (public IPv4/IPv6, or private VPN/Tailscale IP).

Open two inbound ports in your cloud firewall / security group:

| Port | Protocol | Purpose |
| :--- | :--- | :--- |
| **`8443`** | **TCP** | TLS 1.2/1.3 WebSocket coordinator (`/v1/ws`) & health probe (`/healthz`) |
| **`3478`** | **UDP** | RFC 5389 STUN Binding responder for direct P2P hole-punching |

---

## Quick Start

### Option 1: 1-Line Automated Install (Recommended on Linux VPS)

Installs `monis-coordinator`, initializes TLS keys and `/var/lib/monis-coordinator/config.json`, enables the hardened `systemd` service (or Docker Compose fallback), verifies `/healthz`, and prints your ready-to-paste **Mac Connection Code**:

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash
```

Or install directly from GitHub Raw:

```bash
curl -fsSL https://raw.githubusercontent.com/monislabs/coordinator/main/scripts/install.sh | sudo bash
```

Using a custom DNS domain or custom ports:

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash -s -- --host coord.example.com --port 8443 --stun-port 3478
```

---

### Option 2: Docker Compose

Run as an unprivileged user (`65532:65532`) on a read-only root filesystem:

```bash
git clone https://github.com/monislabs/coordinator.git
cd coordinator

# 1. Build the local container image
docker compose -f deploy/docker-compose.yml build

# 2. Initialize PKI + config.json inside the persistent volume and print connection codes
#    (Replace YOUR_SERVER_IP with your server's public IPv4 or DNS domain, or omit --host to auto-detect)
docker compose -f deploy/docker-compose.yml run --rm coordinator \
  quickstart --host YOUR_SERVER_IP

# 3. Start the coordinator in the background
docker compose -f deploy/docker-compose.yml up -d

# 4. Verify health
curl -fsSk https://127.0.0.1:8443/healthz
# {"status":"ok"}
```

---

### Option 3: Build from Source (`Go 1.25+`)

```bash
git clone https://github.com/monislabs/coordinator.git
cd coordinator
make build

# Initialize state directory and print connection codes
./bin/monis-coordinator quickstart \
  --state-dir /var/lib/monis-coordinator \
  --host YOUR_SERVER_IP

# Start WSS coordinator (:8443/tcp) and STUN responder (:3478/udp)
./bin/monis-coordinator serve --state-dir /var/lib/monis-coordinator
```

---

## Connecting Your Mac & iPhone / iPad

1. **Enroll Your Mac:**
   - Copy the single-line **`[Mac Connection Code]`** (`{"version":1,"kind":"mac_server_invitation",...}`) printed by `quickstart`.
   - Open **Monis on Mac** -> **Settings** -> **Connection Service** -> **Self-Hosted**, paste the code, and click **Connect**.
2. **Pair Your iPhone or iPad:**
   - **Scan Nebula Code (Recommended):** Click **Add Device** on your Mac and scan the circular Nebula Code from **Monis on iPhone/iPad**. Your enrolled Mac automatically mints a pairing-bound client enrollment token over WSS—no second server command needed.
   - **Direct Client Code (Optional):** If enrolling a client device separately beforehand, paste **`[iPhone / iPad Connection Code]`** (`client_server_invitation`) in Monis on iPhone/iPad -> **Settings** -> **Connection Service** -> **Self-Hosted**.

> **Note on Expiration:** Connection codes are single-use and expire after **9 minutes 50 seconds** (`--ttl 590s`, max `10m`). Mint a fresh code anytime with `invite` below.

---

## Day-2 Administration & CLI Reference

### Mint New Connection Codes

```bash
# Mint a new single-use Mac host connection code
sudo monis-coordinator invite --role host

# Mint a new single-use iPhone / iPad client connection code
sudo monis-coordinator invite --role client

# List active/consumed invitations or revoke an unconsumed invitation
sudo monis-coordinator invite list
sudo monis-coordinator invite revoke --invitation-id <32-char-hex-id>
```

*(With Docker Compose, prefix commands with `sudo docker exec monis-coordinator`.)*

### Manage the Device Allowlist (Zero-Downtime Hot Reload)

Changes to `devices` and `enrollment_invitations` in `config.json` are protected by an advisory `flock` and hot-reloaded automatically—revoked devices are disconnected immediately without restarting the server:

```bash
# List admitted devices
sudo monis-coordinator allowlist list

# Revoke a device by its 64-character SHA-256 device_id
sudo monis-coordinator allowlist remove --device-id <64-char-hex-device-id>

# Pre-admit a device manually (ML-DSA-65 public key can be supplied now or auto-pinned on first verified connect)
sudo monis-coordinator allowlist add --public-key <base64-or-64-hex> [--pqc-public-key <base64>] --role host
```

### Bring Your Own Certificate (Let's Encrypt / Public CA)

When using a public domain with ACME / Let's Encrypt certificates, pass `--tls-cert` and `--tls-key` during `quickstart` and `serve`. `pinned_ca_der` is omitted automatically so clients validate against the system trust store, and renewed certificate files on disk are hot-reloaded without downtime:

```bash
sudo monis-coordinator quickstart \
  --state-dir /var/lib/monis-coordinator \
  --host coord.example.com \
  --tls-cert /etc/letsencrypt/live/coord.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/coord.example.com/privkey.pem
```

### Configuration & Health Verification

```bash
# Validate config.json, filesystem lock permissions, and X.509 SAN / validity chain offline
sudo monis-coordinator validate --state-dir /var/lib/monis-coordinator

# Export the secret-free public service profile JSON
sudo monis-coordinator export-profile --state-dir /var/lib/monis-coordinator --print-digest
```

---

## Repository Layout

```text
coordinator/
├── cmd/monis-coordinator/   # CLI entrypoint (quickstart, serve, invite, allowlist, validate, export-profile)
├── internal/
│   ├── auth/                # ML-DSA-65 + Ed25519 identities, challenge-response & HKDF-SHA256 enrollment proofs
│   ├── config/              # Atomic 0600 JSON persistence, flock, P-256 PKI generator & auto-renewal
│   ├── protocol/            # Canonical binary framing, wire envelopes & PublicServiceProfile
│   ├── rendezvous/          # Bounded zero-knowledge optical pairing rendezvous store
│   ├── server/              # TLS 1.2/1.3 WebSocket coordinator (/v1/ws, /healthz) & rate limiters
│   └── stun/                # Zero-dependency RFC 5389 UDP STUN Binding responder (:3478/udp)
├── deploy/                  # Production Docker Compose & hardened systemd unit
└── scripts/install.sh       # Idempotent 1-line Linux/macOS installer
```

## Security & License

- Security architecture and vulnerability reporting: see [SECURITY.md](SECURITY.md) (`security@monislabs.com`).
- Issue tracker for the Monis macOS & iOS apps: [monislabs/monis](https://github.com/monislabs/monis).
- Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Monis Labs LLC.
