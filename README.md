<img src="docs/assets/app-icon.png" width="64" height="64" alt="Monis Server">

# Monis Server

Self-hosted peer-to-peer signaling and RFC 5389 STUN discovery server for **[Monis Remote](https://github.com/monislabs/monis-remote)** — maintained by **[Monis Labs](https://github.com/monislabs)**.

[![CI](https://github.com/monislabs/coordinator/actions/workflows/ci.yml/badge.svg)](https://github.com/monislabs/coordinator/actions/workflows/ci.yml) · **English** · [简体中文](README.zh-CN.md) · [Monis Remote](https://github.com/monislabs/monis-remote) · [SECURITY.md](SECURITY.md) · [monislabs.com](https://monislabs.com) · [X (@monislabs)](https://x.com/monislabs)

---

Monis works across networks out of the box with its default connection service, so self-hosting is optional. Deploy **Monis Server** (`monis-server`) on your own Linux VPS or private network when you want device admission and session handshakes hosted strictly on infrastructure you control.

Compiled as a single static Go binary (`< 15 MB` RSS), `monis-server` handles authenticated signaling and UDP NAT discovery only—it never relays, decrypts, or stores screen video, audio, input, PTY terminal streams, clipboard data, or files.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-en-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-en-light.svg">
  <img alt="Monis Server Architecture" src="docs/assets/architecture-en-light.svg" width="100%">
</picture>

- **Direct Peer-to-Peer Data Plane:** Once NAT discovery completes, desktop video, system audio, keyboard/trackpad events, native PTY terminal streams, and file transfers flow directly between your devices over end-to-end encrypted WebRTC (`DTLS-SRTP` / `SCTP`).
- **Closed Allowlist Admission:** Unrecognized devices cannot register on `/v1/ws`. Only devices admitted via a short-lived, single-use invitation code (or explicitly added by the administrator) are accepted.
- **Post-Quantum Hybrid Cryptography:** Device registration and signaling envelopes use dual **NIST FIPS 204 (`ML-DSA-65 + Ed25519`)** signatures, while peers establish session keys end-to-end with **NIST FIPS 203 (`X25519MLKEM768`)** and a `256-bit` paired secret.
- **Bare-IP or Domain TLS:** Works immediately on a bare public IPv4/IPv6 server without a domain name. `quickstart` generates a dedicated ECDSA P-256 Root CA pinned inside the connection code—no manual trust profile installation on macOS or iOS. Public Let's Encrypt / ACME certificates are also supported.

## Quick Start

### Firewall Ports

Any Linux host (`x86_64` or `arm64`, `512 MB+` RAM) or macOS host with a reachable public IPv4/IPv6 or private VPN/Tailscale IP. Open two inbound ports:

| Port | Protocol | Purpose |
| :--- | :--- | :--- |
| **`8443`** | **TCP** | TLS 1.2/1.3 WebSocket signaling (`/v1/ws`) and health check (`/healthz`) |
| **`3478`** | **UDP** | Built-in RFC 5389 STUN responder for direct P2P NAT hole-punching |

### Option 1: Automated Linux Install (Recommended)

Builds `monis-server`, initializes TLS keys and `/var/lib/monis-coordinator/config.json`, enables the hardened `systemd` unit (or Docker Compose fallback), verifies `/healthz`, and prints your ready-to-paste **Mac Connection Code**:

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash
```

To bind a custom domain or non-default ports:

```bash
curl -fsSL https://monislabs.com/selfhost.sh | sudo bash -s -- --host coord.example.com --port 8443 --stun-port 3478
```

### Option 2: Docker Compose

Runs as unprivileged user `65532:65532` on a read-only root filesystem:

```bash
git clone https://github.com/monislabs/coordinator.git monis-server
cd monis-server

docker compose -f deploy/docker-compose.yml build
docker compose -f deploy/docker-compose.yml run --rm coordinator quickstart --host YOUR_SERVER_IP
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

## Connecting Your Devices

1. **Enroll Your Mac:** Copy the single-line `[Mac Connection Code]` (`{"version":1,"kind":"mac_server_invitation",...}`) printed by the installer, open **Monis on Mac -> Settings -> Connection Service -> Self-Hosted**, paste the code, and click **Connect**.
2. **Pair Your iPhone or iPad:**
   - **Scan Pairing Code (Recommended):** Click **Add Device** in Monis on your Mac and scan the pairing code from **Monis on iPhone or iPad**. Your enrolled Mac authorizes the client on your self-hosted server during pairing—no second server command needed.
   - **Separate Client Enrollment (Optional):** To enroll a mobile device independently beforehand, paste `[iPhone / iPad Connection Code]` (`client_server_invitation`) in **Monis on iPhone/iPad -> Settings -> Connection Service -> Self-Hosted**.

> Connection codes are single-use and expire after **9 minutes 50 seconds** (`--ttl 590s`, max `10m`). Mint a fresh code anytime with `monis-server invite`.

## CLI Reference

*(Both `monis-server` and `monis-coordinator` binary names are installed. With Docker Compose, prefix commands with `sudo docker exec monis-coordinator`.)*

| Operation | Command |
| :--- | :--- |
| Issue a Mac host connection code | `sudo monis-server invite --role host` |
| Issue an iPhone / iPad connection code | `sudo monis-server invite --role client` |
| List or revoke active invitations | `sudo monis-server invite list`<br>`sudo monis-server invite revoke --invitation-id <id>` |
| List admitted devices | `sudo monis-server allowlist list` |
| Revoke a device immediately (hot-reload, zero restart) | `sudo monis-server allowlist remove --device-id <64-hex-id>` |
| Validate config, permissions & TLS SAN chain offline | `sudo monis-server validate --state-dir /var/lib/monis-coordinator` |
| Export secret-free public service profile JSON | `sudo monis-server export-profile --state-dir /var/lib/monis-coordinator --print-digest` |

### Let's Encrypt / Public ACME Certificates

Pass `--tls-cert` and `--tls-key` during `quickstart` and `serve`. Renewed certificates on disk are reloaded automatically without restarting the service:

```bash
sudo monis-server quickstart \
  --state-dir /var/lib/monis-coordinator \
  --host coord.example.com \
  --tls-cert /etc/letsencrypt/live/coord.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/coord.example.com/privkey.pem
```

## Security Summary

| Layer | Mechanism | Guarantee |
| :--- | :--- | :--- |
| **Peer Key Establishment** | `X25519MLKEM768` (NIST FIPS 203) + `256-bit` Paired Key (`HKDF-SHA256`) | Harvest-now-decrypt-later resistance for session and paired keys |
| **Identity & Signaling** | `ML-DSA-65` (NIST FIPS 204) + `Ed25519` dual signatures | Tamper-evident admission and SDP/ICE routing with downgrade pinning |
| **Media & Control Plane** | Direct WebRTC `DTLS-SRTP` / `SCTP` (`a=fingerprint:sha-256` authenticated via `HMAC-SHA256(sessionKey)`) | End-to-end encrypted media; even a compromised coordinator cannot MITM |
| **Transport TLS** | TLS 1.2/1.3 with pinned ECDSA P-256 CA (`pinned_ca_der`) or public ACME CA | Strict origin and SAN verification on bare IPs and domains |
| **Server Persistence** | `0600` atomic writes + exclusive `flock` + hashed `SHA-256` invitation verifiers | Raw invitation secrets are never stored in `config.json` |

See **[SECURITY.md](SECURITY.md)** for full protocol details and vulnerability disclosure.

## Repository Layout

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
└── scripts/install.sh       # Idempotent Linux/macOS installer
```

## License

[Apache License 2.0](LICENSE) — Open-source infrastructure for [Monis Remote](https://github.com/monislabs/monis-remote) · Maintained by [Monis Labs](https://github.com/monislabs) ([@monislabs](https://x.com/monislabs)) · © 2026 Monis Labs LLC · Albuquerque, NM.
