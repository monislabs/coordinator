# Security Policy & Cryptographic Architecture

## Zero-Media-Relay Architecture

`monis-coordinator` is a strictly **signaling-only and STUN hole-punching** coordinator for [Monis](https://monislabs.com). By design, it **never** relays, decrypts, inspects, or stores screen video, audio, keyboard/trackpad events, PTY terminal streams, clipboard items, or transferred files:

1. **Authenticated Control Signaling (`/v1/ws` over TLS 1.2/1.3):** Routes bounded, Ed25519-signed handshake and WebRTC SDP/ICE signaling envelopes (`<= 192 KiB`) between explicitly admitted devices.
2. **Direct NAT Discovery (`:3478/udp` RFC 5389 STUN):** Answers unauthenticated RFC 5389 `Binding` (`0x0001`) requests with `XOR-MAPPED-ADDRESS` + `FINGERPRINT` so peers discover their server-reflexive (`srflx`) UDP addresses in 1 RTT. Relay `Allocate` (`0x0003`) requests are immediately rejected with `403 Forbidden`.
3. **End-to-End Encrypted Peer-to-Peer Media:** Once ICE candidates are exchanged, your Mac and iPhone/iPad establish a direct peer-to-peer DTLS-SRTP / SCTP session authenticated by a paired pre-shared key (`PSK`) stored exclusively in each device's Apple Keychain.

Even a fully compromised coordinator host cannot decrypt an active screen session, forge a pairing approval without the 6-digit human verification step on your Mac, or impersonate a previously paired device.

## Closed Allowlist & Device Admission Model

Self-hosted coordinators operate in **fail-closed allowlist mode**:

- **No Open Registration:** Unrecognized Ed25519 public keys are rejected before entering the signaling loop.
- **One-Way Invitation Verifiers:** When `monis-coordinator quickstart` or `monis-coordinator invite` mints a single-use connection code (`mac_server_invitation` or `client_server_invitation`, default TTL `9m50s`, maximum `10m`), `config.json` persists **only** a domain-separated `SHA-256` verifier (`verifier_sha256`) of an `HKDF-SHA256` redemption token. Neither `token_secret` nor `redemption_token` is ever written to server configuration.
- **Challenge-Bound Enrollment & Registration:** Every `/v1/ws` connection begins with a fresh 32-byte `crypto/rand` challenge bound to the deployment's `audience`, `deployment_id`, `canonical_origin`, and `profile_digest`.
- **Hot-Reload Revocation:** Removing a device via `monis-coordinator allowlist remove` updates `config.json` atomically (`0600` temp file + `fsync` + `rename` under an exclusive `flock`) and drops revoked peers on the next admission reload without restarting the daemon.

## Pinned Root CA TLS (`pinned_ca_der`)

For bare-IPv4/IPv6 VPS deployments where public ACME certificates are impractical, `monis-coordinator quickstart` generates a dedicated local PKI inside `/var/lib/monis-coordinator`:

- **10-Year ECDSA P-256 Root CA (`ca.pem` / `ca-key.pem` `0600`):** Embedded as `pinned_ca_der` inside `PublicServiceProfile` and bound into `profile_digest` (`SHA-256`), enabling native `SecTrust` anchor pinning in Monis on macOS and iOS without installing system-wide trust profiles.
- **800-Day ECDSA P-256 Server Leaf (`tls-cert.pem` / `tls-key.pem` `0600`):** Issued with exact IP or DNS Subject Alternative Names (`SAN`) and `<= 825` days validity as required by Apple `SecPolicyCreateSSL`, with automatic renewal when fewer than 30 days remain.

Operators running behind a public domain may alternatively supply Let's Encrypt or enterprise certificates via `--tls-cert` and `--tls-key`.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Email vulnerability reports to **[security@monislabs.com](mailto:security@monislabs.com)** with:

- Affected version or commit SHA
- Minimal reproduction steps or proof-of-concept
- Expected vs. observed security boundary behavior

We acknowledge reports within **48 hours** and coordinate disclosure once a fix is released.
