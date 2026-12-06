# Security Policy & Cryptographic Architecture

## Zero-Media-Relay & Post-Quantum Hybrid Architecture

**Monis Server** (`monis-server` / `monis-coordinator`) is a strictly **signaling-only and STUN hole-punching** server for [Monis](https://monislabs.com). By design, it **never** relays, decrypts, inspects, or stores screen video, system audio, keyboard/trackpad events, PTY terminal streams, clipboard items, or transferred files:

1. **Post-Quantum Hybrid Control Signaling (`/v1/ws` over TLS 1.2/1.3):** Routes bounded handshake and WebRTC SDP/ICE signaling envelopes (`<= 192 KiB`) signed with **NIST FIPS 204 `ML-DSA-65` (`3,309 B`) + `Ed25519` (`64 B`)** dual signatures between explicitly admitted devices. When a peer advertises an `ML-DSA-65` identity, both signatures must verify over the identical canonical binary transcript; tampering with or stripping either signature fails closed.
2. **End-to-End Hybrid Key Establishment (`X25519MLKEM768`):** On `macOS 26+` and `iOS/iPadOS 26+`, peers combine ephemeral `X25519` ECDH with **NIST FIPS 203 `ML-KEM-768`** (`1,184 B` encapsulation key / `1,088 B` ciphertext -> `64 B` combined IKM) salted by the `256-bit` pairing bootstrap secret or paired pre-shared key (`PSK`) via domain-separated `HKDF-SHA256` (`sessionKey` and `pairedKey`). Unpinned legacy `macOS 14.4 / 15` hosts or clients interoperate cleanly via `X25519 + Ed25519 + 256-bit PSK`, while Optical Nebula Codes carry `256-bit` pairing entropy (`128-bit` post-quantum security under Grover's bound) and `ChaCha20-Poly1305` `256-bit` AEAD rendezvous payloads.
3. **Direct NAT Discovery (`:3478/udp` RFC 5389 STUN):** Answers unauthenticated RFC 5389 `Binding` (`0x0001`) requests with `XOR-MAPPED-ADDRESS` + `FINGERPRINT` so peers discover their server-reflexive (`srflx`) UDP addresses in 1 RTT. Relay `Allocate` (`0x0003`) requests are immediately rejected with `403 Forbidden`.
4. **End-to-End Encrypted Peer-to-Peer Media (`DTLS-SRTP` / `SCTP`):** Once ICE candidates are exchanged, peers establish a direct peer-to-peer WebRTC `DTLS-SRTP` / `SCTP` session. Each endpoint's ephemeral DTLS certificate digest (`a=fingerprint:sha-256`) inside the SDP offer and answer is authenticated end-to-end by `HMAC-SHA256(sessionKey)` (derived from `X25519 + ML-KEM-768 + 256-bit paired key`) and dual `ML-DSA-65 + Ed25519` signatures. Long-term device signing keys and `256-bit` paired secrets remain exclusively in device-local protected storage (**Apple Keychain** with `ThisDeviceOnly` protection on iOS/iPadOS, and **`0700`/`0600` permission-restricted local Application Support storage** on macOS)—preventing any MITM certificate substitution even if the signaling server were completely compromised.

Even a fully compromised signaling host cannot decrypt an active screen session, forge a pairing approval without the 6-digit human verification step on your Mac, or impersonate a previously paired device.

## Closed Allowlist, PQC Key Pinning & Device Admission Model

Self-hosted deployments operate in **fail-closed allowlist mode**:

- **No Open Registration:** Unrecognized public keys are rejected before entering the signaling loop.
- **Downgrade-Proof `ML-DSA-65` Pinning:** Enrollment persists both the device's `32-byte` `Ed25519` anchor key and `1,952-byte` `ML-DSA-65` public key in `config.json`. Pre-PQC `Ed25519`-only allowlist entries seamlessly pin the device's `ML-DSA-65` public key upon its first verified hybrid connection and reject any subsequent `ML-DSA-65` stripping or key mismatch.
- **One-Way Invitation Verifiers:** When `monis-server quickstart` or `monis-server invite` mints a single-use connection code (`mac_server_invitation` or `client_server_invitation`, default TTL `9m50s`, maximum `10m`), `config.json` persists **only** a domain-separated `SHA-256` verifier (`verifier_sha256`) of an `HKDF-SHA256` redemption token. Neither `token_secret` nor `redemption_token` is ever written to server configuration.
- **Challenge-Bound Enrollment & Registration:** Every `/v1/ws` connection begins with a fresh 32-byte `crypto/rand` challenge bound to the deployment's `audience`, `deployment_id`, `canonical_origin`, `profile_digest`, `Ed25519` public key, and (when present) `ML-DSA-65` public key.
- **Hot-Reload Revocation:** Removing a device via `monis-server allowlist remove` updates `config.json` atomically (`0600` temp file + `fsync` + `rename` under an exclusive `flock`) and disconnects revoked peers on the next admission reload without restarting the daemon.

## Pinned Root CA TLS (`pinned_ca_der`)

For bare-IPv4/IPv6 VPS deployments where public ACME certificates are impractical, `monis-server quickstart` generates a dedicated local PKI inside `/var/lib/monis-coordinator`:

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
