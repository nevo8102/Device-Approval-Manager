# Changelog

## 1.0.0
- Initial release of Device Approval Security Gateway Add-on.
- Fail-closed async HTTP & WebSocket reverse proxy in front of Home Assistant.
- Multi-modal cryptographic device credentials:
  - Signed + PBKDF2-SHA256 hashed `HttpOnly` browser credentials with rotating session proofs.
  - Case-insensitive RFC-1123 160-bit base32 capability subdomains for Home Assistant Companion App over Cloudflare Tunnel.
  - Built-in ECDSA P-256 Private CA issuing `.p12` client certificates for direct/LAN Companion App mTLS.
- Instant active WebSocket termination on device revocation or rejection.
- Per-IP sliding-window rate limiting and HMAC-SHA256 + Timestamp + Nonce anti-replay Control API.
- Credential-loss heuristic detection and full SQLite WAL audit logging.
