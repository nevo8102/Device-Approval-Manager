# Device Approval Manager — Security Architecture & Protocol Analysis

## 1. Why a Security Gateway Add-on + Custom Integration Architecture Is Mandatory

A Home Assistant Custom Integration (`custom_components/...`) runs *inside* Home Assistant Core's Python process. Relying on a Custom Integration alone for pre-authentication device blocking is fundamentally insecure:

1. **Fail-Open Startup Risk**: Home Assistant initializes `homeassistant.components.http` (`/auth/authorize`, `/auth/token`, `/api/websocket`, and frontend static files) independently of custom integrations. If a custom integration fails to load during an upgrade, Home Assistant remains completely reachable (**fail-open**).
2. **OAuth Flow Interference**: Mutating `/auth/*` middlewares inside `hass.http` breaks Home Assistant's internal OAuth2 state machine.

**Solution**: **Device Approval Manager** separates **Enforcement (Data Plane)** from **Administration (Control Plane)**:
- **Enforcement (`addons/device_approval_gateway`)**: A standalone async Python reverse-proxy security gateway that terminates every external and LAN request *before* Home Assistant sees a single packet. If the gateway or its database fails, it returns `503 Fail-Closed` and forwards nothing.
- **Administration (`custom_components/device_approval_manager`)**: Provides the admin-restricted `"Device Approval"` sidebar panel, persistent & actionable mobile notifications, Home Assistant services, and sensors, talking to the Gateway over an isolated internal port (`8098`) protected by `HMAC-SHA256 + Timestamp + Single-Use Nonce`.

---

## 2. Preventing Local IP Bypass

A reverse proxy only protects Home Assistant if clients cannot connect directly to `http://<lan-ip>:8123`.

- **Home Assistant OS / Supervised**: Setting `server_host: ["127.0.0.1", "172.30.32.1"]` in `configuration.yaml` binds Home Assistant Core exclusively to localhost and the internal `hassio` Docker bridge (`172.30.32.1`). Physical LAN interfaces (`192.168.x.x` on `eth0`/`wlan0`) do not listen on port `8123` at the OS socket level, while Supervisor health checks (`172.30.32.2 -> 172.30.32.1:8123`) continue functioning normally.
- **Home Assistant Container (Docker Compose)**: Removing host `ports:` from the `homeassistant` service and connecting `homeassistant`, `device_approval_gateway`, and `cloudflared` over an `internal: true` Docker network guarantees zero direct host/LAN exposure.

---

## 3. Protocol, Cloudflare Tunnel & Companion App Limitations

### 3.1 Home Assistant Companion App Cookie & Subpath Limitations
- On **Android** (`OkHttp` + `Chrome Custom Tabs`) and **iOS** (`URLSession` + `ASWebAuthenticationSession`), the onboarding OAuth browser **does not share its cookie jar** with background REST API, `/api/websocket`, and `/api/webhook/*` clients.
- The Companion App does **not** allow user-configured custom HTTP headers, and Home Assistant Core **does not support URL subpaths** (e.g., `/my-secret-path/`).

### 3.2 Cloudflare Tunnel TLS Termination
- Standard free **Cloudflare Tunnels** (`cloudflared` HTTP mode) terminate TLS at Cloudflare's edge. Client TLS certificates presented by a phone do not reach the origin container unless Cloudflare Zero Trust Edge mTLS is configured.
- On Apple devices (`iOS`/`macOS`), native Companion App WebSockets (`NSURLSession`) can fail TLS handshakes with certain RSA client certificates (`OSStatus -9800`), requiring **ECDSA P-256** keys.

### 3.3 Multi-Modal Cryptographic Device Identification
To protect **all** client types without relying on IP, MAC, or User-Agent strings:

1. **Web Browsers (External via Cloudflare Tunnel & Local LAN)**:
   - Issued a unique `device_id` (`dev_<uuid4>`) and 256-bit CSPRNG secret (`secrets.token_urlsafe(32)`).
   - Stored in an `HttpOnly; SameSite=Lax; Secure` cookie (`dam_device_cred`) signed with domain-separated `HMAC-SHA256`, paired with a rotating short-lived `dam_session_proof` cookie.
   - Server stores **only** `PBKDF2-HMAC-SHA256(pepper, secret, salt, 210_000 iterations)`.
   - Gateway **strips** `dam_device_cred` and `dam_session_proof` from the `Cookie` header before proxying upstream so Home Assistant never sees raw device credentials.
2. **Mobile Companion App over Free Cloudflare Tunnel**:
   - Admin clicks **Enroll Companion App** (or **Mobile App Credentials** on an approved device) to mint a unique **Wildcard Capability Subdomain**: `https://mob-<10hex_tag>-<32char_base32_secret>.<base_domain>`.
   - Uses lowercase RFC-4648 base32 (`160` bits of entropy, `47`-char label `<= 63` RFC-1123 limit) so DNS/HTTP case normalization never corrupts the secret.
   - Works natively with `OkHttp`, `URLSession`, OAuth `/auth/authorize`, `/api/websocket`, and Companion background webhooks when `*.<base_domain>` routes through Cloudflare Tunnel to the Gateway.
3. **Mobile Companion App over Direct/LAN TLS (`:8443`)**:
   - Built-in **ECDSA P-256 Private CA** issues password-protected PKCS#12 (`.p12`) client certificates (`CN=dev_<id>`).
   - Verified at the TLS socket (`ssl.CERT_OPTIONAL`) against the Gateway's Device Root CA **plus** real-time SQLite status and certificate serial lookup.

### 3.4 Third-Party Cloud Webhooks Limitation
External cloud services (e.g., Telegram, Stripe) hitting `/api/webhook/*` cannot hold interactive browser cookies or mTLS client certs. Rather than leaving `/api/webhook/*` unauthenticated (which would expose Home Assistant webhooks to the internet), the Gateway **fails closed** by default. If a third-party cloud service needs webhook access, create a dedicated capability subdomain for that integration or keep third-party integrations on outbound polling / Nabu Casa webhooks.

---

## 4. Threat Mitigation Summary

- **Replay Attacks**: Control API requests require `X-DAM-Timestamp` (`±60s` window), unique `X-DAM-Nonce` tracked in a bounded TTL cache, and `HMAC-SHA256` over `method + path_qs + timestamp + nonce + sha256(body)`. Pending gate label updates use single-use signed tokens.
- **Header Spoofing**: `Cf-Connecting-Ip` and `X-Forwarded-For` are ignored unless the immediate TCP socket peer IP matches `trusted_downstream_proxies`.
- **Active Session Revocation**: All proxied `/api/websocket` connections are indexed by `device_id`. Clicking **Revoke Access** or **Reject** immediately bumps `credential_epoch`, invalidates caches, clears mTLS serials, and closes live WebSockets (`code=4403`).
- **Credential-Loss Detection**: Unauthenticated requests never gain access via IP or User-Agent, but if coarse client profile + IP metadata matches a previously approved device (or presents a stale/corrupted cookie), the Gateway flags `credential_loss_suspected = true` to warn the administrator.
