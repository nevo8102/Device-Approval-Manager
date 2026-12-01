"""Fail-closed async HTTP & WebSocket Security Gateway reverse proxy."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from http.cookies import SimpleCookie
import logging
import secrets
from typing import Any

import aiohttp
from aiohttp import WSMsgType, web

from .config import GatewayConfig
from .crypto import (
    DeviceCertificateAuthority,
    ReplayGuard,
    SecretHasher,
    TokenSigner,
    generate_browser_secret,
    generate_device_id,
    parse_subdomain_host,
)
from .ha_notifier import SupervisorNotifier
from .rate_limiter import SlidingWindowRateLimiter
from .storage import (
    DeviceStorage,
    compute_client_profile_sig,
    derive_friendly_device_name,
    sanitize_device_name,
)
from .templates import (
    render_blocked_page,
    render_fail_closed_page,
    render_pending_page,
    security_headers,
)

_LOGGER = logging.getLogger(__name__)

COOKIE_DEVICE_CRED = "dam_device_cred"
COOKIE_SESSION_PROOF = "dam_session_proof"

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

SCANNER_PATH_PREFIXES = (
    "/.env",
    "/.git",
    "/wp-admin",
    "/wp-login",
    "/phpmyadmin",
    "/cgi-bin",
    "/actuator",
    "/vendor/phpunit",
)


@dataclass(slots=True)
class AuthOutcome:
    """Result of evaluating incoming device credentials."""

    authenticated: bool
    status: str  # approved | pending | rejected | revoked | unregistered
    device: dict[str, Any] | None = None
    auth_method: str = "none"
    rotate_session_proof: bool = False
    stale_device_id: str = ""


class SecurityGatewayProxy:
    """Enforces cryptographic device approval in front of Home Assistant HTTP & WebSockets."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        storage: DeviceStorage,
        hasher: SecretHasher,
        signer: TokenSigner,
        ca: DeviceCertificateAuthority,
        notifier: SupervisorNotifier,
    ) -> None:
        self.config = config
        self.storage = storage
        self.hasher = hasher
        self.signer = signer
        self.ca = ca
        self.notifier = notifier

        self._general_limiter = SlidingWindowRateLimiter(
            limit=config.rate_limit_requests_per_minute, window_seconds=60.0
        )
        self._unauth_limiter = SlidingWindowRateLimiter(
            limit=config.rate_limit_unauth_per_minute, window_seconds=60.0
        )
        self._enroll_limiter = SlidingWindowRateLimiter(
            limit=config.rate_limit_enrollments_per_15min, window_seconds=900.0
        )
        self._gate_replay = ReplayGuard(window_seconds=900)
        self._session: aiohttp.ClientSession | None = None
        # device_id -> set of active downstream WebSocketResponse objects
        self._active_ws: dict[str, set[web.WebSocketResponse]] = {}
        self._simulate_failure: bool = False

    async def start_client_session(self) -> None:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(limit=256)
            self._session = aiohttp.ClientSession(
                connector=connector,
                auto_decompress=False,
                cookie_jar=aiohttp.DummyCookieJar(),
            )

    async def close_client_session(self) -> None:
        for dev_id in list(self._active_ws.keys()):
            await self.disconnect_device(dev_id, reason="Gateway shutting down")
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    def active_websocket_counts(self) -> dict[str, int]:
        return {dev_id: len(conns) for dev_id, conns in self._active_ws.items() if conns}

    async def disconnect_device(self, device_id: str, reason: str = "Device access revoked") -> int:
        """Immediately terminate all live WebSockets belonging to a revoked/rejected device."""
        conns = list(self._active_ws.pop(device_id, ()))
        closed = 0
        for ws in conns:
            if not ws.closed:
                try:
                    await ws.close(code=4403, message=reason.encode("utf-8")[:120])
                    closed += 1
                except Exception:  # noqa: BLE001
                    pass
        return closed

    def create_app(self) -> web.Application:
        app = web.Application(client_max_size=64 * 1024 * 1024)
        app.router.add_get("/__device_approval/status", self._handle_gate_status)
        app.router.add_post("/__device_approval/label", self._handle_gate_label)
        app.router.add_route("*", "/{tail:.*}", self._handle_entry)
        return app

    def resolve_client_ip(self, request: web.Request) -> str:
        """Extract real client IP; trust forwarding headers ONLY from trusted_downstream_proxies."""
        peer = request.remote or "0.0.0.0"
        if not self.config.is_trusted_proxy(peer):
            return peer

        cf_ip = request.headers.get("Cf-Connecting-Ip", "").strip()
        if cf_ip:
            return cf_ip[:64]

        xff = request.headers.get("X-Forwarded-For", "").strip()
        if xff:
            first_hop = xff.split(",")[0].strip()
            if first_hop:
                return first_hop[:64]

        return peer

    @staticmethod
    def _is_secure_request(request: web.Request, trusted_proxy: bool) -> bool:
        if request.secure:
            return True
        if trusted_proxy:
            proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
            if proto == "https":
                return True
        return False

    @staticmethod
    def _wants_html(request: web.Request) -> bool:
        if request.headers.get("Upgrade", "").lower() == "websocket":
            return False
        if request.path.startswith("/api/"):
            return False
        accept = request.headers.get("Accept", "").lower()
        return "text/html" in accept or request.path in ("/", "/auth/authorize")

    @staticmethod
    def _should_auto_enroll(request: web.Request) -> bool:
        path_lower = request.path.lower()
        if any(path_lower.startswith(prefix) for prefix in SCANNER_PATH_PREFIXES):
            return False
        if path_lower in ("/favicon.ico", "/robots.txt"):
            return False
        ua_lower = request.headers.get("User-Agent", "").lower()
        if "homeassistant" in ua_lower or "home assistant" in ua_lower:
            return True
        if request.method in ("GET", "HEAD") and (
            request.path in ("/", "/auth/authorize", "/onboarding.html")
            or "text/html" in request.headers.get("Accept", "").lower()
        ):
            return True
        return False

    async def authenticate_request(self, request: web.Request, client_ip: str) -> AuthOutcome:
        """Verify mTLS client cert, capability subdomain, or signed PBKDF2 cookie."""
        if self._simulate_failure:
            raise RuntimeError("Simulated authentication subsystem failure")

        # 1. Check verified mTLS client certificate on TLS socket
        if request.transport is not None:
            peercert = request.transport.get_extra_info("peercert")
            peer_identity = DeviceCertificateAuthority.extract_verified_peer_identity(peercert)
            if peer_identity is not None:
                dev_id, serial_hex = peer_identity
                device = await self.storage.get_device_internal(dev_id)
                if device is None:
                    await self.storage.log_security_event(
                        severity="WARNING",
                        event_type="UNKNOWN_MTLS_CERT",
                        device_id=dev_id,
                        ip_address=client_ip,
                        details=f"Unknown mTLS certificate CN={dev_id} serial={serial_hex}",
                    )
                    return AuthOutcome(False, "revoked", None, "mtls_cert")
                expected_serial = (device.get("mtls_serial_hex") or "").lower().lstrip("0") or ""
                if device["status"] == "approved" and expected_serial and expected_serial == serial_hex:
                    return AuthOutcome(True, "approved", device, "mtls_cert")
                return AuthOutcome(False, device["status"], device, "mtls_cert", stale_device_id=dev_id)

        # 2. Check Capability Subdomain (mob-<tag>-<secret>.<base_domain>)
        if self.config.base_domain:
            parsed_sub = parse_subdomain_host(request.headers.get("Host", ""), self.config.base_domain)
            if parsed_sub is not None:
                tag, sub_secret = parsed_sub
                device = await self.storage.get_device_by_subdomain_tag(tag)
                if device is None:
                    await self.storage.log_security_event(
                        severity="WARNING",
                        event_type="INVALID_CAPABILITY_SUBDOMAIN",
                        ip_address=client_ip,
                        details=f"Unknown capability subdomain tag={tag}",
                    )
                    return AuthOutcome(False, "rejected", None, "mobile_subdomain")

                valid_sub = await asyncio.to_thread(
                    self.hasher.verify_secret,
                    device_id=device["device_id"],
                    epoch=int(device["credential_epoch"]),
                    secret=sub_secret,
                    salt_hex=device["subdomain_salt"],
                    expected_hash_hex=device["subdomain_hash"],
                )
                if not valid_sub:
                    await self.storage.log_security_event(
                        severity="WARNING",
                        event_type="SUBDOMAIN_SECRET_MISMATCH",
                        device_id=device["device_id"],
                        ip_address=client_ip,
                        details="Capability subdomain secret failed verification",
                    )
                    return AuthOutcome(False, "rejected", device, "mobile_subdomain")

                if device["status"] == "approved":
                    return AuthOutcome(True, "approved", device, "mobile_subdomain")
                return AuthOutcome(False, device["status"], device, "mobile_subdomain")

        # 3. Check Signed + PBKDF2-Hashed Browser Cookie
        raw_cred = request.cookies.get(COOKIE_DEVICE_CRED)
        stale_device_id = ""
        if raw_cred:
            parsed_cookie = self.signer.parse_device_cookie(raw_cred)
            if parsed_cookie is None:
                await self.storage.log_security_event(
                    severity="WARNING",
                    event_type="TAMPERED_DEVICE_COOKIE",
                    ip_address=client_ip,
                    details="Invalid HMAC signature on dam_device_cred cookie",
                )
            else:
                device = await self.storage.get_device_internal(parsed_cookie.device_id)
                if device is not None:
                    epoch_matches = parsed_cookie.epoch == int(device["credential_epoch"])
                    secret_matches = await asyncio.to_thread(
                        self.hasher.verify_secret,
                        device_id=device["device_id"],
                        epoch=int(device["credential_epoch"]),
                        secret=parsed_cookie.secret,
                        salt_hex=device["secret_salt"],
                        expected_hash_hex=device["secret_hash"],
                    )
                    if not secret_matches:
                        await self.storage.log_security_event(
                            severity="WARNING",
                            event_type="CREDENTIAL_SECRET_MISMATCH",
                            device_id=device["device_id"],
                            ip_address=client_ip,
                            details="Cookie secret did not match stored PBKDF2 hash",
                        )
                        stale_device_id = device["device_id"]
                    elif device["status"] in ("rejected", "revoked") or not epoch_matches:
                        effective_status = (
                            device["status"] if device["status"] in ("rejected", "revoked") else "revoked"
                        )
                        return AuthOutcome(False, effective_status, device, "browser_cookie")
                    elif device["status"] == "pending":
                        return AuthOutcome(False, "pending", device, "browser_cookie")
                    elif device["status"] == "approved":
                        proof = self.signer.verify_session_proof(
                            request.cookies.get(COOKIE_SESSION_PROOF),
                            expected_device_id=device["device_id"],
                            expected_epoch=int(device["credential_epoch"]),
                            ttl_seconds=self.config.session_proof_ttl_seconds,
                        )
                        return AuthOutcome(
                            True,
                            "approved",
                            device,
                            "browser_cookie",
                            rotate_session_proof=(proof is None),
                        )

        return AuthOutcome(False, "unregistered", None, "none", stale_device_id=stale_device_id)

    def _set_cookie_securely(
        self,
        response: web.StreamResponse,
        *,
        name: str,
        value: str,
        max_age: int,
        secure: bool,
    ) -> None:
        response.set_cookie(
            name,
            value,
            max_age=max_age,
            path="/",
            httponly=True,
            secure=secure,
            samesite="Lax",
        )

    async def _handle_gate_status(self, request: web.Request) -> web.Response:
        """Return JSON approval status for a waiting pending browser."""
        client_ip = self.resolve_client_ip(request)
        allowed, retry_after = self._general_limiter.allow(client_ip)
        if not allowed:
            return web.json_response(
                {"error": "rate_limited"}, status=429, headers={"Retry-After": str(retry_after)}
            )

        try:
            outcome = await self.authenticate_request(request, client_ip)
            if outcome.device is None:
                return web.json_response({"status": "unregistered"}, status=403)

            token = request.query.get("t", "")
            ok, _ = self.signer.verify_gate_token(
                token,
                expected_device_id=outcome.device["device_id"],
                expected_purpose="status",
                replay_guard=None,  # Polling token valid up to max_age_seconds
                max_age_seconds=3600,
            )
            if not ok:
                return web.json_response({"error": "invalid_status_token"}, status=403)

            return web.json_response(
                {
                    "device_id": outcome.device["device_id"],
                    "status": outcome.status,
                },
                headers={"Cache-Control": "no-store"},
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("Fail-closed error in gate status endpoint: %s", err)
            return web.json_response({"error": "gateway_unavailable"}, status=503)

    async def _handle_gate_label(self, request: web.Request) -> web.Response:
        """Allow a pending device to submit a recognizable display name once per gate token."""
        client_ip = self.resolve_client_ip(request)
        allowed, retry_after = self._unauth_limiter.allow(client_ip)
        if not allowed:
            return web.json_response(
                {"error": "rate_limited"}, status=429, headers={"Retry-After": str(retry_after)}
            )

        try:
            outcome = await self.authenticate_request(request, client_ip)
            if outcome.device is None or outcome.status != "pending":
                return web.json_response({"error": "not_pending"}, status=403)

            form = await request.post()
            gate_token = str(form.get("gate_token", ""))
            proposed_name = str(form.get("device_name", ""))

            ok, reason = self.signer.verify_gate_token(
                gate_token,
                expected_device_id=outcome.device["device_id"],
                expected_purpose="rename",
                replay_guard=self._gate_replay,
                max_age_seconds=900,
            )
            if not ok:
                await self.storage.log_security_event(
                    severity="WARNING",
                    event_type="GATE_TOKEN_REJECTED",
                    device_id=outcome.device["device_id"],
                    ip_address=client_ip,
                    details=f"Gate label update rejected: {reason}",
                )
                return web.json_response({"error": f"Token rejected ({reason})"}, status=403)

            updated = await self.storage.rename_device(
                device_id=outcome.device["device_id"],
                new_name=sanitize_device_name(proposed_name, outcome.device["device_name"]),
            )
            return web.json_response(
                {"device_name": updated["device_name"] if updated else proposed_name}
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("Fail-closed error in gate label endpoint: %s", err)
            return web.json_response({"error": "gateway_unavailable"}, status=503)

    async def _handle_entry(self, request: web.Request) -> web.StreamResponse:
        """Top-level fail-closed security gate for all HTTP and WebSocket traffic."""
        trusted_proxy = self.config.is_trusted_proxy(request.remote)
        client_ip = self.resolve_client_ip(request)
        is_secure = self._is_secure_request(request, trusted_proxy)

        # Tier 1: Overall per-IP rate limit
        allowed, retry_after = self._general_limiter.allow(client_ip)
        if not allowed:
            await self._safe_log_event(
                severity="WARNING",
                event_type="RATE_LIMIT_EXCEEDED",
                ip_address=client_ip,
                details=f"General rate limit exceeded on {request.path}",
            )
            return web.json_response(
                {"error": "rate_limit_exceeded", "retry_after": retry_after},
                status=429,
                headers={"Retry-After": str(retry_after)},
            )

        try:
            outcome = await self.authenticate_request(request, client_ip)
            if outcome.authenticated and outcome.device is not None:
                await self.storage.record_allowed_access(
                    device_id=outcome.device["device_id"],
                    ip_address=client_ip,
                    auth_method=outcome.auth_method,
                    user_agent=request.headers.get("User-Agent", ""),
                    path=request.path,
                )
                if request.headers.get("Upgrade", "").lower() == "websocket":
                    return await self._proxy_websocket(
                        request,
                        device_id=outcome.device["device_id"],
                        client_ip=client_ip,
                        is_secure=is_secure,
                    )
                return await self._proxy_http(
                    request,
                    device=outcome.device,
                    client_ip=client_ip,
                    is_secure=is_secure,
                    rotate_session_proof=outcome.rotate_session_proof,
                )

            # Unauthenticated / Pending / Rejected / Revoked — NEVER proxy to Home Assistant!
            allowed_unauth, retry_unauth = self._unauth_limiter.allow(client_ip)
            if not allowed_unauth:
                await self.storage.log_security_event(
                    severity="WARNING",
                    event_type="UNAUTH_RATE_LIMIT_EXCEEDED",
                    ip_address=client_ip,
                    details=f"Unauthenticated rate limit exceeded on {request.path}",
                )
                return web.json_response(
                    {"error": "too_many_unauthenticated_requests"},
                    status=429,
                    headers={"Retry-After": str(retry_unauth)},
                )

            return await self._handle_unapproved(
                request=request,
                outcome=outcome,
                client_ip=client_ip,
                is_secure=is_secure,
            )

        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("CRITICAL gateway error; failing closed for %s: %s", client_ip, err)
            await self._safe_log_event(
                severity="CRITICAL",
                event_type="GATEWAY_FAIL_CLOSED",
                ip_address=client_ip,
                details=f"Internal verification failure on {request.path}: {type(err).__name__}",
            )
            csp_nonce = secrets.token_urlsafe(16)
            if self._wants_html(request):
                return web.Response(
                    text=render_fail_closed_page(csp_nonce),
                    status=503,
                    content_type="text/html",
                    headers=security_headers(csp_nonce),
                )
            return web.json_response(
                {"error": "security_gateway_unavailable", "fail_closed": True},
                status=503,
            )

    async def _safe_log_event(
        self, *, severity: str, event_type: str, ip_address: str, details: str
    ) -> None:
        try:
            await self.storage.log_security_event(
                severity=severity,
                event_type=event_type,
                ip_address=ip_address,
                details=details,
            )
        except Exception:  # noqa: BLE001
            pass

    async def _handle_unapproved(
        self,
        *,
        request: web.Request,
        outcome: AuthOutcome,
        client_ip: str,
        is_secure: bool,
    ) -> web.Response:
        csp_nonce = secrets.token_urlsafe(16)
        sec_hdrs = security_headers(csp_nonce)
        ua = request.headers.get("User-Agent", "")

        # Rejected or Revoked device
        if outcome.status in ("rejected", "revoked"):
            dev_id = outcome.device["device_id"] if outcome.device else ""
            if dev_id:
                await self.storage.record_blocked_attempt(
                    device_id=dev_id,
                    status=outcome.status,
                    ip_address=client_ip,
                    auth_method=outcome.auth_method,
                    user_agent=ua,
                    path=request.path,
                    details=f"Blocked {outcome.status} device",
                )
            if self._wants_html(request):
                return web.Response(
                    text=render_blocked_page(
                        device_id=dev_id, status=outcome.status, csp_nonce=csp_nonce
                    ),
                    status=403,
                    content_type="text/html",
                    headers=sec_hdrs,
                )
            return web.json_response(
                {"error": "device_access_denied", "status": outcome.status, "device_id": dev_id},
                status=403,
                headers={"Cache-Control": "no-store"},
            )

        # Already Pending device returning
        if outcome.status == "pending" and outcome.device is not None:
            dev = outcome.device
            await self.storage.record_blocked_attempt(
                device_id=dev["device_id"],
                status="pending",
                ip_address=client_ip,
                auth_method=outcome.auth_method,
                user_agent=ua,
                path=request.path,
                details="Pending device still awaiting admin decision",
            )
            if self._wants_html(request):
                rename_tok = self.signer.create_gate_token(
                    device_id=dev["device_id"], purpose="rename"
                )
                status_tok = self.signer.create_gate_token(
                    device_id=dev["device_id"], purpose="status"
                )
                return web.Response(
                    text=render_pending_page(
                        device_id=dev["device_id"],
                        device_name=dev["device_name"],
                        first_seen=dev["first_seen"],
                        rename_token=rename_tok,
                        status_token=status_tok,
                        csp_nonce=csp_nonce,
                        credential_loss_suspected=bool(dev.get("credential_loss_suspected")),
                    ),
                    status=403,
                    content_type="text/html",
                    headers=sec_hdrs,
                )
            return web.json_response(
                {
                    "error": "device_pending_approval",
                    "status": "pending",
                    "device_id": dev["device_id"],
                },
                status=403,
                headers={"Cache-Control": "no-store"},
            )

        # Brand-new unregistered request: block everything; enroll if human/app entry
        if not self._should_auto_enroll(request):
            await self.storage.log_security_event(
                severity="INFO",
                event_type="UNREGISTERED_PROBE_BLOCKED",
                ip_address=client_ip,
                details=f"Blocked unauthenticated {request.method} {request.path}",
            )
            return web.json_response(
                {"error": "unregistered_device_blocked"},
                status=403,
                headers={"Cache-Control": "no-store"},
            )

        allowed_enroll, retry_enroll = self._enroll_limiter.allow(client_ip)
        if not allowed_enroll:
            await self.storage.log_security_event(
                severity="WARNING",
                event_type="ENROLLMENT_RATE_LIMIT_EXCEEDED",
                ip_address=client_ip,
                details=f"Too many new device enrollment attempts from {client_ip}",
            )
            return web.json_response(
                {"error": "enrollment_rate_limit_exceeded", "retry_after": retry_enroll},
                status=429,
                headers={"Retry-After": str(retry_enroll)},
            )

        new_device_id = generate_device_id()
        raw_secret = generate_browser_secret()
        salt_hex, hash_hex = await asyncio.to_thread(self.hasher.hash_secret, raw_secret)
        profile_sig = compute_client_profile_sig(
            ua, request.headers.get("Sec-CH-UA-Platform", "")
        )
        friendly_name = derive_friendly_device_name(ua)

        created = await self.storage.create_pending_device(
            device_id=new_device_id,
            device_name=friendly_name,
            secret_salt=salt_hex,
            secret_hash=hash_hex,
            ip_address=client_ip,
            user_agent=ua,
            client_profile_sig=profile_sig,
            auth_method="browser_cookie",
            explicit_stale_device_id=outcome.stale_device_id,
            request_path=request.path,
        )

        # Optional belt-and-suspenders direct Supervisor notification
        if self._session is not None and self.notifier.is_active:
            asyncio.create_task(self.notifier.notify_new_pending_device(self._session, created))

        cookie_val = self.signer.create_device_cookie(
            device_id=new_device_id, secret=raw_secret, epoch=1
        )
        if self._wants_html(request):
            rename_tok = self.signer.create_gate_token(
                device_id=new_device_id, purpose="rename"
            )
            status_tok = self.signer.create_gate_token(
                device_id=new_device_id, purpose="status"
            )
            resp = web.Response(
                text=render_pending_page(
                    device_id=new_device_id,
                    device_name=created["device_name"],
                    first_seen=created["first_seen"],
                    rename_token=rename_tok,
                    status_token=status_tok,
                    csp_nonce=csp_nonce,
                    credential_loss_suspected=bool(created.get("credential_loss_suspected")),
                ),
                status=403,
                content_type="text/html",
                headers=sec_hdrs,
            )
        else:
            resp = web.json_response(
                {
                    "error": "device_pending_approval",
                    "status": "pending",
                    "device_id": new_device_id,
                },
                status=403,
                headers={"Cache-Control": "no-store"},
            )

        self._set_cookie_securely(
            resp,
            name=COOKIE_DEVICE_CRED,
            value=cookie_val,
            max_age=315_360_000,  # 10 years permanent device credential
            secure=is_secure,
        )
        return resp

    @staticmethod
    def _strip_gateway_cookies(raw_cookie_header: str | None) -> str:
        """Remove dam_* gateway cookies before forwarding upstream to Home Assistant."""
        if not raw_cookie_header:
            return ""
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie_header)
        except Exception:  # noqa: BLE001
            # Fallback manual filter if non-standard cookie chars exist
            kept = []
            for chunk in raw_cookie_header.split(";"):
                part = chunk.strip()
                if not part:
                    continue
                name = part.split("=", 1)[0].strip()
                if name not in (COOKIE_DEVICE_CRED, COOKIE_SESSION_PROOF):
                    kept.append(part)
            return "; ".join(kept)

        kept_pairs = [
            f"{k}={morsel.value}"
            for k, morsel in jar.items()
            if k not in (COOKIE_DEVICE_CRED, COOKIE_SESSION_PROOF)
        ]
        return "; ".join(kept_pairs)

    def _build_upstream_headers(
        self, request: web.Request, *, client_ip: str, is_secure: bool
    ) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in request.headers.items():
            k_low = k.lower()
            if k_low in HOP_BY_HOP_HEADERS or k_low in ("cookie", "x-forwarded-for", "x-forwarded-proto"):
                continue
            out[k] = v

        clean_cookies = self._strip_gateway_cookies(request.headers.get("Cookie"))
        if clean_cookies:
            out["Cookie"] = clean_cookies

        out["X-Forwarded-For"] = client_ip
        out["X-Forwarded-Proto"] = "https" if is_secure else "http"
        if "Host" in request.headers:
            out["Host"] = request.headers["Host"]
        return out

    async def _proxy_http(
        self,
        request: web.Request,
        *,
        device: dict[str, Any],
        client_ip: str,
        is_secure: bool,
        rotate_session_proof: bool,
    ) -> web.StreamResponse:
        assert self._session is not None
        upstream_url = f"{self.config.upstream_ha_url}{request.rel_url}"
        headers = self._build_upstream_headers(request, client_ip=client_ip, is_secure=is_secure)
        body = await request.read() if request.can_read_body else None

        async with self._session.request(
            request.method,
            upstream_url,
            headers=headers,
            data=body,
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=120, connect=10),
        ) as upstream_resp:
            resp_headers: list[tuple[str, str]] = []
            for k, v in upstream_resp.headers.items():
                if k.lower() in HOP_BY_HOP_HEADERS or k.lower() == "content-length":
                    continue
                resp_headers.append((k, v))

            payload = await upstream_resp.read()
            downstream = web.Response(
                body=payload,
                status=upstream_resp.status,
                reason=upstream_resp.reason,
                headers=resp_headers,
            )
            if rotate_session_proof:
                proof_val = self.signer.create_session_proof(
                    device_id=device["device_id"],
                    epoch=int(device["credential_epoch"]),
                )
                self._set_cookie_securely(
                    downstream,
                    name=COOKIE_SESSION_PROOF,
                    value=proof_val,
                    max_age=self.config.session_proof_ttl_seconds,
                    secure=is_secure,
                )
            return downstream

    async def _proxy_websocket(
        self,
        request: web.Request,
        *,
        device_id: str,
        client_ip: str,
        is_secure: bool,
    ) -> web.WebSocketResponse:
        assert self._session is not None
        protocols_hdr = request.headers.get("Sec-WebSocket-Protocol", "")
        protocols = [p.strip() for p in protocols_hdr.split(",") if p.strip()]

        downstream_ws = web.WebSocketResponse(
            protocols=protocols,
            heartbeat=30.0,
            max_msg_size=16 * 1024 * 1024,
        )
        await downstream_ws.prepare(request)

        ws_base = self.config.upstream_ha_url
        if ws_base.startswith("https://"):
            ws_base = "wss://" + ws_base[len("https://") :]
        elif ws_base.startswith("http://"):
            ws_base = "ws://" + ws_base[len("http://") :]
        upstream_ws_url = f"{ws_base}{request.rel_url}"

        headers = self._build_upstream_headers(request, client_ip=client_ip, is_secure=is_secure)
        # Remove Sec-WebSocket-* handshake headers managed by aiohttp ws_connect
        for ws_key in list(headers.keys()):
            if ws_key.lower().startswith("sec-websocket-"):
                headers.pop(ws_key, None)

        bucket = self._active_ws.setdefault(device_id, set())
        bucket.add(downstream_ws)

        try:
            async with self._session.ws_connect(
                upstream_ws_url,
                protocols=protocols,
                headers=headers,
                heartbeat=30.0,
                max_msg_size=16 * 1024 * 1024,
            ) as upstream_ws:

                async def pump_down_to_up() -> None:
                    async for msg in downstream_ws:
                        if msg.type == WSMsgType.TEXT:
                            await upstream_ws.send_str(msg.data)
                        elif msg.type == WSMsgType.BINARY:
                            await upstream_ws.send_bytes(msg.data)
                        elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED):
                            await upstream_ws.close()
                            break
                        elif msg.type == WSMsgType.ERROR:
                            break

                async def pump_up_to_down() -> None:
                    async for msg in upstream_ws:
                        if msg.type == WSMsgType.TEXT:
                            await downstream_ws.send_str(msg.data)
                        elif msg.type == WSMsgType.BINARY:
                            await downstream_ws.send_bytes(msg.data)
                        elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED):
                            await downstream_ws.close()
                            break
                        elif msg.type == WSMsgType.ERROR:
                            break

                tasks = [
                    asyncio.create_task(pump_down_to_up()),
                    asyncio.create_task(pump_up_to_down()),
                ]
                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                await asyncio.gather(*done, return_exceptions=True)
        finally:
            remaining = self._active_ws.get(device_id)
            if remaining is not None:
                remaining.discard(downstream_ws)
                if not remaining:
                    self._active_ws.pop(device_id, None)
            if not downstream_ws.closed:
                await downstream_ws.close()

        return downstream_ws
