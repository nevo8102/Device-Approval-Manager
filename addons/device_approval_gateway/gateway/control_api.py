"""Internal HMAC + Timestamp + Nonce authenticated Control API for Device Approval Manager."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from aiohttp import web

from .config import GatewayConfig
from .crypto import (
    ControlAuthSigner,
    DeviceCertificateAuthority,
    ReplayGuard,
    SecretHasher,
    format_subdomain_host,
    generate_browser_secret,
    generate_device_id,
    generate_subdomain_credentials,
)
from .proxy import SecurityGatewayProxy
from .storage import DeviceStorage, compute_client_profile_sig, sanitize_device_name

_LOGGER = logging.getLogger(__name__)


class ControlAPIServer:
    """Exposes authenticated device management operations to the Home Assistant Integration."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        storage: DeviceStorage,
        hasher: SecretHasher,
        ca: DeviceCertificateAuthority,
        proxy: SecurityGatewayProxy,
    ) -> None:
        self.config = config
        self.storage = storage
        self.hasher = hasher
        self.ca = ca
        self.proxy = proxy
        self._auth = ControlAuthSigner(config.control_api_secret)
        self._replay = ReplayGuard(window_seconds=config.replay_window_seconds)

    def create_app(self) -> web.Application:
        app = web.Application(middlewares=[self._auth_middleware])
        app.router.add_get("/internal/health", self._handle_health)
        app.router.add_get("/internal/api/state", self._handle_state)
        app.router.add_get("/internal/api/devices", self._handle_list_devices)
        app.router.add_post("/internal/api/devices/bootstrap_first", self._handle_bootstrap_first)
        app.router.add_post("/internal/api/devices/enroll_mobile", self._handle_enroll_mobile)
        app.router.add_get("/internal/api/devices/{device_id}/history", self._handle_device_history)
        app.router.add_post("/internal/api/devices/{device_id}/approve", self._handle_approve)
        app.router.add_post("/internal/api/devices/{device_id}/reject", self._handle_reject)
        app.router.add_post("/internal/api/devices/{device_id}/revoke", self._handle_revoke)
        app.router.add_post("/internal/api/devices/{device_id}/rename", self._handle_rename)
        app.router.add_delete("/internal/api/devices/{device_id}", self._handle_delete)
        app.router.add_post(
            "/internal/api/devices/{device_id}/issue_mobile_credentials",
            self._handle_issue_mobile_credentials,
        )
        app.router.add_get("/internal/api/security_events", self._handle_security_events)
        return app

    @web.middleware
    async def _auth_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        if request.path == "/internal/health":
            return await handler(request)

        body = await request.read() if request.can_read_body else b""
        request["raw_body"] = body
        ok, reason = self._auth.verify_request(
            method=request.method,
            path_qs=str(request.rel_url),
            headers=request.headers,
            body=body,
            replay_guard=self._replay,
        )
        if not ok:
            peer = request.remote or "unknown"
            event_type = "REPLAY_ATTACK_BLOCKED" if reason == "replay_detected" else "CONTROL_AUTH_FAILED"
            await self.storage.log_security_event(
                severity="CRITICAL" if reason == "replay_detected" else "WARNING",
                event_type=event_type,
                ip_address=peer,
                details=f"Rejected control API {request.method} {request.path}: {reason}",
            )
            return web.json_response({"error": reason}, status=401)

        return await handler(request)

    @staticmethod
    def _parse_json_body(request: web.Request) -> dict[str, Any]:
        raw: bytes = request.get("raw_body", b"")
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    async def _handle_health(self, _request: web.Request) -> web.Response:
        return web.json_response({"status": "ok", "service": "device_approval_gateway"})

    async def _handle_state(self, _request: web.Request) -> web.Response:
        devices = await self.storage.list_devices()
        ws_counts = self.proxy.active_websocket_counts()
        for dev in devices:
            dev["active_websockets"] = ws_counts.get(dev["device_id"], 0)

        history = await self.storage.list_connection_history(limit=60)
        events = await self.storage.list_security_events(limit=60)

        counts = {"pending": 0, "approved": 0, "rejected": 0, "revoked": 0}
        for dev in devices:
            st = dev.get("status", "")
            if st in counts:
                counts[st] += 1

        return web.json_response(
            {
                "devices": devices,
                "counts": counts,
                "recent_history": history,
                "security_events": events,
                "gateway_info": {
                    "base_domain": self.config.base_domain,
                    "mtls_enabled": self.config.enable_mtls_listener,
                    "mtls_port": self.config.mtls_listen_port,
                    "proxy_port": self.config.proxy_listen_port,
                },
            }
        )

    async def _handle_list_devices(self, request: web.Request) -> web.Response:
        status_filter = request.query.get("status")
        devices = await self.storage.list_devices(status=status_filter)
        ws_counts = self.proxy.active_websocket_counts()
        for dev in devices:
            dev["active_websockets"] = ws_counts.get(dev["device_id"], 0)
        return web.json_response({"devices": devices})

    async def _handle_device_history(self, request: web.Request) -> web.Response:
        device_id = request.match_info["device_id"]
        limit = int(request.query.get("limit", "100"))
        history = await self.storage.list_connection_history(device_id=device_id, limit=limit)
        return web.json_response({"device_id": device_id, "history": history})

    async def _handle_bootstrap_first(self, request: web.Request) -> web.Response:
        """Atomically approve the very first pending device from HA Terminal (only if 0 approved & 1 pending)."""
        payload = self._parse_json_body(request)
        actor = str(payload.get("actor", "ha_terminal_bootstrap"))
        outcome, device = await self.storage.bootstrap_first_pending_device(
            actor=actor,
            ip_address=request.remote or "control_api",
        )
        if outcome == "ok" and device is not None:
            self.hasher.invalidate_device(device["device_id"])
            return web.json_response({"ok": True, "device": device})
        if outcome == "no_pending":
            return web.json_response(
                {
                    "error": "no_pending_devices",
                    "message": "No pending device is waiting. Visit the Gateway URL from your browser first.",
                },
                status=404,
            )
        if outcome == "multiple_pending":
            return web.json_response(
                {
                    "error": "multiple_pending_devices",
                    "message": "Multiple pending requests exist. Run 'dam-cli.sh list' and 'dam-cli.sh approve <device_id>' explicitly.",
                },
                status=409,
            )
        return web.json_response(
            {
                "error": "already_bootstrapped",
                "message": "An approved device already exists. Run 'dam-cli.sh list' and 'dam-cli.sh approve <device_id>' explicitly.",
            },
            status=409,
        )

    async def _handle_approve(self, request: web.Request) -> web.Response:
        device_id = request.match_info["device_id"]
        payload = self._parse_json_body(request)
        actor = str(payload.get("actor", "ha_admin"))
        updated = await self.storage.set_device_status(
            device_id=device_id,
            new_status="approved",
            actor=actor,
            ip_address=request.remote or "control_api",
        )
        if updated is None:
            return web.json_response({"error": "device_not_found"}, status=404)
        self.hasher.invalidate_device(device_id)
        return web.json_response({"device": updated})

    async def _handle_reject(self, request: web.Request) -> web.Response:
        device_id = request.match_info["device_id"]
        payload = self._parse_json_body(request)
        actor = str(payload.get("actor", "ha_admin"))
        updated = await self.storage.set_device_status(
            device_id=device_id,
            new_status="rejected",
            actor=actor,
            ip_address=request.remote or "control_api",
        )
        if updated is None:
            return web.json_response({"error": "device_not_found"}, status=404)
        self.hasher.invalidate_device(device_id)
        closed_ws = await self.proxy.disconnect_device(device_id, reason="Device rejected")
        return web.json_response({"device": updated, "closed_websockets": closed_ws})

    async def _handle_revoke(self, request: web.Request) -> web.Response:
        device_id = request.match_info["device_id"]
        payload = self._parse_json_body(request)
        actor = str(payload.get("actor", "ha_admin"))
        updated = await self.storage.set_device_status(
            device_id=device_id,
            new_status="revoked",
            actor=actor,
            ip_address=request.remote or "control_api",
        )
        if updated is None:
            return web.json_response({"error": "device_not_found"}, status=404)
        self.hasher.invalidate_device(device_id)
        closed_ws = await self.proxy.disconnect_device(device_id, reason="Device access revoked")
        return web.json_response({"device": updated, "closed_websockets": closed_ws})

    async def _handle_rename(self, request: web.Request) -> web.Response:
        device_id = request.match_info["device_id"]
        payload = self._parse_json_body(request)
        new_name = str(payload.get("device_name", "")).strip()
        if not new_name:
            return web.json_response({"error": "device_name_required"}, status=400)
        updated = await self.storage.rename_device(device_id=device_id, new_name=new_name)
        if updated is None:
            return web.json_response({"error": "device_not_found"}, status=404)
        return web.json_response({"device": updated})

    async def _handle_delete(self, request: web.Request) -> web.Response:
        device_id = request.match_info["device_id"]
        self.hasher.invalidate_device(device_id)
        await self.proxy.disconnect_device(device_id, reason="Device deleted")
        deleted = await self.storage.delete_device(device_id)
        if not deleted:
            return web.json_response({"error": "device_not_found"}, status=404)
        return web.json_response({"deleted": True, "device_id": device_id})

    async def _handle_enroll_mobile(self, request: web.Request) -> web.Response:
        """Create a pre-approved Mobile Companion App device and issue credentials."""
        payload = self._parse_json_body(request)
        name = sanitize_device_name(str(payload.get("device_name", "")), "HA Companion App")
        actor = str(payload.get("actor", "ha_admin"))

        device_id = generate_device_id()
        placeholder_secret = generate_browser_secret()
        salt_hex, hash_hex = await asyncio.to_thread(self.hasher.hash_secret, placeholder_secret)
        await self.storage.create_pending_device(
            device_id=device_id,
            device_name=name,
            secret_salt=salt_hex,
            secret_hash=hash_hex,
            ip_address="admin_enrolled",
            user_agent="HomeAssistant Companion App",
            client_profile_sig=compute_client_profile_sig("HomeAssistant Companion App"),
            auth_method="mtls_cert",
            request_path="/admin/enroll_mobile",
        )
        approved = await self.storage.set_device_status(
            device_id=device_id,
            new_status="approved",
            actor=actor,
            ip_address=request.remote or "control_api",
        )
        assert approved is not None
        creds = await self._issue_credentials_for_device(approved, actor=actor)
        return web.json_response(creds, status=201)

    async def _handle_issue_mobile_credentials(self, request: web.Request) -> web.Response:
        """Issue mTLS .p12 bundle and/or capability subdomain URL for an approved device."""
        device_id = request.match_info["device_id"]
        payload = self._parse_json_body(request)
        actor = str(payload.get("actor", "ha_admin"))

        internal = await self.storage.get_device_internal(device_id)
        if internal is None:
            return web.json_response({"error": "device_not_found"}, status=404)
        if internal["status"] != "approved":
            return web.json_response(
                {"error": "device_must_be_approved_first"}, status=400
            )

        creds = await self._issue_credentials_for_device(internal, actor=actor)
        return web.json_response(creds)

    async def _issue_credentials_for_device(
        self, device: dict[str, Any], *, actor: str
    ) -> dict[str, Any]:
        device_id = device["device_id"]
        device_name = device["device_name"]

        # 1. Issue ECDSA P-256 PKCS#12 (.p12) client certificate for direct/LAN mTLS
        cert_bundle = await asyncio.to_thread(
            self.ca.issue_client_pkcs12,
            device_id=device_id,
            device_name=device_name,
        )
        updated = await self.storage.attach_mtls_credential(
            device_id=device_id,
            serial_hex=cert_bundle.serial_hex,
            fingerprint_sha256=cert_bundle.fingerprint_sha256,
            actor=actor,
        )

        # 2. Issue RFC-1123 lowercase base32 capability subdomain if base_domain configured
        capability_url = ""
        if self.config.base_domain:
            tag, sub_secret = generate_subdomain_credentials()
            sub_salt, sub_hash = await asyncio.to_thread(self.hasher.hash_secret, sub_secret)
            updated = await self.storage.attach_subdomain_credential(
                device_id=device_id,
                subdomain_tag=tag,
                subdomain_salt=sub_salt,
                subdomain_hash=sub_hash,
                actor=actor,
            )
            host = format_subdomain_host(tag, sub_secret, self.config.base_domain)
            capability_url = f"https://{host}"

        self.hasher.invalidate_device(device_id)
        return {
            "device": updated,
            "capability_subdomain_url": capability_url,
            "mtls": {
                "p12_filename": f"{device_id[:12]}.p12",
                "p12_base64": cert_bundle.p12_base64,
                "p12_password": cert_bundle.p12_password,
                "ca_cert_pem": cert_bundle.ca_cert_pem,
                "serial_hex": cert_bundle.serial_hex,
                "expires_at": cert_bundle.expires_at,
                "mtls_port": self.config.mtls_listen_port,
            },
        }

    async def _handle_security_events(self, request: web.Request) -> web.Response:
        limit = int(request.query.get("limit", "100"))
        events = await self.storage.list_security_events(limit=limit)
        return web.json_response({"security_events": events})
