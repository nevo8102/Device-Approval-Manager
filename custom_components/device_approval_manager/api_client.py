"""Async HMAC-SHA256 + Timestamp + Nonce client for the Device Approval Security Gateway."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import aiohttp


class GatewayClientError(Exception):
    """Base error raised when communicating with the Security Gateway Control API."""


class GatewayAuthError(GatewayClientError):
    """Raised when HMAC / Timestamp / Nonce authentication is rejected (HTTP 401)."""


class GatewayConnectionError(GatewayClientError):
    """Raised when the Security Gateway Control API cannot be reached."""


class GatewayControlClient:
    """Signs every request with HMAC-SHA256, UTC timestamp, and single-use cryptographic nonce."""

    HEADER_TIMESTAMP = "X-DAM-Timestamp"
    HEADER_NONCE = "X-DAM-Nonce"
    HEADER_SIGNATURE = "X-DAM-Signature"

    def __init__(
        self,
        *,
        base_url: str,
        api_secret: str,
        session: aiohttp.ClientSession,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._secret_bytes = api_secret.strip().encode("utf-8")
        self._session = session

    def build_signed_headers(
        self,
        *,
        method: str,
        path_qs: str,
        body_bytes: bytes = b"",
        timestamp: int | None = None,
        nonce: str | None = None,
    ) -> dict[str, str]:
        """Construct anti-replay HMAC headers matching ControlAPIServer."""
        ts = int(time.time()) if timestamp is None else int(timestamp)
        req_nonce = secrets.token_urlsafe(18) if nonce is None else nonce
        body_sha = hashlib.sha256(body_bytes).hexdigest()
        canonical = f"{method.upper()}\n{path_qs}\n{ts}\n{req_nonce}\n{body_sha}".encode("utf-8")
        signature = hmac.new(self._secret_bytes, canonical, hashlib.sha256).hexdigest()
        headers = {
            self.HEADER_TIMESTAMP: str(ts),
            self.HEADER_NONCE: req_nonce,
            self.HEADER_SIGNATURE: signature,
        }
        if body_bytes:
            headers["Content-Type"] = "application/json"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        qs = f"?{urlencode(query)}" if query else ""
        path_qs = f"{path}{qs}"
        body_bytes = (
            json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            if json_body is not None
            else b""
        )
        headers = self.build_signed_headers(
            method=method, path_qs=path_qs, body_bytes=body_bytes
        )
        url = f"{self._base_url}{path_qs}"

        try:
            async with self._session.request(
                method,
                url,
                data=body_bytes if body_bytes else None,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                data = await resp.json(content_type=None)
                if resp.status == 401:
                    raise GatewayAuthError(
                        data.get("error", "Gateway rejected Control API signature")
                        if isinstance(data, dict)
                        else "Unauthorized"
                    )
                if resp.status >= 400:
                    err_msg = (
                        data.get("error", f"HTTP {resp.status}")
                        if isinstance(data, dict)
                        else f"HTTP {resp.status}"
                    )
                    raise GatewayClientError(err_msg)
                return data if isinstance(data, dict) else {"result": data}
        except aiohttp.ClientError as err:
            raise GatewayConnectionError(
                f"Cannot connect to Security Gateway at {self._base_url}: {err}"
            ) from err

    async def async_get_state(self) -> dict[str, Any]:
        return await self._request("GET", "/internal/api/state")

    async def async_get_device_history(self, device_id: str, limit: int = 100) -> dict[str, Any]:
        return await self._request(
            "GET", f"/internal/api/devices/{device_id}/history", query={"limit": limit}
        )

    async def async_approve_device(self, device_id: str, actor: str) -> dict[str, Any]:
        return await self._request(
            "POST", f"/internal/api/devices/{device_id}/approve", json_body={"actor": actor}
        )

    async def async_reject_device(self, device_id: str, actor: str) -> dict[str, Any]:
        return await self._request(
            "POST", f"/internal/api/devices/{device_id}/reject", json_body={"actor": actor}
        )

    async def async_revoke_device(self, device_id: str, actor: str) -> dict[str, Any]:
        return await self._request(
            "POST", f"/internal/api/devices/{device_id}/revoke", json_body={"actor": actor}
        )

    async def async_rename_device(self, device_id: str, device_name: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/internal/api/devices/{device_id}/rename",
            json_body={"device_name": device_name},
        )

    async def async_delete_device(self, device_id: str) -> dict[str, Any]:
        return await self._request("DELETE", f"/internal/api/devices/{device_id}")

    async def async_enroll_mobile_device(self, device_name: str, actor: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/internal/api/devices/enroll_mobile",
            json_body={"device_name": device_name, "actor": actor},
        )

    async def async_issue_mobile_credentials(self, device_id: str, actor: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/internal/api/devices/{device_id}/issue_mobile_credentials",
            json_body={"actor": actor},
        )
