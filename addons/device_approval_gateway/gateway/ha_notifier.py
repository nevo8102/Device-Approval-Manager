"""Direct Home Assistant Core notification helper via Supervisor API (optional belt-and-suspenders).

When running as a Home Assistant Add-on with `homeassistant_api: true`, `SUPERVISOR_TOKEN`
is injected automatically by Supervisor. The Custom Integration's DataUpdateCoordinator also
dispatches persistent and mobile actionable notifications independently.
"""

from __future__ import annotations

import logging
from typing import Any

import aiohttp

_LOGGER = logging.getLogger(__name__)


class SupervisorNotifier:
    """Dispatches persistent + actionable notifications via Supervisor Core API when available."""

    def __init__(self, *, api_url: str, supervisor_token: str, enabled: bool = True) -> None:
        self._api_url = api_url.rstrip("/")
        self._token = supervisor_token
        self._enabled = enabled and bool(supervisor_token)

    @property
    def is_active(self) -> bool:
        return self._enabled

    async def notify_new_pending_device(
        self, session: aiohttp.ClientSession, device: dict[str, Any]
    ) -> None:
        if not self._enabled:
            return

        device_id = device["device_id"]
        device_name = device["device_name"]
        ip_addr = device.get("last_ip", "unknown")
        cred_loss = device.get("credential_loss_suspected", False)

        loss_note = (
            f"\n\n**Warning:** Possible lost credentials for `{device.get('suspected_previous_device_id')}`."
            if cred_loss
            else ""
        )
        message = (
            f"Unregistered device **{device_name}** (`{device_id}`) from `{ip_addr}` "
            f"was blocked and is awaiting approval.{loss_note}\n\n"
            f"[Open Device Approval Panel](/device-approval)"
        )
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }
        payload = {
            "notification_id": f"dam_pending_{device_id}",
            "title": f"Device Approval Required: {device_name}",
            "message": message,
        }
        try:
            async with session.post(
                f"{self._api_url}/services/persistent_notification/create",
                json=payload,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                if resp.status >= 400:
                    _LOGGER.debug("Supervisor persistent_notification returned %s", resp.status)
        except aiohttp.ClientError as err:
            _LOGGER.debug("Supervisor notification skipped: %s", err)
