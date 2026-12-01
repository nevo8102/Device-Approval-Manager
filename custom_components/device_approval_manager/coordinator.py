"""DataUpdateCoordinator and notification dispatcher for Device Approval Manager."""

from __future__ import annotations

from datetime import timedelta
import logging
from typing import Any

from homeassistant.components import persistent_notification
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api_client import GatewayClientError, GatewayControlClient
from .const import (
    ACTION_PREFIX_APPROVE,
    ACTION_PREFIX_REJECT,
    DOMAIN,
    EVENT_NEW_PENDING_DEVICE,
    PANEL_URL_PATH,
)

_LOGGER = logging.getLogger(__name__)


def build_notification_payloads(device: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
    """Construct persistent notification and actionable mobile notification payloads."""
    device_id = str(device["device_id"])
    device_name = str(device.get("device_name") or "Unknown Device")
    ip_addr = str(device.get("last_ip") or "unknown")
    first_seen = str(device.get("first_seen") or "")
    cred_loss = bool(device.get("credential_loss_suspected", False))
    prev_id = str(device.get("suspected_previous_device_id") or "")

    loss_markdown = ""
    loss_plain = ""
    if cred_loss:
        loss_markdown = (
            f"\n\n**Credential Loss Alert:** Matches profile of previously approved device "
            f"`{prev_id}`. Verify identity and revoke the old entry if replaced."
        )
        loss_plain = f" [Alert: Possible lost credentials for {prev_id}]"

    persistent_data = {
        "notification_id": f"dam_pending_{device_id}",
        "title": f"Device Approval Required: {device_name}",
        "message": (
            f"A new unregistered device attempted to access Home Assistant and was **blocked**.\n\n"
            f"- **Device Name:** {device_name}\n"
            f"- **Device ID:** `{device_id}`\n"
            f"- **IP Address:** `{ip_addr}`\n"
            f"- **Requested:** {first_seen}"
            f"{loss_markdown}\n\n"
            f"[Open Device Approval Panel — Approve or Reject](/{PANEL_URL_PATH})"
        ),
    }

    mobile_service_data: dict[str, Any] = {
        "title": f"New HA Device Blocked: {device_name}",
        "message": (
            f"{device_name} ({ip_addr}) is requesting access to Home Assistant.{loss_plain}"
        ),
        "data": {
            "tag": f"dam_pending_{device_id}",
            "url": f"/{PANEL_URL_PATH}",
            "clickAction": f"/{PANEL_URL_PATH}",
            "importance": "high",
            "push": {"interruption-level": "time-sensitive"},
            "actions": [
                {
                    "action": f"{ACTION_PREFIX_APPROVE}{device_id}",
                    "title": "Approve Device",
                },
                {
                    "action": f"{ACTION_PREFIX_REJECT}{device_id}",
                    "title": "Reject Device",
                    "destructive": True,
                },
            ],
        },
    }
    return persistent_data, mobile_service_data


class DeviceApprovalCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Polls Security Gateway state and manages Home Assistant admin notifications."""

    def __init__(
        self,
        hass: HomeAssistant,
        *,
        client: GatewayControlClient,
        poll_interval_seconds: int = 5,
        notify_service: str = "notify.notify",
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(seconds=max(2, poll_interval_seconds)),
        )
        self.client = client
        self.notify_service = notify_service
        self._notified_pending_ids: set[str] = set()

    async def _async_update_data(self) -> dict[str, Any]:
        try:
            state = await self.client.async_get_state()
        except GatewayClientError as err:
            raise UpdateFailed(f"Security Gateway unreachable or unauthorized: {err}") from err

        await self._reconcile_notifications(state.get("devices", []))
        return state

    async def _reconcile_notifications(self, devices: list[dict[str, Any]]) -> None:
        current_pending: dict[str, dict[str, Any]] = {
            d["device_id"]: d for d in devices if d.get("status") == "pending"
        }

        # Dismiss notifications for devices that are no longer pending
        resolved_ids = self._notified_pending_ids - set(current_pending.keys())
        for dev_id in resolved_ids:
            persistent_notification.async_dismiss(self.hass, f"dam_pending_{dev_id}")
            self._notified_pending_ids.discard(dev_id)

        # Dispatch notifications for newly discovered pending devices
        for dev_id, dev in current_pending.items():
            if dev_id in self._notified_pending_ids:
                continue
            self._notified_pending_ids.add(dev_id)
            await self._dispatch_new_pending_alert(dev)

    async def _dispatch_new_pending_alert(self, device: dict[str, Any]) -> None:
        persistent_data, mobile_data = build_notification_payloads(device)

        persistent_notification.async_create(
            self.hass,
            message=persistent_data["message"],
            title=persistent_data["title"],
            notification_id=persistent_data["notification_id"],
        )

        self.hass.bus.async_fire(EVENT_NEW_PENDING_DEVICE, dict(device))

        if self.notify_service and "." in self.notify_service:
            domain, service_name = self.notify_service.split(".", 1)
            if self.hass.services.has_service(domain, service_name):
                try:
                    await self.hass.services.async_call(
                        domain,
                        service_name,
                        mobile_data,
                        blocking=False,
                    )
                except Exception as err:  # noqa: BLE001
                    _LOGGER.warning("Failed calling %s for pending device: %s", self.notify_service, err)
