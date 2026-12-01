"""Admin-restricted HomeAssistantView HTTP endpoints backing the 'Device Approval' panel."""

from __future__ import annotations

from typing import Any

from aiohttp import web

from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import Unauthorized

from .api_client import GatewayClientError
from .const import DOMAIN
from .coordinator import DeviceApprovalCoordinator


def verify_admin_user(user: Any) -> str:
    """Strictly verify that the authenticated Home Assistant user is an administrator."""
    if user is None or not getattr(user, "is_admin", False):
        raise Unauthorized()
    return str(getattr(user, "name", None) or getattr(user, "id", "ha_admin"))


def _get_coordinator(hass: HomeAssistant) -> DeviceApprovalCoordinator | None:
    domain_data = hass.data.get(DOMAIN, {})
    return domain_data.get("coordinator")


class DeviceApprovalStateView(HomeAssistantView):
    """Returns full device approval state to administrator sidebar panel."""

    url = "/api/device_approval_manager/state"
    name = "api:device_approval_manager:state"
    requires_auth = True

    async def get(self, request: web.Request) -> web.Response:
        verify_admin_user(request.get("hass_user"))
        hass: HomeAssistant = request.app["hass"]
        coordinator = _get_coordinator(hass)
        if coordinator is None:
            return self.json({"error": "integration_not_ready"}, status_code=503)

        await coordinator.async_request_refresh()
        if not coordinator.last_update_success or coordinator.data is None:
            return self.json(
                {"error": "gateway_unavailable", "fail_closed": True}, status_code=503
            )
        return self.json(coordinator.data)


class DeviceApprovalActionView(HomeAssistantView):
    """Executes real backend approve/reject/revoke/rename/mobile-credential actions."""

    url = "/api/device_approval_manager/action"
    name = "api:device_approval_manager:action"
    requires_auth = True

    async def post(self, request: web.Request) -> web.Response:
        actor = verify_admin_user(request.get("hass_user"))
        hass: HomeAssistant = request.app["hass"]
        coordinator = _get_coordinator(hass)
        if coordinator is None:
            return self.json({"error": "integration_not_ready"}, status_code=503)

        try:
            body = await request.json()
        except ValueError:
            return self.json({"error": "invalid_json"}, status_code=400)

        action = str(body.get("action", "")).strip()
        device_id = str(body.get("device_id", "")).strip()
        client = coordinator.client

        try:
            if action == "approve":
                result = await client.async_approve_device(device_id, actor=actor)
            elif action == "reject":
                result = await client.async_reject_device(device_id, actor=actor)
            elif action == "revoke":
                result = await client.async_revoke_device(device_id, actor=actor)
            elif action == "rename":
                new_name = str(body.get("device_name", "")).strip()
                result = await client.async_rename_device(device_id, new_name)
            elif action == "delete":
                result = await client.async_delete_device(device_id)
            elif action == "enroll_mobile":
                dev_name = str(body.get("device_name", "HA Companion App")).strip()
                result = await client.async_enroll_mobile_device(dev_name, actor=actor)
            elif action == "issue_mobile_credentials":
                result = await client.async_issue_mobile_credentials(device_id, actor=actor)
            else:
                return self.json({"error": f"unsupported_action:{action}"}, status_code=400)
        except GatewayClientError as err:
            return self.json({"error": str(err)}, status_code=502)

        await coordinator.async_refresh()
        return self.json({"ok": True, "result": result})


class DeviceApprovalHistoryView(HomeAssistantView):
    """Returns per-device connection history exclusively for administrators."""

    url = "/api/device_approval_manager/history/{device_id}"
    name = "api:device_approval_manager:history"
    requires_auth = True

    async def get(self, request: web.Request, device_id: str) -> web.Response:
        verify_admin_user(request.get("hass_user"))
        hass: HomeAssistant = request.app["hass"]
        coordinator = _get_coordinator(hass)
        if coordinator is None:
            return self.json({"error": "integration_not_ready"}, status_code=503)

        try:
            data = await coordinator.client.async_get_device_history(device_id, limit=150)
        except GatewayClientError as err:
            return self.json({"error": str(err)}, status_code=502)
        return self.json(data)
