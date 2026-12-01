"""Device Approval Manager — Home Assistant Custom Integration."""

from __future__ import annotations

import logging
from pathlib import Path

import voluptuous as vol

from homeassistant.components import frontend, panel_custom
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import Event, HomeAssistant, ServiceCall
from homeassistant.exceptions import Unauthorized
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api_client import GatewayControlClient
from .const import (
    ACTION_PREFIX_APPROVE,
    ACTION_PREFIX_REJECT,
    CONF_CONTROL_SECRET,
    CONF_CONTROL_URL,
    CONF_NOTIFY_SERVICE,
    CONF_POLL_INTERVAL,
    DEFAULT_NOTIFY_SERVICE,
    DEFAULT_POLL_INTERVAL,
    DOMAIN,
    EVENT_MOBILE_APP_ACTION,
    PANEL_ELEMENT_NAME,
    PANEL_ICON,
    PANEL_STATIC_URL,
    PANEL_TITLE,
    PANEL_URL_PATH,
    SERVICE_APPROVE,
    SERVICE_ENROLL_MOBILE,
    SERVICE_REJECT,
    SERVICE_RENAME,
    SERVICE_REVOKE,
)
from .coordinator import DeviceApprovalCoordinator
from .views import (
    DeviceApprovalActionView,
    DeviceApprovalHistoryView,
    DeviceApprovalStateView,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [Platform.SENSOR]

DEVICE_ID_SCHEMA = vol.Schema({vol.Required("device_id"): cv.string})
RENAME_SCHEMA = vol.Schema(
    {
        vol.Required("device_id"): cv.string,
        vol.Required("device_name"): cv.string,
    }
)
ENROLL_MOBILE_SCHEMA = vol.Schema({vol.Required("device_name"): cv.string})


async def _ensure_admin_service_caller(hass: HomeAssistant, call: ServiceCall) -> str:
    """Ensure service calls invoked by a user context come from an administrator."""
    user_id = call.context.user_id
    if not user_id:
        return "automation"
    user = await hass.auth.async_get_user(user_id)
    if user is None or not user.is_admin:
        raise Unauthorized(context=call.context, user_id=user_id)
    return user.name or user_id


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Device Approval Manager from a UI ConfigEntry."""
    hass.data.setdefault(DOMAIN, {})

    session = async_get_clientsession(hass)
    client = GatewayControlClient(
        base_url=entry.data[CONF_CONTROL_URL],
        api_secret=entry.data[CONF_CONTROL_SECRET],
        session=session,
    )
    coordinator = DeviceApprovalCoordinator(
        hass,
        client=client,
        poll_interval_seconds=int(entry.data.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL)),
        notify_service=str(entry.data.get(CONF_NOTIFY_SERVICE, DEFAULT_NOTIFY_SERVICE)),
    )
    await coordinator.async_config_entry_first_refresh()

    hass.data[DOMAIN]["coordinator"] = coordinator
    hass.data[DOMAIN]["client"] = client

    # 1. Register HTTP views and static JS bundle once per Home Assistant runtime
    if not hass.data[DOMAIN].get("views_registered"):
        frontend_file = Path(__file__).parent / "frontend" / "device-approval-panel.js"
        await hass.http.async_register_static_paths(
            [
                StaticPathConfig(
                    url_path=PANEL_STATIC_URL,
                    path=str(frontend_file),
                    cache_headers=False,
                )
            ]
        )
        hass.http.register_view(DeviceApprovalStateView())
        hass.http.register_view(DeviceApprovalActionView())
        hass.http.register_view(DeviceApprovalHistoryView())
        hass.data[DOMAIN]["views_registered"] = True

    # 2. Register Admin-only Sidebar Panel ("Device Approval")
    if PANEL_URL_PATH not in hass.data.get("frontend_panels", {}):
        await panel_custom.async_register_panel(
            hass,
            webcomponent_name=PANEL_ELEMENT_NAME,
            frontend_url_path=PANEL_URL_PATH,
            sidebar_title=PANEL_TITLE,
            sidebar_icon=PANEL_ICON,
            module_url=PANEL_STATIC_URL,
            embed_iframe=False,
            require_admin=True,
        )

    # 3. Listen for Mobile App actionable notification clicks (Approve / Reject)
    async def _handle_mobile_notification_action(event: Event) -> None:
        action = str(event.data.get("action", ""))
        if action.startswith(ACTION_PREFIX_APPROVE):
            dev_id = action[len(ACTION_PREFIX_APPROVE) :].strip()
            if dev_id:
                _LOGGER.info("Approving device %s via actionable notification", dev_id)
                await client.async_approve_device(dev_id, actor="mobile_notification_admin")
                await coordinator.async_refresh()
        elif action.startswith(ACTION_PREFIX_REJECT):
            dev_id = action[len(ACTION_PREFIX_REJECT) :].strip()
            if dev_id:
                _LOGGER.info("Rejecting device %s via actionable notification", dev_id)
                await client.async_reject_device(dev_id, actor="mobile_notification_admin")
                await coordinator.async_refresh()

    entry.async_on_unload(
        hass.bus.async_listen(EVENT_MOBILE_APP_ACTION, _handle_mobile_notification_action)
    )

    # 4. Register administrative Home Assistant services
    async def _svc_approve(call: ServiceCall) -> None:
        actor = await _ensure_admin_service_caller(hass, call)
        await client.async_approve_device(call.data["device_id"], actor=actor)
        await coordinator.async_refresh()

    async def _svc_reject(call: ServiceCall) -> None:
        actor = await _ensure_admin_service_caller(hass, call)
        await client.async_reject_device(call.data["device_id"], actor=actor)
        await coordinator.async_refresh()

    async def _svc_revoke(call: ServiceCall) -> None:
        actor = await _ensure_admin_service_caller(hass, call)
        await client.async_revoke_device(call.data["device_id"], actor=actor)
        await coordinator.async_refresh()

    async def _svc_rename(call: ServiceCall) -> None:
        await _ensure_admin_service_caller(hass, call)
        await client.async_rename_device(call.data["device_id"], call.data["device_name"])
        await coordinator.async_refresh()

    async def _svc_enroll_mobile(call: ServiceCall) -> None:
        actor = await _ensure_admin_service_caller(hass, call)
        await client.async_enroll_mobile_device(call.data["device_name"], actor=actor)
        await coordinator.async_refresh()

    hass.services.async_register(DOMAIN, SERVICE_APPROVE, _svc_approve, schema=DEVICE_ID_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_REJECT, _svc_reject, schema=DEVICE_ID_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_REVOKE, _svc_revoke, schema=DEVICE_ID_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_RENAME, _svc_rename, schema=RENAME_SCHEMA)
    hass.services.async_register(
        DOMAIN, SERVICE_ENROLL_MOBILE, _svc_enroll_mobile, schema=ENROLL_MOBILE_SCHEMA
    )

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry and remove the sidebar panel."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        frontend.async_remove_panel(hass, PANEL_URL_PATH)
        for svc in (
            SERVICE_APPROVE,
            SERVICE_REJECT,
            SERVICE_REVOKE,
            SERVICE_RENAME,
            SERVICE_ENROLL_MOBILE,
        ):
            hass.services.async_remove(DOMAIN, svc)
        hass.data[DOMAIN].pop("coordinator", None)
        hass.data[DOMAIN].pop("client", None)
    return unload_ok
