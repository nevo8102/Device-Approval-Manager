"""Config flow for the Device Approval Manager integration."""

from __future__ import annotations

from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api_client import (
    GatewayAuthError,
    GatewayClientError,
    GatewayConnectionError,
    GatewayControlClient,
)
from .const import (
    CONF_CONTROL_SECRET,
    CONF_CONTROL_URL,
    CONF_NOTIFY_SERVICE,
    CONF_POLL_INTERVAL,
    DEFAULT_CONTROL_URL,
    DEFAULT_NOTIFY_SERVICE,
    DEFAULT_POLL_INTERVAL,
    DOMAIN,
)


class DeviceApprovalConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle UI configuration flow for Device Approval Manager."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> config_entries.ConfigFlowResult:
        """Configure connection to the Device Approval Security Gateway Add-on."""
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")

        errors: dict[str, str] = {}
        if user_input is not None:
            control_url = user_input[CONF_CONTROL_URL].strip().rstrip("/")
            secret = user_input[CONF_CONTROL_SECRET].strip()

            if len(secret) < 24:
                errors[CONF_CONTROL_SECRET] = "secret_too_short"
            else:
                session = async_get_clientsession(self.hass)
                client = GatewayControlClient(
                    base_url=control_url, api_secret=secret, session=session
                )
                try:
                    await client.async_get_state()
                except GatewayAuthError:
                    errors["base"] = "invalid_auth"
                except GatewayConnectionError:
                    errors["base"] = "cannot_connect"
                except GatewayClientError:
                    errors["base"] = "unknown"
                else:
                    return self.async_create_entry(
                        title="Device Approval Manager",
                        data={
                            CONF_CONTROL_URL: control_url,
                            CONF_CONTROL_SECRET: secret,
                            CONF_NOTIFY_SERVICE: user_input.get(
                                CONF_NOTIFY_SERVICE, DEFAULT_NOTIFY_SERVICE
                            ).strip(),
                            CONF_POLL_INTERVAL: int(
                                user_input.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL)
                            ),
                        },
                    )

        schema = vol.Schema(
            {
                vol.Required(CONF_CONTROL_URL, default=DEFAULT_CONTROL_URL): str,
                vol.Required(CONF_CONTROL_SECRET): str,
                vol.Optional(CONF_NOTIFY_SERVICE, default=DEFAULT_NOTIFY_SERVICE): str,
                vol.Optional(CONF_POLL_INTERVAL, default=DEFAULT_POLL_INTERVAL): vol.All(
                    vol.Coerce(int), vol.Range(min=2, max=60)
                ),
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> config_entries.OptionsFlow:
        return DeviceApprovalOptionsFlow(config_entry)


class DeviceApprovalOptionsFlow(config_entries.OptionsFlow):
    """Allow updating polling interval and notification target."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        self._entry = config_entry

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> config_entries.ConfigFlowResult:
        if user_input is not None:
            new_data = {**self._entry.data, **user_input}
            self.hass.config_entries.async_update_entry(self._entry, data=new_data)
            return self.async_create_entry(title="", data={})

        schema = vol.Schema(
            {
                vol.Required(
                    CONF_CONTROL_URL,
                    default=self._entry.data.get(CONF_CONTROL_URL, DEFAULT_CONTROL_URL),
                ): str,
                vol.Optional(
                    CONF_NOTIFY_SERVICE,
                    default=self._entry.data.get(CONF_NOTIFY_SERVICE, DEFAULT_NOTIFY_SERVICE),
                ): str,
                vol.Optional(
                    CONF_POLL_INTERVAL,
                    default=self._entry.data.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL),
                ): vol.All(vol.Coerce(int), vol.Range(min=2, max=60)),
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)
