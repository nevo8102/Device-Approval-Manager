"""Constants for the Device Approval Manager Home Assistant integration."""

from __future__ import annotations

DOMAIN = "device_approval_manager"

CONF_CONTROL_URL = "control_url"
CONF_CONTROL_SECRET = "control_api_secret"
CONF_POLL_INTERVAL = "poll_interval_seconds"
CONF_NOTIFY_SERVICE = "notify_service"

DEFAULT_CONTROL_URL = "http://local-device-approval-gateway:8098"
DEFAULT_POLL_INTERVAL = 5
DEFAULT_NOTIFY_SERVICE = "notify.notify"

PANEL_URL_PATH = "device-approval"
PANEL_TITLE = "Device Approval"
PANEL_ICON = "mdi:shield-lock"
PANEL_STATIC_URL = "/device_approval_manager_static/device-approval-panel.js"
PANEL_ELEMENT_NAME = "device-approval-panel"

EVENT_NEW_PENDING_DEVICE = f"{DOMAIN}_new_pending_device"
EVENT_MOBILE_APP_ACTION = "mobile_app_notification_action"

ACTION_PREFIX_APPROVE = "DAM_APPROVE:"
ACTION_PREFIX_REJECT = "DAM_REJECT:"

SERVICE_APPROVE = "approve_device"
SERVICE_REJECT = "reject_device"
SERVICE_REVOKE = "revoke_device"
SERVICE_RENAME = "rename_device"
SERVICE_ENROLL_MOBILE = "enroll_mobile_device"
