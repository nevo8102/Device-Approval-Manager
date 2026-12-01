"""Tests for the Home Assistant Custom Integration client, notifications, and admin guard."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

import aiohttp

PROJECT_ROOT = Path(__file__).resolve().parents[1]
GATEWAY_ROOT = PROJECT_ROOT / "addons" / "device_approval_gateway"
INTEG_ROOT = PROJECT_ROOT / "custom_components" / "device_approval_manager"

if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

from gateway.config import GatewayConfig  # noqa: E402
from gateway.server import GatewayRuntime  # noqa: E402


def _load_module_direct(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


api_client_mod = _load_module_direct("dam_test_api_client", INTEG_ROOT / "api_client.py")


class IntegrationClientAndNotificationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.secret = "integration-shared-hmac-secret-1234567890"
        self.cfg = GatewayConfig(
            data_dir=Path(self._tmp.name) / "data",
            upstream_ha_url="http://127.0.0.1:65530",
            proxy_listen_host="127.0.0.1",
            proxy_listen_port=0,
            enable_mtls_listener=False,
            control_listen_host="127.0.0.1",
            control_listen_port=0,
            control_api_secret=self.secret,
            notify_ha_directly=False,
        )
        self.runtime = GatewayRuntime(self.cfg)
        await self.runtime.start()

    async def asyncTearDown(self) -> None:
        await self.runtime.stop()
        self._tmp.cleanup()

    async def test_ha_integration_client_approves_and_revokes_over_signed_api(self) -> None:
        async with aiohttp.ClientSession() as session:
            # Trigger a pending device on the proxy
            async with session.get(
                f"http://127.0.0.1:{self.runtime.bound_proxy_port}/",
                headers={"Accept": "text/html"},
            ) as resp:
                self.assertEqual(resp.status, 403)

            client = api_client_mod.GatewayControlClient(
                base_url=f"http://127.0.0.1:{self.runtime.bound_control_port}",
                api_secret=self.secret,
                session=session,
            )
            state = await client.async_get_state()
            self.assertEqual(state["counts"]["pending"], 1)
            dev_id = state["devices"][0]["device_id"]

            approved = await client.async_approve_device(dev_id, actor="ha_admin_panel")
            self.assertEqual(approved["device"]["status"], "approved")

            renamed = await client.async_rename_device(dev_id, "Living Room Tablet")
            self.assertEqual(renamed["device"]["device_name"], "Living Room Tablet")

            revoked = await client.async_revoke_device(dev_id, actor="ha_admin_panel")
            self.assertEqual(revoked["device"]["status"], "revoked")

            # Wrong secret raises GatewayAuthError
            bad_client = api_client_mod.GatewayControlClient(
                base_url=f"http://127.0.0.1:{self.runtime.bound_control_port}",
                api_secret="wrong-secret-00000000000000000000",
                session=session,
            )
            with self.assertRaises(api_client_mod.GatewayAuthError):
                await bad_client.async_get_state()

    def test_notification_payload_builder_and_admin_guard(self) -> None:
        # Minimal stub of homeassistant modules so coordinator/views helpers can be unit tested
        # without requiring a full Home Assistant Core installation on the developer machine.
        ha_pkg = SimpleNamespace()
        sys.modules.setdefault("homeassistant", ha_pkg)  # type: ignore[arg-type]
        sys.modules.setdefault("homeassistant.components", SimpleNamespace(persistent_notification=SimpleNamespace()))  # type: ignore[arg-type]

        class DummyView:
            pass

        class DummyUnauthorized(Exception):
            pass

        sys.modules.setdefault("homeassistant.components.http", SimpleNamespace(HomeAssistantView=DummyView))  # type: ignore[arg-type]
        sys.modules.setdefault("homeassistant.core", SimpleNamespace(HomeAssistant=object))  # type: ignore[arg-type]
        sys.modules.setdefault("homeassistant.exceptions", SimpleNamespace(Unauthorized=DummyUnauthorized))  # type: ignore[arg-type]
        sys.modules.setdefault(
            "homeassistant.helpers.update_coordinator",
            SimpleNamespace(
                DataUpdateCoordinator=type("DUC", (), {"__class_getitem__": classmethod(lambda cls, _: cls)}),
                UpdateFailed=Exception,
            ),
        )

        pkg_name = "custom_components_dam_test"
        pkg = SimpleNamespace(__path__=[str(INTEG_ROOT)])
        sys.modules[pkg_name] = pkg  # type: ignore[assignment]
        _load_module_direct(f"{pkg_name}.const", INTEG_ROOT / "const.py")
        _load_module_direct(f"{pkg_name}.api_client", INTEG_ROOT / "api_client.py")
        coord_mod = _load_module_direct(f"{pkg_name}.coordinator", INTEG_ROOT / "coordinator.py")
        views_mod = _load_module_direct(f"{pkg_name}.views", INTEG_ROOT / "views.py")

        persistent_payload, mobile_payload = coord_mod.build_notification_payloads(
            {
                "device_id": "dev_0123456789abcdef0123456789abcdef",
                "device_name": "Guest Laptop",
                "last_ip": "203.0.113.55",
                "first_seen": "2026-12-01T16:45:00+00:00",
                "credential_loss_suspected": True,
                "suspected_previous_device_id": "dev_fedcba9876543210fedcba9876543210",
            }
        )
        self.assertIn("/device-approval", persistent_payload["message"])
        self.assertIn("Credential Loss Alert", persistent_payload["message"])
        actions = mobile_payload["data"]["actions"]
        self.assertEqual(len(actions), 2)
        self.assertEqual(actions[0]["action"], "DAM_APPROVE:dev_0123456789abcdef0123456789abcdef")
        self.assertEqual(actions[1]["action"], "DAM_REJECT:dev_0123456789abcdef0123456789abcdef")

        # Non-admin user must raise Unauthorized
        with self.assertRaises(DummyUnauthorized):
            views_mod.verify_admin_user(SimpleNamespace(is_admin=False, name="regular_user"))
        with self.assertRaises(DummyUnauthorized):
            views_mod.verify_admin_user(None)
        self.assertEqual(
            views_mod.verify_admin_user(SimpleNamespace(is_admin=True, name="admin_user")),
            "admin_user",
        )


if __name__ == "__main__":
    unittest.main()
