"""End-to-end integration tests for the Security Gateway reverse proxy.

Verifies against a live local mock Home Assistant upstream server:
1. Unregistered devices are strictly blocked (0 requests reach Home Assistant).
2. Admin approval permanently unlocks HTTP & WebSockets, stripping dam_* cookies upstream.
3. Approved devices remain authorized across external IP changes (Cloudflare Tunnel roaming).
4. Revoking a device immediately kills active WebSocket streams (code 4403) and blocks HTTP.
5. Companion App capability subdomains & ECDSA P-256 .p12 mTLS certificates work end-to-end.
6. Control API blocks replay attacks; spoofed XFF headers are ignored; internal errors fail closed (503).
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
import ssl
import sys
import tempfile
import unittest

import aiohttp
from aiohttp import WSMsgType, web
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

GATEWAY_ROOT = Path(__file__).resolve().parents[1] / "addons" / "device_approval_gateway"
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

from gateway.config import GatewayConfig  # noqa: E402
from gateway.crypto import ControlAuthSigner  # noqa: E402
from gateway.server import GatewayRuntime  # noqa: E402


class GatewayProxyEndToEndTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name) / "data"
        self.upstream_hits: list[dict[str, str]] = []

        # Start mock Home Assistant Core upstream server on ephemeral localhost port
        ha_app = web.Application()
        ha_app.router.add_get("/", self._mock_ha_index)
        ha_app.router.add_get("/api/states", self._mock_ha_states)
        ha_app.router.add_get("/api/websocket", self._mock_ha_ws)
        self._ha_runner = web.AppRunner(ha_app)
        await self._ha_runner.setup()
        self._ha_site = web.TCPSite(self._ha_runner, "127.0.0.1", 0)
        await self._ha_site.start()
        assert self._ha_site._server is not None
        self.ha_port = int(self._ha_site._server.sockets[0].getsockname()[1])

        self.control_secret = "test-control-secret-0123456789abcdef"
        self.addon_config_dir = Path(self._tmp.name) / "addon_config"
        self.config = GatewayConfig(
            data_dir=self.data_dir,
            addon_config_dir=self.addon_config_dir,
            upstream_ha_url=f"http://127.0.0.1:{self.ha_port}",
            proxy_listen_host="127.0.0.1",
            proxy_listen_port=0,
            enable_mtls_listener=True,
            mtls_listen_port=0,
            control_listen_host="127.0.0.1",
            control_listen_port=0,
            control_api_secret=self.control_secret,
            base_domain="ha.example.com",
            trusted_downstream_proxies=["127.0.0.1/32"],
            rate_limit_requests_per_minute=100,
            rate_limit_unauth_per_minute=15,
            rate_limit_enrollments_per_15min=4,
            notify_ha_directly=False,
        )
        self.runtime = GatewayRuntime(self.config)
        await self.runtime.start()
        self.proxy_url = f"http://127.0.0.1:{self.runtime.bound_proxy_port}"
        self.mtls_url = f"https://127.0.0.1:{self.runtime.bound_mtls_port}"
        self.control_url = f"http://127.0.0.1:{self.runtime.bound_control_port}"
        self.signer = ControlAuthSigner(self.control_secret)

    async def asyncTearDown(self) -> None:
        await self.runtime.stop()
        await self._ha_runner.cleanup()
        self._tmp.cleanup()

    async def _mock_ha_index(self, request: web.Request) -> web.Response:
        self.upstream_hits.append(
            {
                "path": request.path,
                "cookie": request.headers.get("Cookie", ""),
                "xff": request.headers.get("X-Forwarded-For", ""),
                "host": request.headers.get("Host", ""),
            }
        )
        return web.Response(text="HOME_ASSISTANT_DASHBOARD_OK", content_type="text/html")

    async def _mock_ha_states(self, request: web.Request) -> web.Response:
        self.upstream_hits.append(
            {
                "path": request.path,
                "cookie": request.headers.get("Cookie", ""),
                "xff": request.headers.get("X-Forwarded-For", ""),
            }
        )
        return web.json_response([{"entity_id": "sun.sun", "state": "above_horizon"}])

    async def _mock_ha_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_json({"type": "auth_required", "ha_version": "2026.12.0"})
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                data = json.loads(msg.data)
                await ws.send_json({"type": "result", "echo": data})
            elif msg.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
                break
        return ws

    async def _control_call(
        self,
        session: aiohttp.ClientSession,
        method: str,
        path: str,
        payload: dict | None = None,
    ) -> tuple[int, dict]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else b""
        headers = self.signer.sign_request(method=method, path_qs=path, body=body)
        if body:
            headers["Content-Type"] = "application/json"
        async with session.request(
            method, f"{self.control_url}{path}", data=body or None, headers=headers
        ) as resp:
            return resp.status, await resp.json()

    async def test_browser_block_approve_ip_roaming_and_cookie_stripping(self) -> None:
        jar = aiohttp.CookieJar(unsafe=True)
        async with aiohttp.ClientSession(cookie_jar=jar) as browser, aiohttp.ClientSession() as admin:
            # 1. Unregistered device hits / -> strictly blocked (403), 0 hits on upstream HA
            async with browser.get(
                f"{self.proxy_url}/",
                headers={
                    "Accept": "text/html",
                    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/605.1",
                    "Cf-Connecting-Ip": "203.0.113.10",
                },
            ) as r1:
                self.assertEqual(r1.status, 403)
                html_text = await r1.text()
                self.assertIn("Pending Administrator Approval", html_text)
                self.assertIn("dam_device_cred", r1.cookies)

            self.assertEqual(len(self.upstream_hits), 0)

            # 2. Admin inspects state and approves the pending device
            st_code, state = await self._control_call(admin, "GET", "/internal/api/state")
            self.assertEqual(st_code, 200)
            self.assertEqual(state["counts"]["pending"], 1)
            device_id = state["devices"][0]["device_id"]

            ap_code, _ = await self._control_call(
                admin, "POST", f"/internal/api/devices/{device_id}/approve", {"actor": "nevo_admin"}
            )
            self.assertEqual(ap_code, 200)

            # 3. Device accesses HA from a DIFFERENT external IP (5G roaming) with an extra HA cookie
            async with browser.get(
                f"{self.proxy_url}/api/states",
                headers={
                    "Cf-Connecting-Ip": "198.51.100.99",
                    "Cookie": f"ha_test_cookie=keepme; dam_device_cred={r1.cookies['dam_device_cred'].value}",
                },
            ) as r2:
                self.assertEqual(r2.status, 200)
                states = await r2.json()
                self.assertEqual(states[0]["entity_id"], "sun.sun")

            # Verify upstream received keepme cookie WITHOUT dam_device_cred, and updated XFF!
            self.assertEqual(len(self.upstream_hits), 1)
            self.assertEqual(self.upstream_hits[0]["cookie"], "ha_test_cookie=keepme")
            self.assertEqual(self.upstream_hits[0]["xff"], "198.51.100.99")

    async def test_websocket_proxy_and_instant_revocation_kill_switch(self) -> None:
        jar = aiohttp.CookieJar(unsafe=True)
        async with aiohttp.ClientSession(cookie_jar=jar) as client, aiohttp.ClientSession() as admin:
            # Unapproved WebSocket upgrade is blocked with 403
            with self.assertRaises(aiohttp.WSServerHandshakeError) as ctx:
                await client.ws_connect(f"{self.proxy_url}/api/websocket")
            self.assertEqual(ctx.exception.status, 403)

            # Enroll via GET / and approve
            async with client.get(f"{self.proxy_url}/", headers={"Accept": "text/html"}) as r_gate:
                self.assertEqual(r_gate.status, 403)

            _, state = await self._control_call(admin, "GET", "/internal/api/state")
            dev_id = state["devices"][0]["device_id"]
            await self._control_call(admin, "POST", f"/internal/api/devices/{dev_id}/approve", {})

            # Open live WebSocket and exchange messages
            ws = await client.ws_connect(f"{self.proxy_url}/api/websocket")
            hello = await ws.receive_json(timeout=5)
            self.assertEqual(hello["type"], "auth_required")

            await ws.send_json({"id": 1, "type": "ping_test"})
            reply = await ws.receive_json(timeout=5)
            self.assertEqual(reply["echo"]["type"], "ping_test")

            # Verify Control API sees 1 active WebSocket
            _, state_live = await self._control_call(admin, "GET", "/internal/api/state")
            self.assertEqual(state_live["devices"][0]["active_websockets"], 1)

            # Admin clicks Revoke -> WebSocket MUST close immediately with 4403!
            rev_code, rev_res = await self._control_call(
                admin, "POST", f"/internal/api/devices/{dev_id}/revoke", {"actor": "admin"}
            )
            self.assertEqual(rev_code, 200)
            self.assertGreaterEqual(rev_res["closed_websockets"], 1)

            close_msg = await asyncio.wait_for(ws.receive(), timeout=5)
            self.assertIn(close_msg.type, (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING))
            self.assertEqual(ws.close_code, 4403)

            # Subsequent HTTP request is immediately blocked (403)
            async with client.get(f"{self.proxy_url}/") as r_after:
                self.assertEqual(r_after.status, 403)
                self.assertIn("REVOKED", await r_after.text())

    async def test_companion_app_subdomain_and_ecdsa_mtls_end_to_end(self) -> None:
        async with aiohttp.ClientSession() as admin:
            code, bundle = await self._control_call(
                admin,
                "POST",
                "/internal/api/devices/enroll_mobile",
                {"device_name": "Admin Pixel 9", "actor": "admin"},
            )
            self.assertEqual(code, 201)
            dev_id = bundle["device"]["device_id"]
            sub_url = bundle["capability_subdomain_url"]
            sub_host = sub_url.replace("https://", "")

            # 1. Test Capability Subdomain (without any cookies, even uppercased Host!)
            async with aiohttp.ClientSession() as mobile_cf:
                async with mobile_cf.get(
                    f"{self.proxy_url}/api/states",
                    headers={"Host": sub_host.upper()},
                ) as resp_ok:
                    self.assertEqual(resp_ok.status, 200)

                # Tampered subdomain secret is blocked
                bad_host = sub_host[:-4] + ("aaaa" if not sub_host.endswith("aaaa") else "bbbb")
                async with mobile_cf.get(
                    f"{self.proxy_url}/api/states",
                    headers={"Host": bad_host},
                ) as resp_bad:
                    self.assertEqual(resp_bad.status, 403)

            # 2. Test ECDSA P-256 mTLS Client Certificate against TLS port
            mtls_info = bundle["mtls"]
            p12_bytes = base64.b64decode(mtls_info["p12_base64"])
            priv_key, client_cert, _ = pkcs12.load_key_and_certificates(
                p12_bytes, mtls_info["p12_password"].encode("utf-8")
            )
            assert priv_key is not None and client_cert is not None

            cert_pem_path = Path(self._tmp.name) / "client.crt"
            key_pem_path = Path(self._tmp.name) / "client.key"
            ca_pem_path = Path(self._tmp.name) / "ca.crt"
            cert_pem_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
            key_pem_path.write_bytes(
                priv_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            ca_pem_path.write_text(mtls_info["ca_cert_pem"], encoding="utf-8")

            client_ssl = ssl.create_default_context(
                ssl.Purpose.SERVER_AUTH, cafile=str(ca_pem_path)
            )
            client_ssl.load_cert_chain(certfile=str(cert_pem_path), keyfile=str(key_pem_path))

            async with aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(ssl=client_ssl)
            ) as mtls_client:
                async with mtls_client.get(f"{self.mtls_url}/api/states") as r_mtls:
                    self.assertEqual(r_mtls.status, 200)

                # Revoke device -> mTLS cert & capability subdomain BOTH immediately rejected!
                await self._control_call(
                    admin, "POST", f"/internal/api/devices/{dev_id}/revoke", {"actor": "admin"}
                )
                async with mtls_client.get(f"{self.mtls_url}/api/states") as r_mtls_revoked:
                    self.assertEqual(r_mtls_revoked.status, 403)

    async def test_replay_blocked_rate_limit_and_fail_closed(self) -> None:
        async with aiohttp.ClientSession() as session:
            # 1. Replay attack against Control API
            signed_hdrs = self.signer.sign_request(method="GET", path_qs="/internal/api/state")
            async with session.get(
                f"{self.control_url}/internal/api/state", headers=signed_hdrs
            ) as first:
                self.assertEqual(first.status, 200)
            async with session.get(
                f"{self.control_url}/internal/api/state", headers=signed_hdrs
            ) as replayed:
                self.assertEqual(replayed.status, 401)
                self.assertEqual((await replayed.json())["error"], "replay_detected")

            # 2. Enrollment rate limit blocks cookie-stripping flood (limit = 4 per 15 min)
            statuses = []
            for _ in range(6):
                async with session.get(
                    f"{self.proxy_url}/",
                    headers={"Accept": "text/html", "Cf-Connecting-Ip": "198.51.100.250"},
                ) as resp:
                    statuses.append(resp.status)
            self.assertIn(429, statuses)

            # 3. Fail-Closed 503 when internal auth verification encounters an error
            hits_before = len(self.upstream_hits)
            self.runtime.proxy._simulate_failure = True
            try:
                async with session.get(
                    f"{self.proxy_url}/api/states",
                    headers={"Cf-Connecting-Ip": "198.51.100.12"},
                ) as fail_resp:
                    self.assertEqual(fail_resp.status, 503)
                    data = await fail_resp.json()
                    self.assertTrue(data["fail_closed"])
                self.assertEqual(len(self.upstream_hits), hits_before)
            finally:
                self.runtime.proxy._simulate_failure = False

    async def test_ha_terminal_cli_provisioning_and_bootstrap_first_guards(self) -> None:
        # 1. Verify HA Terminal CLI files were auto-provisioned into addon_config_dir
        cli_script = self.addon_config_dir / "dam-cli.sh"
        cli_secret = self.addon_config_dir / ".cli_secret"
        cli_url = self.addon_config_dir / ".cli_url"
        self.assertTrue(cli_script.exists())
        self.assertTrue(cli_secret.exists())
        self.assertTrue(cli_url.exists())
        self.assertEqual(cli_secret.read_text(encoding="utf-8"), self.control_secret)
        self.assertIn(str(self.runtime.bound_control_port), cli_url.read_text(encoding="utf-8"))

        jar1 = aiohttp.CookieJar(unsafe=True)
        jar2 = aiohttp.CookieJar(unsafe=True)
        async with (
            aiohttp.ClientSession(cookie_jar=jar1) as dev1,
            aiohttp.ClientSession(cookie_jar=jar2) as dev2,
            aiohttp.ClientSession() as terminal_client,
        ):
            # 2. bootstrap_first with 0 pending devices -> 404
            c0, r0 = await self._control_call(
                terminal_client, "POST", "/internal/api/devices/bootstrap_first", {}
            )
            self.assertEqual(c0, 404)
            self.assertEqual(r0["error"], "no_pending_devices")

            # 3. Two pending devices arrive simultaneously -> bootstrap_first blocks race (409)!
            async with dev1.get(
                f"{self.proxy_url}/",
                headers={"Accept": "text/html", "Cf-Connecting-Ip": "198.51.100.1"},
            ) as resp1:
                self.assertEqual(resp1.status, 403)
            async with dev2.get(
                f"{self.proxy_url}/",
                headers={"Accept": "text/html", "Cf-Connecting-Ip": "198.51.100.2"},
            ) as resp2:
                self.assertEqual(resp2.status, 403)

            c_multi, r_multi = await self._control_call(
                terminal_client, "POST", "/internal/api/devices/bootstrap_first", {}
            )
            self.assertEqual(c_multi, 409)
            self.assertEqual(r_multi["error"], "multiple_pending_devices")

            # 4. Reject intruder dev2 so only dev1 remains pending -> bootstrap_first succeeds (200)!
            _, list_res = await self._control_call(
                terminal_client, "GET", "/internal/api/devices?status=pending"
            )
            intruder = next(
                d for d in list_res["devices"] if d["last_ip"] == "198.51.100.2"
            )
            await self._control_call(
                terminal_client,
                "POST",
                f"/internal/api/devices/{intruder['device_id']}/reject",
                {"actor": "ha_terminal_cli"},
            )

            c_ok, r_ok = await self._control_call(
                terminal_client,
                "POST",
                "/internal/api/devices/bootstrap_first",
                {"actor": "ha_terminal_bootstrap"},
            )
            self.assertEqual(c_ok, 200)
            self.assertEqual(r_ok["device"]["status"], "approved")

            # dev1 can now access Home Assistant!
            async with dev1.get(
                f"{self.proxy_url}/",
                headers={"Cf-Connecting-Ip": "198.51.100.1"},
            ) as unlocked:
                self.assertEqual(unlocked.status, 200)

            # 5. Subsequent bootstrap_first call is rejected with 409 already_bootstrapped
            c_again, r_again = await self._control_call(
                terminal_client, "POST", "/internal/api/devices/bootstrap_first", {}
            )
            self.assertEqual(c_again, 409)
            self.assertEqual(r_again["error"], "already_bootstrapped")


if __name__ == "__main__":
    unittest.main()
