"""Async tests for SQLite persistence, hash redaction, revocation, and credential-loss detection."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

GATEWAY_ROOT = Path(__file__).resolve().parents[1] / "addons" / "device_approval_gateway"
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

from gateway.crypto import SecretHasher, generate_browser_secret, generate_device_id  # noqa: E402
from gateway.storage import DeviceStorage, compute_client_profile_sig  # noqa: E402


class StorageAndCredentialLossTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "devices.db"
        self.storage = DeviceStorage(self.db_path)
        await self.storage.initialize()
        self.hasher = SecretHasher("pepper-for-storage-tests-0123456789")

    async def asyncTearDown(self) -> None:
        await self.storage.close()
        self._tmp.cleanup()

    async def test_device_lifecycle_and_hash_redaction(self) -> None:
        dev_id = generate_device_id()
        salt_hex, hash_hex = self.hasher.hash_secret(generate_browser_secret())
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36"

        created = await self.storage.create_pending_device(
            device_id=dev_id,
            device_name="",
            secret_salt=salt_hex,
            secret_hash=hash_hex,
            ip_address="192.168.1.25",
            user_agent=ua,
            client_profile_sig=compute_client_profile_sig(ua, "Windows"),
        )
        self.assertEqual(created["status"], "pending")
        self.assertEqual(created["device_name"], "Chrome on Windows PC")
        self.assertNotIn("secret_hash", created)
        self.assertNotIn("secret_salt", created)

        approved = await self.storage.set_device_status(
            device_id=dev_id, new_status="approved", actor="unit_admin"
        )
        assert approved is not None
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["credential_epoch"], 1)

        revoked = await self.storage.set_device_status(
            device_id=dev_id, new_status="revoked", actor="unit_admin"
        )
        assert revoked is not None
        self.assertEqual(revoked["status"], "revoked")
        self.assertEqual(revoked["credential_epoch"], 2)

        history = await self.storage.list_connection_history(device_id=dev_id)
        outcomes = [item["outcome"] for item in history]
        self.assertIn("enrolled", outcomes)
        self.assertIn("approved", outcomes)
        self.assertIn("revoked", outcomes)

    async def test_credential_loss_detection_still_blocks_device(self) -> None:
        ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Version/18.0 Safari/604.1"
        sig = compute_client_profile_sig(ua, "iOS")

        first_id = generate_device_id()
        s1, h1 = self.hasher.hash_secret(generate_browser_secret())
        await self.storage.create_pending_device(
            device_id=first_id,
            device_name="Alice iPhone",
            secret_salt=s1,
            secret_hash=h1,
            ip_address="192.168.1.88",
            user_agent=ua,
            client_profile_sig=sig,
        )
        await self.storage.set_device_status(
            device_id=first_id, new_status="approved", actor="admin"
        )

        # Same iPhone clears Safari data and reconnects without credentials:
        # Must STILL be pending (blocked), AND flag credential_loss_suspected!
        second_id = generate_device_id()
        s2, h2 = self.hasher.hash_secret(generate_browser_secret())
        second = await self.storage.create_pending_device(
            device_id=second_id,
            device_name="",
            secret_salt=s2,
            secret_hash=h2,
            ip_address="192.168.1.88",
            user_agent=ua,
            client_profile_sig=sig,
        )
        self.assertEqual(second["status"], "pending")
        self.assertTrue(second["credential_loss_suspected"])
        self.assertEqual(second["suspected_previous_device_id"], first_id)


if __name__ == "__main__":
    unittest.main()
