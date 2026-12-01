"""Unit tests for cryptographic primitives, anti-replay nonces, subdomains, and ECDSA P-256 PKI."""

from __future__ import annotations

import base64
from pathlib import Path
import sys
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12

GATEWAY_ROOT = Path(__file__).resolve().parents[1] / "addons" / "device_approval_gateway"
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

from gateway.crypto import (  # noqa: E402
    ControlAuthSigner,
    DeviceCertificateAuthority,
    ReplayGuard,
    SecretHasher,
    TokenSigner,
    format_subdomain_host,
    generate_browser_secret,
    generate_device_id,
    generate_subdomain_credentials,
    parse_subdomain_host,
)


class CryptoAndReplayTests(unittest.TestCase):
    def test_secret_hasher_and_cache_invalidation(self) -> None:
        hasher = SecretHasher("test-server-pepper-secret-0123456789")
        dev_id = generate_device_id()
        secret = generate_browser_secret()
        salt_hex, hash_hex = hasher.hash_secret(secret)

        self.assertNotIn(secret, hash_hex)
        # First call computes PBKDF2; second call hits verified cache
        self.assertTrue(
            hasher.verify_secret(
                device_id=dev_id,
                epoch=1,
                secret=secret,
                salt_hex=salt_hex,
                expected_hash_hex=hash_hex,
            )
        )
        self.assertTrue(
            hasher.verify_secret(
                device_id=dev_id,
                epoch=1,
                secret=secret,
                salt_hex=salt_hex,
                expected_hash_hex=hash_hex,
            )
        )
        self.assertFalse(
            hasher.verify_secret(
                device_id=dev_id,
                epoch=1,
                secret="wrong-secret",
                salt_hex=salt_hex,
                expected_hash_hex=hash_hex,
            )
        )
        hasher.invalidate_device(dev_id)
        self.assertEqual(len(hasher._verified_cache), 0)

    def test_cookie_and_gate_token_tamper_and_replay(self) -> None:
        signer = TokenSigner("master-signing-key-abcdef0123456789")
        dev_id = generate_device_id()
        secret = generate_browser_secret()

        cookie = signer.create_device_cookie(device_id=dev_id, secret=secret, epoch=2)
        parsed = signer.parse_device_cookie(cookie)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.device_id, dev_id)
        self.assertEqual(parsed.secret, secret)
        self.assertEqual(parsed.epoch, 2)

        # Tampering with epoch invalidates HMAC
        tampered = cookie.replace(".2.", ".1.", 1)
        self.assertIsNone(signer.parse_device_cookie(tampered))

        # Single-use gate token blocks replay
        replay = ReplayGuard(window_seconds=900)
        gate_tok = signer.create_gate_token(device_id=dev_id, purpose="rename")
        ok1, _ = signer.verify_gate_token(
            gate_tok,
            expected_device_id=dev_id,
            expected_purpose="rename",
            replay_guard=replay,
        )
        ok2, reason2 = signer.verify_gate_token(
            gate_tok,
            expected_device_id=dev_id,
            expected_purpose="rename",
            replay_guard=replay,
        )
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "replay_detected")

    def test_control_api_hmac_and_replay_guard(self) -> None:
        auth = ControlAuthSigner("super-secret-control-key-9876543210")
        guard = ReplayGuard(window_seconds=60)
        body = b'{"actor":"admin"}'
        headers = auth.sign_request(
            method="POST",
            path_qs="/internal/api/devices/dev_1/approve",
            body=body,
        )

        ok, reason = auth.verify_request(
            method="POST",
            path_qs="/internal/api/devices/dev_1/approve",
            headers=headers,
            body=body,
            replay_guard=guard,
        )
        self.assertTrue(ok, reason)

        # Exact replay is rejected
        ok_replay, reason_replay = auth.verify_request(
            method="POST",
            path_qs="/internal/api/devices/dev_1/approve",
            headers=headers,
            body=body,
            replay_guard=guard,
        )
        self.assertFalse(ok_replay)
        self.assertEqual(reason_replay, "replay_detected")

        # Stale timestamp is rejected
        stale_headers = auth.sign_request(
            method="GET",
            path_qs="/internal/api/state",
            timestamp=int(time.time()) - 180,
        )
        ok_stale, reason_stale = auth.verify_request(
            method="GET",
            path_qs="/internal/api/state",
            headers=stale_headers,
            body=b"",
            replay_guard=guard,
        )
        self.assertFalse(ok_stale)
        self.assertEqual(reason_stale, "timestamp_out_of_window")

    def test_case_insensitive_dns_capability_subdomain(self) -> None:
        tag, secret = generate_subdomain_credentials()
        host = format_subdomain_host(tag, secret, "ha.example.com")
        label = host.split(".", 1)[0]
        self.assertLessEqual(len(label), 63)

        # Uppercase Host normalization must preserve exact tag & secret
        parsed = parse_subdomain_host(host.upper() + ":443", "ha.example.com")
        self.assertEqual(parsed, (tag, secret))
        self.assertIsNone(parse_subdomain_host("ha.example.com", "ha.example.com"))

    def test_ecdsa_p256_client_pkcs12_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca = DeviceCertificateAuthority(Path(tmp) / "pki", base_domain="ha.example.com")
            dev_id = generate_device_id()
            bundle = ca.issue_client_pkcs12(device_id=dev_id, device_name="Test iPhone")

            raw_p12 = base64.b64decode(bundle.p12_base64)
            key, cert, add_certs = pkcs12.load_key_and_certificates(
                raw_p12, bundle.p12_password.encode("utf-8")
            )
            self.assertIsInstance(key, ec.EllipticCurvePrivateKey)
            assert cert is not None
            self.assertEqual(len(add_certs), 1)


if __name__ == "__main__":
    unittest.main()
