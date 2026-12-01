"""Cryptographic primitives for Device Approval Manager.

Provides:
- CSPRNG device IDs, 256-bit browser secrets, and RFC-1123 lowercase base32 subdomain secrets
- Salted PBKDF2-HMAC-SHA256 secret hashing with server pepper and constant-time verification
- Bounded fast verification cache invalidated on epoch/revocation updates
- HMAC-SHA256 signed cookies, rotating session proofs, and single-use gate challenge tokens
- HMAC-SHA256 + Timestamp + Nonce anti-replay signing & verification for the Control API
- ECDSA P-256 Device Certificate Authority & PKCS#12 (.p12) client certificate issuance for mTLS
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import re
import secrets
import ssl
import threading
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PBKDF2_ITERATIONS = 210_000
DEVICE_ID_RE = re.compile(r"^dev_[0-9a-f]{32}$")
SUBDOMAIN_LABEL_RE = re.compile(r"^mob-([0-9a-f]{10})-([a-z2-7]{32})$")


def generate_device_id() -> str:
    """Return a globally unique, unguessable device identifier."""
    return f"dev_{uuid.uuid4().hex}"


def generate_browser_secret() -> str:
    """Return a 256-bit URL-safe cryptographic secret."""
    return secrets.token_urlsafe(32)


def generate_subdomain_credentials() -> tuple[str, str]:
    """Generate a (subdomain_tag, base32_secret) safe for case-insensitive DNS Host headers.

    Returns:
        subdomain_tag: 10-hex lookup identifier
        secret: 32 lowercase RFC-4648 base32 chars (160 bits of entropy)
    """
    tag = secrets.token_hex(5)
    raw = secrets.token_bytes(20)
    secret = base64.b32encode(raw).decode("ascii").lower().rstrip("=")
    return tag, secret


def format_subdomain_host(tag: str, secret: str, base_domain: str) -> str:
    """Build the full capability hostname for the Home Assistant Companion App."""
    clean_domain = base_domain.strip().lower().lstrip(".")
    if not clean_domain:
        raise ValueError("base_domain must be configured to issue capability subdomains")
    return f"mob-{tag}-{secret}.{clean_domain}"


def parse_subdomain_host(host_header: str, base_domain: str) -> tuple[str, str] | None:
    """Extract (subdomain_tag, secret) if Host matches mob-<tag>-<secret>.<base_domain>."""
    if not host_header or not base_domain:
        return None
    host_only = host_header.split(":", 1)[0].strip().lower().rstrip(".")
    clean_base = base_domain.strip().lower().lstrip(".").rstrip(".")
    suffix = f".{clean_base}"
    if not host_only.endswith(suffix):
        return None
    prefix = host_only[: -len(suffix)]
    match = SUBDOMAIN_LABEL_RE.match(prefix)
    if not match:
        return None
    return match.group(1), match.group(2)


class SecretHasher:
    """PBKDF2-HMAC-SHA256 secret hasher with pepper and revocable verification cache."""

    def __init__(self, server_pepper: str, cache_ttl_seconds: int = 60, max_cache: int = 2048) -> None:
        self._pepper = server_pepper.encode("utf-8")
        self._cache_ttl = cache_ttl_seconds
        self._max_cache = max_cache
        self._lock = threading.Lock()
        # Maps (device_id, epoch) -> (fast_digest_bytes, expires_monotonic)
        self._verified_cache: OrderedDict[tuple[str, int], tuple[bytes, float]] = OrderedDict()

    def _peppered_material(self, secret: str) -> bytes:
        return hmac.new(self._pepper, secret.encode("utf-8"), hashlib.sha256).digest()

    def hash_secret(self, secret: str, salt: bytes | None = None) -> tuple[str, str]:
        """Hash a secret with random 128-bit salt using PBKDF2-HMAC-SHA256."""
        salt_bytes = salt if salt is not None else secrets.token_bytes(16)
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            self._peppered_material(secret),
            salt_bytes,
            PBKDF2_ITERATIONS,
        )
        return salt_bytes.hex(), derived.hex()

    def verify_secret(
        self,
        *,
        device_id: str,
        epoch: int,
        secret: str,
        salt_hex: str,
        expected_hash_hex: str,
    ) -> bool:
        """Constant-time verification with bounded epoch-scoped cache."""
        if not secret or not salt_hex or not expected_hash_hex:
            return False

        peppered = self._peppered_material(secret)
        cache_key = (device_id, epoch)
        now = time.monotonic()

        with self._lock:
            cached = self._verified_cache.get(cache_key)
            if cached is not None:
                cached_digest, expires_at = cached
                if now < expires_at:
                    return hmac.compare_digest(cached_digest, peppered)
                self._verified_cache.pop(cache_key, None)

        try:
            salt_bytes = bytes.fromhex(salt_hex)
            expected_bytes = bytes.fromhex(expected_hash_hex)
        except ValueError:
            return False

        derived = hashlib.pbkdf2_hmac("sha256", peppered, salt_bytes, PBKDF2_ITERATIONS)
        if not hmac.compare_digest(derived, expected_bytes):
            return False

        with self._lock:
            self._verified_cache[cache_key] = (peppered, now + self._cache_ttl)
            self._verified_cache.move_to_end(cache_key)
            while len(self._verified_cache) > self._max_cache:
                self._verified_cache.popitem(last=False)
        return True

    def invalidate_device(self, device_id: str) -> None:
        """Immediately purge all cached entries for a device on revoke/reject/rotation."""
        with self._lock:
            to_remove = [key for key in self._verified_cache if key[0] == device_id]
            for key in to_remove:
                self._verified_cache.pop(key, None)


class ReplayGuard:
    """Bounded TTL nonce store enforcing timestamp freshness and single-use nonces."""

    def __init__(self, window_seconds: int = 60, max_entries: int = 20_000) -> None:
        self._window = window_seconds
        self._max_entries = max_entries
        self._seen: OrderedDict[str, float] = OrderedDict()

    def _prune(self, now_mono: float) -> None:
        while self._seen:
            oldest_nonce, expires_at = next(iter(self._seen.items()))
            if expires_at <= now_mono or len(self._seen) > self._max_entries:
                self._seen.pop(oldest_nonce, None)
            else:
                break

    def verify_and_record(
        self, *, namespace: str, timestamp: int, nonce: str, now_wall: float | None = None
    ) -> tuple[bool, str]:
        """Validate clock skew and ensure (namespace, nonce) has not been replayed."""
        if not nonce or len(nonce) < 12 or len(nonce) > 128:
            return False, "invalid_nonce_format"

        current_wall = time.time() if now_wall is None else now_wall
        if abs(current_wall - timestamp) > self._window:
            return False, "timestamp_out_of_window"

        now_mono = time.monotonic()
        self._prune(now_mono)

        scoped_key = f"{namespace}:{nonce}"
        if scoped_key in self._seen:
            return False, "replay_detected"

        # Retain nonces for 2x window + 5s to completely cover the valid timestamp skew interval
        self._seen[scoped_key] = now_mono + (self._window * 2) + 5.0
        return True, "ok"


@dataclass(frozen=True, slots=True)
class ParsedDeviceCookie:
    """Verified envelope extracted from dam_device_cred."""

    device_id: str
    secret: str
    epoch: int
    issued_at: int


@dataclass(frozen=True, slots=True)
class ParsedSessionProof:
    """Verified rotating session proof cookie."""

    device_id: str
    epoch: int
    issued_at: int
    nonce: str


class TokenSigner:
    """Domain-separated HMAC-SHA256 signer for browser credentials, session proofs & gate tokens."""

    def __init__(self, master_secret: str) -> None:
        master_bytes = master_secret.encode("utf-8")
        self._cred_key = hmac.new(master_bytes, b"dam-cred-cookie-v1", hashlib.sha256).digest()
        self._proof_key = hmac.new(master_bytes, b"dam-session-proof-v1", hashlib.sha256).digest()
        self._gate_key = hmac.new(master_bytes, b"dam-gate-action-v1", hashlib.sha256).digest()

    @staticmethod
    def _sign(key: bytes, payload: str) -> str:
        digest = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    def create_device_cookie(
        self, *, device_id: str, secret: str, epoch: int, issued_at: int | None = None
    ) -> str:
        ts = int(time.time()) if issued_at is None else int(issued_at)
        payload = f"v1.{device_id}.{secret}.{epoch}.{ts}"
        sig = self._sign(self._cred_key, payload)
        return f"{payload}.{sig}"

    def parse_device_cookie(self, raw_cookie: str | None) -> ParsedDeviceCookie | None:
        if not raw_cookie or len(raw_cookie) > 512:
            return None
        parts = raw_cookie.split(".")
        if len(parts) != 6 or parts[0] != "v1":
            return None
        _, device_id, secret, epoch_str, ts_str, provided_sig = parts
        if not DEVICE_ID_RE.match(device_id) or not secret:
            return None
        try:
            epoch = int(epoch_str)
            issued_at = int(ts_str)
        except ValueError:
            return None
        payload = f"v1.{device_id}.{secret}.{epoch}.{issued_at}"
        expected_sig = self._sign(self._cred_key, payload)
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None
        return ParsedDeviceCookie(
            device_id=device_id,
            secret=secret,
            epoch=epoch,
            issued_at=issued_at,
        )

    def create_session_proof(
        self, *, device_id: str, epoch: int, issued_at: int | None = None
    ) -> str:
        ts = int(time.time()) if issued_at is None else int(issued_at)
        nonce = secrets.token_urlsafe(12)
        payload = f"sp1.{device_id}.{epoch}.{ts}.{nonce}"
        sig = self._sign(self._proof_key, payload)
        return f"{payload}.{sig}"

    def verify_session_proof(
        self,
        raw_proof: str | None,
        *,
        expected_device_id: str,
        expected_epoch: int,
        ttl_seconds: int,
        now_wall: float | None = None,
    ) -> ParsedSessionProof | None:
        if not raw_proof or len(raw_proof) > 512:
            return None
        parts = raw_proof.split(".")
        if len(parts) != 6 or parts[0] != "sp1":
            return None
        _, device_id, epoch_str, ts_str, nonce, provided_sig = parts
        try:
            epoch = int(epoch_str)
            issued_at = int(ts_str)
        except ValueError:
            return None
        if device_id != expected_device_id or epoch != expected_epoch:
            return None
        payload = f"sp1.{device_id}.{epoch}.{issued_at}.{nonce}"
        expected_sig = self._sign(self._proof_key, payload)
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None
        now = time.time() if now_wall is None else now_wall
        if now - issued_at > ttl_seconds or issued_at - now > 60:
            return None
        return ParsedSessionProof(
            device_id=device_id, epoch=epoch, issued_at=issued_at, nonce=nonce
        )

    def create_gate_token(
        self, *, device_id: str, purpose: str, issued_at: int | None = None
    ) -> str:
        ts = int(time.time()) if issued_at is None else int(issued_at)
        nonce = secrets.token_urlsafe(16)
        payload = f"gt1.{device_id}.{purpose}.{ts}.{nonce}"
        sig = self._sign(self._gate_key, payload)
        return f"{payload}.{sig}"

    def verify_gate_token(
        self,
        token: str | None,
        *,
        expected_device_id: str,
        expected_purpose: str,
        replay_guard: ReplayGuard | None = None,
        max_age_seconds: int = 900,
    ) -> tuple[bool, str]:
        if not token or len(token) > 512:
            return False, "missing_or_malformed_token"
        parts = token.split(".")
        if len(parts) != 6 or parts[0] != "gt1":
            return False, "invalid_token_version"
        _, device_id, purpose, ts_str, nonce, provided_sig = parts
        if device_id != expected_device_id or purpose != expected_purpose:
            return False, "token_scope_mismatch"
        try:
            issued_at = int(ts_str)
        except ValueError:
            return False, "invalid_timestamp"
        payload = f"gt1.{device_id}.{purpose}.{issued_at}.{nonce}"
        expected_sig = self._sign(self._gate_key, payload)
        if not hmac.compare_digest(provided_sig, expected_sig):
            return False, "invalid_signature"
        now = time.time()
        if now - issued_at > max_age_seconds or issued_at - now > 60:
            return False, "token_expired"
        if replay_guard is not None:
            # Gate form submissions use replay_guard with max_age window
            ok, reason = replay_guard.verify_and_record(
                namespace=f"gate:{purpose}",
                timestamp=int(now),
                nonce=f"{issued_at}:{nonce}",
                now_wall=now,
            )
            if not ok:
                return False, reason
        return True, "ok"


class ControlAuthSigner:
    """Signs and verifies Control API requests using HMAC-SHA256 + Timestamp + Nonce."""

    HEADER_TIMESTAMP = "X-DAM-Timestamp"
    HEADER_NONCE = "X-DAM-Nonce"
    HEADER_SIGNATURE = "X-DAM-Signature"

    def __init__(self, api_secret: str) -> None:
        self._key = api_secret.encode("utf-8")

    @staticmethod
    def canonical_payload(
        *, method: str, path_qs: str, timestamp: int, nonce: str, body: bytes
    ) -> bytes:
        body_hash = hashlib.sha256(body).hexdigest()
        text = f"{method.upper()}\n{path_qs}\n{timestamp}\n{nonce}\n{body_hash}"
        return text.encode("utf-8")

    def sign_request(
        self,
        *,
        method: str,
        path_qs: str,
        body: bytes = b"",
        timestamp: int | None = None,
        nonce: str | None = None,
    ) -> dict[str, str]:
        ts = int(time.time()) if timestamp is None else int(timestamp)
        req_nonce = secrets.token_urlsafe(18) if nonce is None else nonce
        canonical = self.canonical_payload(
            method=method, path_qs=path_qs, timestamp=ts, nonce=req_nonce, body=body
        )
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        return {
            self.HEADER_TIMESTAMP: str(ts),
            self.HEADER_NONCE: req_nonce,
            self.HEADER_SIGNATURE: sig,
        }

    def verify_request(
        self,
        *,
        method: str,
        path_qs: str,
        headers: dict[str, str] | object,
        body: bytes,
        replay_guard: ReplayGuard,
    ) -> tuple[bool, str]:
        getter = getattr(headers, "get", None)
        if getter is None:
            return False, "invalid_headers"
        ts_raw = getter(self.HEADER_TIMESTAMP)
        nonce = getter(self.HEADER_NONCE)
        sig = getter(self.HEADER_SIGNATURE)
        if not ts_raw or not nonce or not sig:
            return False, "missing_auth_headers"
        try:
            timestamp = int(ts_raw)
        except ValueError:
            return False, "invalid_timestamp_header"

        canonical = self.canonical_payload(
            method=method, path_qs=path_qs, timestamp=timestamp, nonce=nonce, body=body
        )
        expected_sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, "invalid_hmac_signature"

        return replay_guard.verify_and_record(
            namespace="control_api", timestamp=timestamp, nonce=nonce
        )


@dataclass(frozen=True, slots=True)
class IssuedClientCertBundle:
    """PKCS#12 client certificate bundle for Home Assistant Companion App mTLS."""

    device_id: str
    serial_hex: str
    fingerprint_sha256: str
    p12_base64: str
    p12_password: str
    ca_cert_pem: str
    expires_at: str


class DeviceCertificateAuthority:
    """ECDSA P-256 Private CA for issuing & verifying Companion App mTLS certificates."""

    def __init__(self, pki_dir: Path, base_domain: str = "") -> None:
        self._pki_dir = Path(pki_dir)
        self._base_domain = base_domain.strip().lower().lstrip(".")
        self._pki_dir.mkdir(parents=True, exist_ok=True)
        self._ca_key_path = self._pki_dir / "device_ca.key"
        self._ca_cert_path = self._pki_dir / "device_ca.crt"
        self._server_key_path = self._pki_dir / "server.key"
        self._server_cert_path = self._pki_dir / "server.crt"
        self._ca_key: ec.EllipticCurvePrivateKey | None = None
        self._ca_cert: x509.Certificate | None = None

    def ensure_initialized(self) -> None:
        """Load or generate the ECDSA P-256 Device Root CA and Gateway TLS certificate."""
        if self._ca_key_path.exists() and self._ca_cert_path.exists():
            self._ca_key = serialization.load_pem_private_key(
                self._ca_key_path.read_bytes(), password=None
            )  # type: ignore[assignment]
            self._ca_cert = x509.load_pem_x509_certificate(self._ca_cert_path.read_bytes())
        else:
            self._generate_ca()

        if not (self._server_key_path.exists() and self._server_cert_path.exists()):
            self._generate_server_cert()

    def _write_private_bytes(self, path: Path, payload: bytes) -> None:
        path.write_bytes(payload)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _generate_ca(self) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Home Assistant Device Approval"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Device Approval Manager Root CA"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        self._write_private_bytes(
            self._ca_key_path,
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
        )
        self._ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self._ca_key = key
        self._ca_cert = cert

    def _generate_server_cert(self) -> None:
        assert self._ca_key is not None and self._ca_cert is not None
        server_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        san_entries: list[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.DNSName("homeassistant.local"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
        if self._base_domain:
            san_entries.append(x509.DNSName(self._base_domain))
            san_entries.append(x509.DNSName(f"*.{self._base_domain}"))

        cn = self._base_domain or "homeassistant.local"
        cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Home Assistant Gateway"),
                        x509.NameAttribute(NameOID.COMMON_NAME, cn),
                    ]
                )
            )
            .issuer_name(self._ca_cert.subject)
            .public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .sign(self._ca_key, hashes.SHA256())
        )
        self._write_private_bytes(
            self._server_key_path,
            server_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
        )
        self._server_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def issue_client_pkcs12(
        self, *, device_id: str, device_name: str, valid_days: int = 1095
    ) -> IssuedClientCertBundle:
        """Issue an ECDSA P-256 client certificate (compatible with iOS & Android Companion Apps)."""
        self.ensure_initialized()
        assert self._ca_key is not None and self._ca_cert is not None

        client_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        expires = now + timedelta(days=valid_days)
        serial = x509.random_serial_number()
        safe_label = (device_name or device_id)[:48]

        cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HA Approved Device"),
                        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, safe_label),
                        x509.NameAttribute(NameOID.COMMON_NAME, device_id),
                    ]
                )
            )
            .issuer_name(self._ca_cert.subject)
            .public_key(client_key.public_key())
            .serial_number(serial)
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(client_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=True,
            )
            .sign(self._ca_key, hashes.SHA256())
        )

        export_password = secrets.token_urlsafe(12)
        p12_bytes = pkcs12.serialize_key_and_certificates(
            name=safe_label.encode("utf-8"),
            key=client_key,
            cert=cert,
            cas=[self._ca_cert],
            encryption_algorithm=serialization.BestAvailableEncryption(
                export_password.encode("utf-8")
            ),
        )
        serial_hex = format(serial, "x").lower()
        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        ca_pem = self._ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        return IssuedClientCertBundle(
            device_id=device_id,
            serial_hex=serial_hex,
            fingerprint_sha256=fingerprint,
            p12_base64=base64.b64encode(p12_bytes).decode("ascii"),
            p12_password=export_password,
            ca_cert_pem=ca_pem,
            expires_at=expires.isoformat(),
        )

    def create_server_ssl_context(self) -> ssl.SSLContext:
        """Build a TLS 1.2+ server SSLContext requesting optional mTLS client certs from our CA."""
        self.ensure_initialized()
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_OPTIONAL
        ctx.load_cert_chain(
            certfile=str(self._server_cert_path),
            keyfile=str(self._server_key_path),
        )
        ctx.load_verify_locations(cafile=str(self._ca_cert_path))
        return ctx

    @staticmethod
    def extract_verified_peer_identity(peercert_dict: dict | None) -> tuple[str, str] | None:
        """Extract (device_id, serial_hex) from Python's verified peercert dict."""
        if not peercert_dict:
            return None
        serial_raw = peercert_dict.get("serialNumber")
        if not serial_raw or not isinstance(serial_raw, str):
            return None
        serial_hex = serial_raw.strip().lower().lstrip("0") or "0"

        subject = peercert_dict.get("subject", ())
        common_name = ""
        for rdn in subject:
            for key, val in rdn:
                if key == "commonName":
                    common_name = str(val)
                    break
        if not DEVICE_ID_RE.match(common_name):
            return None
        return common_name, serial_hex
