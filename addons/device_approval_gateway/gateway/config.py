"""Configuration loader and secret bootstrapper for the Security Gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
import logging
import os
from pathlib import Path
import secrets
from typing import Any

_LOGGER = logging.getLogger(__name__)


def _write_private_file(path: Path, content: str) -> None:
    """Atomically write a sensitive file with fsync and owner-only permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        # Windows filesystems may not support POSIX mode bits fully.
        pass
    os.replace(tmp_path, path)


@dataclass(slots=True)
class GatewayConfig:
    """Validated runtime configuration for the Device Approval Security Gateway."""

    data_dir: Path
    addon_config_dir: Path | None = None
    upstream_ha_url: str = "http://homeassistant:8123"
    proxy_listen_host: str = "0.0.0.0"
    proxy_listen_port: int = 8099
    enable_mtls_listener: bool = True
    mtls_listen_port: int = 8443
    control_listen_host: str = "127.0.0.1"
    control_listen_port: int = 8098
    control_api_secret: str = ""
    cookie_master_secret: str = ""
    server_pepper: str = ""
    base_domain: str = ""
    trusted_downstream_proxies: list[str] = field(
        default_factory=lambda: ["127.0.0.1/32", "172.30.32.0/23"]
    )
    rate_limit_requests_per_minute: int = 300
    rate_limit_unauth_per_minute: int = 30
    rate_limit_enrollments_per_15min: int = 5
    session_proof_ttl_seconds: int = 900
    replay_window_seconds: int = 60
    notify_ha_directly: bool = True
    supervisor_token: str = ""
    supervisor_api_url: str = "http://supervisor/core/api"
    log_level: str = "info"

    _trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        init=False, repr=False, default_factory=list
    )

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.upstream_ha_url = self.upstream_ha_url.rstrip("/")
        self.base_domain = self.base_domain.strip().lower().lstrip(".")
        if not self.supervisor_token:
            self.supervisor_token = os.environ.get("SUPERVISOR_TOKEN", "")
        self._bootstrap_secrets()
        self._compile_trusted_networks()

    def _bootstrap_secrets(self) -> None:
        """Load or generate persistent cryptographic secrets in data_dir."""
        secrets_path = self.data_dir / "secrets.json"
        persisted: dict[str, str] = {}
        if secrets_path.exists():
            try:
                persisted = json.loads(secrets_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as err:
                raise RuntimeError(
                    f"Failed to parse gateway secrets file {secrets_path}; failing closed"
                ) from err

        updated = False
        if not self.cookie_master_secret:
            self.cookie_master_secret = persisted.get("cookie_master_secret") or secrets.token_hex(32)
            if "cookie_master_secret" not in persisted:
                persisted["cookie_master_secret"] = self.cookie_master_secret
                updated = True

        if not self.server_pepper:
            self.server_pepper = persisted.get("server_pepper") or secrets.token_hex(32)
            if "server_pepper" not in persisted:
                persisted["server_pepper"] = self.server_pepper
                updated = True

        if not self.control_api_secret:
            if "control_api_secret" in persisted and persisted["control_api_secret"]:
                self.control_api_secret = persisted["control_api_secret"]
            else:
                self.control_api_secret = secrets.token_urlsafe(32)
                persisted["control_api_secret"] = self.control_api_secret
                updated = True
                _LOGGER.warning(
                    "Generated first-run Control API secret in %s/secrets.json. "
                    "Configure 'control_api_secret' explicitly in Add-on options or read "
                    "/data/secrets.json when pairing the Custom Integration.",
                    self.data_dir,
                )

        if len(self.control_api_secret) < 24:
            raise ValueError("control_api_secret must be at least 24 characters long.")

        if updated or not secrets_path.exists():
            _write_private_file(secrets_path, json.dumps(persisted, indent=2))

    def _compile_trusted_networks(self) -> None:
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in self.trusted_downstream_proxies:
            cleaned = entry.strip()
            if not cleaned:
                continue
            networks.append(ipaddress.ip_network(cleaned, strict=False))
        self._trusted_networks = networks

    def is_trusted_proxy(self, peer_ip: str | None) -> bool:
        """Return True only if the immediate TCP peer belongs to trusted_downstream_proxies."""
        if not peer_ip:
            return False
        try:
            # Strip IPv6 zone index if present
            normalized = peer_ip.split("%", 1)[0]
            addr = ipaddress.ip_address(normalized)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
            return any(addr in net for net in self._trusted_networks)
        except ValueError:
            return False

    @property
    def database_path(self) -> Path:
        return self.data_dir / "devices.db"

    @property
    def pki_dir(self) -> Path:
        return self.data_dir / "pki"

    @classmethod
    def from_options_file(
        cls, options_path: Path, data_dir: Path, addon_config_dir: Path | None = None
    ) -> "GatewayConfig":
        """Load configuration from Home Assistant Add-on /data/options.json."""
        raw: dict[str, Any] = {}
        if options_path.exists():
            raw = json.loads(options_path.read_text(encoding="utf-8"))

        return cls(
            data_dir=data_dir,
            addon_config_dir=addon_config_dir,
            upstream_ha_url=str(raw.get("upstream_ha_url", "http://homeassistant:8123")),
            proxy_listen_host=str(raw.get("proxy_listen_host", "0.0.0.0")),
            proxy_listen_port=int(raw.get("proxy_listen_port", 8099)),
            enable_mtls_listener=bool(raw.get("enable_mtls_listener", True)),
            mtls_listen_port=int(raw.get("mtls_listen_port", 8443)),
            control_listen_host=str(raw.get("control_listen_host", "0.0.0.0")),
            control_listen_port=int(raw.get("control_listen_port", 8098)),
            control_api_secret=str(raw.get("control_api_secret", "") or ""),
            base_domain=str(raw.get("base_domain", "") or ""),
            trusted_downstream_proxies=list(
                raw.get("trusted_downstream_proxies", ["127.0.0.1/32", "172.30.32.0/23"])
            ),
            rate_limit_requests_per_minute=int(raw.get("rate_limit_requests_per_minute", 300)),
            rate_limit_unauth_per_minute=int(raw.get("rate_limit_unauth_per_minute", 30)),
            rate_limit_enrollments_per_15min=int(raw.get("rate_limit_enrollments_per_15min", 5)),
            session_proof_ttl_seconds=int(raw.get("session_proof_ttl_seconds", 900)),
            notify_ha_directly=bool(raw.get("notify_ha_directly", True)),
            log_level=str(raw.get("log_level", "info")),
        )
