"""Runtime orchestrator for the Device Approval Security Gateway listeners."""

from __future__ import annotations

import logging

from aiohttp import web

from .config import GatewayConfig
from .control_api import ControlAPIServer
from .crypto import DeviceCertificateAuthority, SecretHasher, TokenSigner
from .ha_notifier import SupervisorNotifier
from .proxy import SecurityGatewayProxy
from .storage import DeviceStorage
from .terminal_cli import provision_ha_terminal_cli

_LOGGER = logging.getLogger(__name__)


class GatewayRuntime:
    """Manages storage, PKI, HTTP proxy, optional mTLS proxy, and internal Control API."""

    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.storage = DeviceStorage(config.database_path)
        self.hasher = SecretHasher(config.server_pepper)
        self.signer = TokenSigner(config.cookie_master_secret)
        self.ca = DeviceCertificateAuthority(config.pki_dir, base_domain=config.base_domain)
        self.notifier = SupervisorNotifier(
            api_url=config.supervisor_api_url,
            supervisor_token=config.supervisor_token,
            enabled=config.notify_ha_directly,
        )
        self.proxy = SecurityGatewayProxy(
            config=config,
            storage=self.storage,
            hasher=self.hasher,
            signer=self.signer,
            ca=self.ca,
            notifier=self.notifier,
        )
        self.control = ControlAPIServer(
            config=config,
            storage=self.storage,
            hasher=self.hasher,
            ca=self.ca,
            proxy=self.proxy,
        )

        self._proxy_runner: web.AppRunner | None = None
        self._control_runner: web.AppRunner | None = None
        self._http_site: web.TCPSite | None = None
        self._mtls_site: web.TCPSite | None = None
        self._control_site: web.TCPSite | None = None

    async def start(self) -> None:
        """Initialize storage, PKI, and network listeners."""
        await self.storage.initialize()
        self.ca.ensure_initialized()
        await self.proxy.start_client_session()

        proxy_app = self.proxy.create_app()
        self._proxy_runner = web.AppRunner(proxy_app, access_log=None)
        await self._proxy_runner.setup()

        self._http_site = web.TCPSite(
            self._proxy_runner,
            host=self.config.proxy_listen_host,
            port=self.config.proxy_listen_port,
        )
        await self._http_site.start()

        if self.config.enable_mtls_listener:
            ssl_ctx = self.ca.create_server_ssl_context()
            self._mtls_site = web.TCPSite(
                self._proxy_runner,
                host=self.config.proxy_listen_host,
                port=self.config.mtls_listen_port,
                ssl_context=ssl_ctx,
            )
            await self._mtls_site.start()

        control_app = self.control.create_app()
        self._control_runner = web.AppRunner(control_app, access_log=None)
        await self._control_runner.setup()
        self._control_site = web.TCPSite(
            self._control_runner,
            host=self.config.control_listen_host,
            port=self.config.control_listen_port,
        )
        await self._control_site.start()

        provision_ha_terminal_cli(
            addon_config_dir=self.config.addon_config_dir,
            control_api_secret=self.config.control_api_secret,
            control_port=self.bound_control_port,
        )

        _LOGGER.info(
            "Device Approval Security Gateway running: HTTP=%s:%s, mTLS=%s, Control=%s:%s -> Upstream=%s",
            self.config.proxy_listen_host,
            self.config.proxy_listen_port,
            f"{self.config.proxy_listen_host}:{self.config.mtls_listen_port}"
            if self.config.enable_mtls_listener
            else "disabled",
            self.config.control_listen_host,
            self.config.control_listen_port,
            self.config.upstream_ha_url,
        )

    @property
    def bound_proxy_port(self) -> int:
        assert self._http_site is not None and self._http_site._server is not None
        return int(self._http_site._server.sockets[0].getsockname()[1])

    @property
    def bound_mtls_port(self) -> int | None:
        if self._mtls_site is None or self._mtls_site._server is None:
            return None
        return int(self._mtls_site._server.sockets[0].getsockname()[1])

    @property
    def bound_control_port(self) -> int:
        assert self._control_site is not None and self._control_site._server is not None
        return int(self._control_site._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        """Stop all listeners, close active WebSockets, and flush SQLite cleanly."""
        await self.proxy.close_client_session()
        if self._proxy_runner is not None:
            await self._proxy_runner.cleanup()
            self._proxy_runner = None
        if self._control_runner is not None:
            await self._control_runner.cleanup()
            self._control_runner = None
        await self.storage.close()
