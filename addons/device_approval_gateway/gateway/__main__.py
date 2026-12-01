"""CLI / Container entrypoint for the Device Approval Security Gateway."""

from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path
import signal

from .config import GatewayConfig
from .server import GatewayRuntime


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Device Approval Security Gateway")
    parser.add_argument(
        "--options",
        type=Path,
        default=Path("/data/options.json"),
        help="Path to Home Assistant Add-on options.json",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("/data"),
        help="Persistent data directory for SQLite DB, secrets, and PKI",
    )
    parser.add_argument(
        "--addon-config-dir",
        type=Path,
        default=None,
        help="Shared addon_config directory (/config) exposed to HA Terminal at /addon_configs/<slug>",
    )
    return parser.parse_args()


async def _run_forever(config: GatewayConfig) -> None:
    runtime = GatewayRuntime(config)
    await runtime.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            # Windows ProactorEventLoop does not support add_signal_handler
            pass

    try:
        await stop_event.wait()
    finally:
        await runtime.stop()


def main() -> None:
    args = parse_args()
    config = GatewayConfig.from_options_file(
        args.options, args.data_dir, addon_config_dir=args.addon_config_dir
    )
    logging.basicConfig(
        level=getattr(logging, config.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(_run_forever(config))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
