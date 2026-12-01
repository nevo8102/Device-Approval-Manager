"""Local emergency recovery CLI for administrators with console/container shell access.

Usage inside the Add-on container:
  python3 -m gateway.cli list --data-dir /data
  python3 -m gateway.cli approve dev_<id> --data-dir /data
  python3 -m gateway.cli revoke dev_<id> --data-dir /data
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from .storage import DeviceStorage


async def _run() -> int:
    parser = argparse.ArgumentParser(description="Device Approval Gateway Local Recovery CLI")
    parser.add_argument("command", choices=["list", "approve", "reject", "revoke"])
    parser.add_argument("device_id", nargs="?", default="")
    parser.add_argument("--data-dir", type=Path, default=Path("/data"))
    args = parser.parse_args()

    storage = DeviceStorage(args.data_dir / "devices.db")
    await storage.initialize()
    try:
        if args.command == "list":
            devices = await storage.list_devices()
            print(json.dumps(devices, indent=2))
            return 0

        if not args.device_id:
            print("Error: device_id is required for approve/reject/revoke")
            return 2

        status_map = {
            "approve": "approved",
            "reject": "rejected",
            "revoke": "revoked",
        }
        updated = await storage.set_device_status(
            device_id=args.device_id,
            new_status=status_map[args.command],
            actor="local_console_cli",
            ip_address="127.0.0.1",
        )
        if updated is None:
            print(f"Error: Device '{args.device_id}' not found.")
            return 1
        print(json.dumps(updated, indent=2))
        return 0
    finally:
        await storage.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_run()))
