"""Async SQLite (WAL) storage engine for Device Approval Manager.

Stores registered/pending/rejected/revoked devices (salted hashes only, never plaintext secrets),
per-device connection history, security audit events, and credential-loss detection metadata.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import sqlite3
import time
from typing import Any

VALID_STATUSES = frozenset({"pending", "approved", "rejected", "revoked"})


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def derive_friendly_device_name(user_agent: str) -> str:
    """Derive a clean, human-readable default label from User-Agent (display metadata only)."""
    ua = (user_agent or "").strip()
    if not ua:
        return "Unknown Device"

    ua_lower = ua.lower()
    if "homeassistant" in ua_lower or "home assistant" in ua_lower:
        if "android" in ua_lower or "okhttp" in ua_lower:
            return "HA Companion App (Android)"
        if "ios" in ua_lower or "iphone" in ua_lower or "ipad" in ua_lower or "cfnetwork" in ua_lower:
            return "HA Companion App (iOS)"
        return "HA Companion App"

    os_label = "Device"
    if "iphone" in ua_lower:
        os_label = "iPhone"
    elif "ipad" in ua_lower:
        os_label = "iPad"
    elif "android" in ua_lower:
        os_label = "Android"
    elif "windows" in ua_lower:
        os_label = "Windows PC"
    elif "macintosh" in ua_lower or "mac os x" in ua_lower:
        os_label = "Mac"
    elif "linux" in ua_lower:
        os_label = "Linux"

    browser_label = "Client"
    if "edg/" in ua_lower:
        browser_label = "Edge"
    elif "firefox/" in ua_lower:
        browser_label = "Firefox"
    elif "chrome/" in ua_lower and "safari/" in ua_lower:
        browser_label = "Chrome"
    elif "safari/" in ua_lower:
        browser_label = "Safari"
    elif "curl/" in ua_lower:
        browser_label = "CLI (curl)"

    return f"{browser_label} on {os_label}"


def compute_client_profile_sig(user_agent: str, sec_ch_ua_platform: str = "") -> str:
    """Compute a coarse normalized client family hash used ONLY for credential-loss hints."""
    friendly = derive_friendly_device_name(user_agent)
    platform = re.sub(r"[^a-z0-9_-]", "", (sec_ch_ua_platform or "").lower())[:32]
    # Extract major browser/OS family without volatile build numbers
    raw = f"{friendly.lower()}|{platform}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def sanitize_device_name(name: str, fallback: str = "Unnamed Device") -> str:
    """Strip control characters and enforce safe display length."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", (name or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        return fallback
    return cleaned[:64]


class DeviceStorage:
    """Thread-safe, non-blocking async SQLite WAL store for Device Approval Manager."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._conn: sqlite3.Connection | None = None
        self._lock = asyncio.Lock()
        # Throttle frequent last_seen SQLite updates: device_id -> (last_touch_mono, last_ip)
        self._touch_cache: dict[str, tuple[float, str]] = {}

    async def initialize(self) -> None:
        """Open SQLite in WAL mode and create schema + indexes."""
        async with self._lock:
            await asyncio.to_thread(self._init_sync)

    def _init_sync(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA wal_autocheckpoint=100;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected', 'revoked')),
                auth_method TEXT NOT NULL DEFAULT 'browser_cookie',
                secret_salt TEXT NOT NULL,
                secret_hash TEXT NOT NULL,
                subdomain_tag TEXT UNIQUE,
                subdomain_salt TEXT NOT NULL DEFAULT '',
                subdomain_hash TEXT NOT NULL DEFAULT '',
                mtls_serial_hex TEXT NOT NULL DEFAULT '',
                mtls_fingerprint TEXT NOT NULL DEFAULT '',
                credential_epoch INTEGER NOT NULL DEFAULT 1,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                approved_at TEXT,
                decided_by TEXT NOT NULL DEFAULT '',
                last_ip TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                client_profile_sig TEXT NOT NULL,
                credential_loss_suspected INTEGER NOT NULL DEFAULT 0,
                suspected_previous_device_id TEXT NOT NULL DEFAULT '',
                blocked_attempts INTEGER NOT NULL DEFAULT 0,
                total_connections INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
            CREATE INDEX IF NOT EXISTS idx_devices_subdomain_tag ON devices(subdomain_tag);
            CREATE INDEX IF NOT EXISTS idx_devices_profile ON devices(client_profile_sig, status);

            CREATE TABLE IF NOT EXISTS connection_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                auth_method TEXT NOT NULL,
                outcome TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                path TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_history_device_ts
                ON connection_history(device_id, id DESC);
            CREATE INDEX IF NOT EXISTS idx_history_ts
                ON connection_history(id DESC);

            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                event_type TEXT NOT NULL,
                device_id TEXT NOT NULL DEFAULT '',
                ip_address TEXT NOT NULL,
                details TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sec_events_ts ON security_events(id DESC);
            """
        )
        conn.commit()
        self._conn = conn

    async def close(self) -> None:
        """Close the SQLite connection cleanly."""
        async with self._lock:
            if self._conn is not None:
                conn = self._conn
                self._conn = None
                await asyncio.to_thread(conn.close)

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("DeviceStorage is not initialized or has been closed")
        return self._conn

    @staticmethod
    def _row_to_device(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["credential_loss_suspected"] = bool(data.get("credential_loss_suspected", 0))
        return data

    @staticmethod
    def _public_device_dict(row_dict: dict[str, Any]) -> dict[str, Any]:
        """Strip cryptographic hash & salt columns before returning to UI/API."""
        excluded = {
            "secret_salt",
            "secret_hash",
            "subdomain_salt",
            "subdomain_hash",
        }
        result = {k: v for k, v in row_dict.items() if k not in excluded}
        result["has_subdomain_credential"] = bool(row_dict.get("subdomain_tag"))
        result["has_mtls_credential"] = bool(row_dict.get("mtls_serial_hex"))
        return result

    async def get_device_internal(self, device_id: str) -> dict[str, Any] | None:
        """Fetch full internal device record (including hashes) for authentication checks."""
        async with self._lock:
            return await asyncio.to_thread(self._get_device_sync, device_id)

    def _get_device_sync(self, device_id: str) -> dict[str, Any] | None:
        conn = self._require_conn()
        cur = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,))
        row = cur.fetchone()
        return self._row_to_device(row) if row else None

    async def get_device_by_subdomain_tag(self, subdomain_tag: str) -> dict[str, Any] | None:
        """Fetch full internal device record by its capability subdomain tag."""
        async with self._lock:
            return await asyncio.to_thread(self._get_by_tag_sync, subdomain_tag)

    def _get_by_tag_sync(self, subdomain_tag: str) -> dict[str, Any] | None:
        conn = self._require_conn()
        cur = conn.execute("SELECT * FROM devices WHERE subdomain_tag = ?", (subdomain_tag,))
        row = cur.fetchone()
        return self._row_to_device(row) if row else None

    async def create_pending_device(
        self,
        *,
        device_id: str,
        device_name: str,
        secret_salt: str,
        secret_hash: str,
        ip_address: str,
        user_agent: str,
        client_profile_sig: str,
        auth_method: str = "browser_cookie",
        explicit_stale_device_id: str = "",
        request_path: str = "/",
    ) -> dict[str, Any]:
        """Insert a new pending device and evaluate credential-loss heuristics."""
        async with self._lock:
            return await asyncio.to_thread(
                self._create_pending_sync,
                device_id=device_id,
                device_name=sanitize_device_name(
                    device_name, derive_friendly_device_name(user_agent)
                ),
                secret_salt=secret_salt,
                secret_hash=secret_hash,
                ip_address=ip_address,
                user_agent=(user_agent or "")[:512],
                client_profile_sig=client_profile_sig,
                auth_method=auth_method,
                explicit_stale_device_id=explicit_stale_device_id,
                request_path=(request_path or "/")[:256],
            )

    def _create_pending_sync(
        self,
        *,
        device_id: str,
        device_name: str,
        secret_salt: str,
        secret_hash: str,
        ip_address: str,
        user_agent: str,
        client_profile_sig: str,
        auth_method: str,
        explicit_stale_device_id: str,
        request_path: str,
    ) -> dict[str, Any]:
        conn = self._require_conn()
        now = utc_now_iso()

        suspected_prev = ""
        if explicit_stale_device_id:
            cur = conn.execute(
                "SELECT device_id FROM devices WHERE device_id = ? AND status = 'approved'",
                (explicit_stale_device_id,),
            )
            row = cur.fetchone()
            if row:
                suspected_prev = str(row["device_id"])

        if not suspected_prev and client_profile_sig:
            # Advisory heuristic ONLY: check if an approved device had the same client family + IP
            cur = conn.execute(
                """
                SELECT device_id FROM devices
                WHERE status = 'approved'
                  AND client_profile_sig = ?
                  AND last_ip = ?
                ORDER BY last_seen DESC
                LIMIT 1
                """,
                (client_profile_sig, ip_address),
            )
            row = cur.fetchone()
            if row:
                suspected_prev = str(row["device_id"])

        cred_loss_flag = 1 if suspected_prev else 0
        conn.execute(
            """
            INSERT INTO devices (
                device_id, device_name, status, auth_method,
                secret_salt, secret_hash, credential_epoch,
                first_seen, last_seen, last_ip, user_agent,
                client_profile_sig, credential_loss_suspected,
                suspected_previous_device_id, blocked_attempts, total_connections
            ) VALUES (?, ?, 'pending', ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, 1, 0)
            """,
            (
                device_id,
                device_name,
                auth_method,
                secret_salt,
                secret_hash,
                now,
                now,
                ip_address,
                user_agent,
                client_profile_sig,
                cred_loss_flag,
                suspected_prev,
            ),
        )
        details = (
            f"Suspected lost credentials for {suspected_prev}"
            if suspected_prev
            else "New unregistered device blocked pending approval"
        )
        conn.execute(
            """
            INSERT INTO connection_history (
                device_id, timestamp, ip_address, auth_method, outcome, user_agent, path, details
            ) VALUES (?, ?, ?, ?, 'enrolled', ?, ?, ?)
            """,
            (device_id, now, ip_address, auth_method, user_agent, request_path, details),
        )
        conn.execute(
            """
            INSERT INTO security_events (
                timestamp, severity, event_type, device_id, ip_address, details
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                "WARNING" if cred_loss_flag else "INFO",
                "CREDENTIAL_LOSS_SUSPECTED" if cred_loss_flag else "NEW_DEVICE_PENDING",
                device_id,
                ip_address,
                f"{device_name} ({ip_address}) — {details}",
            ),
        )
        conn.commit()
        created = self._get_device_sync(device_id)
        assert created is not None
        return self._public_device_dict(created)

    async def record_allowed_access(
        self,
        *,
        device_id: str,
        ip_address: str,
        auth_method: str,
        user_agent: str,
        path: str,
    ) -> None:
        """Record allowed access (throttled so asset bursts don't thrash SQLite)."""
        now_mono = time.monotonic()
        prev = self._touch_cache.get(device_id)
        ip_changed = prev is None or prev[1] != ip_address
        if prev is not None and not ip_changed and (now_mono - prev[0]) < 15.0:
            return

        self._touch_cache[device_id] = (now_mono, ip_address)
        async with self._lock:
            await asyncio.to_thread(
                self._record_allowed_sync,
                device_id=device_id,
                ip_address=ip_address,
                auth_method=auth_method,
                user_agent=(user_agent or "")[:512],
                path=(path or "/")[:256],
                log_history=ip_changed or prev is None or (now_mono - prev[0]) >= 300.0,
            )

    def _record_allowed_sync(
        self,
        *,
        device_id: str,
        ip_address: str,
        auth_method: str,
        user_agent: str,
        path: str,
        log_history: bool,
    ) -> None:
        conn = self._require_conn()
        now = utc_now_iso()
        conn.execute(
            """
            UPDATE devices
            SET last_seen = ?, last_ip = ?, total_connections = total_connections + 1
            WHERE device_id = ?
            """,
            (now, ip_address, device_id),
        )
        if log_history:
            conn.execute(
                """
                INSERT INTO connection_history (
                    device_id, timestamp, ip_address, auth_method, outcome, user_agent, path, details
                ) VALUES (?, ?, ?, ?, 'allowed', ?, ?, 'Authenticated request forwarded')
                """,
                (device_id, now, ip_address, auth_method, user_agent, path),
            )
        conn.commit()

    async def record_blocked_attempt(
        self,
        *,
        device_id: str,
        status: str,
        ip_address: str,
        auth_method: str,
        user_agent: str,
        path: str,
        details: str = "",
    ) -> None:
        """Increment blocked_attempts and log blocked access attempt."""
        async with self._lock:
            await asyncio.to_thread(
                self._record_blocked_sync,
                device_id=device_id,
                status=status,
                ip_address=ip_address,
                auth_method=auth_method,
                user_agent=(user_agent or "")[:512],
                path=(path or "/")[:256],
                details=details[:256],
            )

    def _record_blocked_sync(
        self,
        *,
        device_id: str,
        status: str,
        ip_address: str,
        auth_method: str,
        user_agent: str,
        path: str,
        details: str,
    ) -> None:
        conn = self._require_conn()
        now = utc_now_iso()
        conn.execute(
            """
            UPDATE devices
            SET last_seen = ?, last_ip = ?, blocked_attempts = blocked_attempts + 1
            WHERE device_id = ?
            """,
            (now, ip_address, device_id),
        )
        outcome = f"{status}_blocked"
        conn.execute(
            """
            INSERT INTO connection_history (
                device_id, timestamp, ip_address, auth_method, outcome, user_agent, path, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (device_id, now, ip_address, auth_method, outcome, user_agent, path, details),
        )
        conn.commit()

    async def set_device_status(
        self,
        *,
        device_id: str,
        new_status: str,
        actor: str = "admin",
        ip_address: str = "control_api",
    ) -> dict[str, Any] | None:
        """Transition device to approved, rejected, or revoked (bumping epoch on revoke/reject)."""
        if new_status not in VALID_STATUSES:
            raise ValueError(f"Unsupported status: {new_status}")
        async with self._lock:
            return await asyncio.to_thread(
                self._set_status_sync,
                device_id=device_id,
                new_status=new_status,
                actor=actor,
                ip_address=ip_address,
            )

    def _set_status_sync(
        self,
        *,
        device_id: str,
        new_status: str,
        actor: str,
        ip_address: str,
    ) -> dict[str, Any] | None:
        conn = self._require_conn()
        existing = self._get_device_sync(device_id)
        if existing is None:
            return None

        now = utc_now_iso()
        bump_epoch = new_status in ("rejected", "revoked")
        new_epoch = int(existing["credential_epoch"]) + (1 if bump_epoch else 0)
        approved_at = now if new_status == "approved" else existing.get("approved_at")

        # On revocation, also clear mTLS serial so old client cert can never re-authenticate
        mtls_serial = "" if new_status in ("rejected", "revoked") else existing["mtls_serial_hex"]
        mtls_fp = "" if new_status in ("rejected", "revoked") else existing["mtls_fingerprint"]

        conn.execute(
            """
            UPDATE devices
            SET status = ?,
                credential_epoch = ?,
                approved_at = ?,
                decided_by = ?,
                mtls_serial_hex = ?,
                mtls_fingerprint = ?,
                credential_loss_suspected = CASE WHEN ? = 'approved' THEN 0 ELSE credential_loss_suspected END
            WHERE device_id = ?
            """,
            (
                new_status,
                new_epoch,
                approved_at,
                actor[:64],
                mtls_serial,
                mtls_fp,
                new_status,
                device_id,
            ),
        )
        conn.execute(
            """
            INSERT INTO connection_history (
                device_id, timestamp, ip_address, auth_method, outcome, user_agent, path, details
            ) VALUES (?, ?, ?, 'admin_action', ?, '', '/control/status', ?)
            """,
            (
                device_id,
                now,
                ip_address,
                new_status,
                f"Status changed from {existing['status']} to {new_status} by {actor}",
            ),
        )
        conn.execute(
            """
            INSERT INTO security_events (
                timestamp, severity, event_type, device_id, ip_address, details
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                "WARNING" if new_status in ("rejected", "revoked") else "INFO",
                f"DEVICE_{new_status.upper()}",
                device_id,
                ip_address,
                f"Device '{existing['device_name']}' ({device_id}) marked {new_status} by {actor}",
            ),
        )
        conn.commit()
        self._touch_cache.pop(device_id, None)
        updated = self._get_device_sync(device_id)
        assert updated is not None
        return self._public_device_dict(updated)

    async def bootstrap_first_pending_device(
        self, *, actor: str = "ha_terminal_bootstrap", ip_address: str = "control_api"
    ) -> tuple[str, dict[str, Any] | None]:
        """Atomically approve the very first pending device ONLY if 0 approved and 1 pending exist.

        Returns:
            ("ok", device_dict) on success
            ("already_bootstrapped", None) if >= 1 approved devices already exist
            ("no_pending", None) if 0 pending devices exist
            ("multiple_pending", None) if > 1 pending devices exist (prevents race hijack)
        """
        async with self._lock:
            return await asyncio.to_thread(self._bootstrap_first_sync, actor, ip_address)

    def _bootstrap_first_sync(
        self, actor: str, ip_address: str
    ) -> tuple[str, dict[str, Any] | None]:
        conn = self._require_conn()
        approved_count = int(
            conn.execute("SELECT COUNT(*) FROM devices WHERE status = 'approved'").fetchone()[0]
        )
        if approved_count > 0:
            return "already_bootstrapped", None

        pending_rows = conn.execute(
            "SELECT device_id FROM devices WHERE status = 'pending' ORDER BY first_seen ASC"
        ).fetchall()
        if len(pending_rows) == 0:
            return "no_pending", None
        if len(pending_rows) > 1:
            return "multiple_pending", None

        target_id = str(pending_rows[0]["device_id"])
        approved_dev = self._set_status_sync(
            device_id=target_id,
            new_status="approved",
            actor=actor,
            ip_address=ip_address,
        )
        return "ok", approved_dev

    async def rename_device(self, *, device_id: str, new_name: str) -> dict[str, Any] | None:
        """Update friendly device name."""
        clean_name = sanitize_device_name(new_name)
        async with self._lock:
            return await asyncio.to_thread(self._rename_sync, device_id, clean_name)

    def _rename_sync(self, device_id: str, clean_name: str) -> dict[str, Any] | None:
        conn = self._require_conn()
        cur = conn.execute(
            "UPDATE devices SET device_name = ? WHERE device_id = ?",
            (clean_name, device_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        updated = self._get_device_sync(device_id)
        return self._public_device_dict(updated) if updated else None

    async def delete_device(self, device_id: str) -> bool:
        """Delete a rejected/revoked device record if explicitly requested by admin."""
        async with self._lock:
            return await asyncio.to_thread(self._delete_sync, device_id)

    def _delete_sync(self, device_id: str) -> bool:
        conn = self._require_conn()
        cur = conn.execute("DELETE FROM devices WHERE device_id = ?", (device_id,))
        conn.commit()
        self._touch_cache.pop(device_id, None)
        return cur.rowcount > 0

    async def attach_subdomain_credential(
        self,
        *,
        device_id: str,
        subdomain_tag: str,
        subdomain_salt: str,
        subdomain_hash: str,
        actor: str = "admin",
    ) -> dict[str, Any] | None:
        """Attach or rotate a capability subdomain credential on an approved device."""
        async with self._lock:
            return await asyncio.to_thread(
                self._attach_subdomain_sync,
                device_id,
                subdomain_tag,
                subdomain_salt,
                subdomain_hash,
                actor,
            )

    def _attach_subdomain_sync(
        self,
        device_id: str,
        subdomain_tag: str,
        subdomain_salt: str,
        subdomain_hash: str,
        actor: str,
    ) -> dict[str, Any] | None:
        conn = self._require_conn()
        existing = self._get_device_sync(device_id)
        if existing is None:
            return None
        now = utc_now_iso()
        auth_method = (
            "mobile_subdomain"
            if existing["auth_method"] == "browser_cookie"
            else "multi"
        )
        conn.execute(
            """
            UPDATE devices
            SET subdomain_tag = ?, subdomain_salt = ?, subdomain_hash = ?, auth_method = ?
            WHERE device_id = ?
            """,
            (subdomain_tag, subdomain_salt, subdomain_hash, auth_method, device_id),
        )
        conn.execute(
            """
            INSERT INTO connection_history (
                device_id, timestamp, ip_address, auth_method, outcome, user_agent, path, details
            ) VALUES (?, ?, 'control_api', 'mobile_subdomain', 'subdomain_issued', '', '/control/mobile', ?)
            """,
            (device_id, now, f"Capability subdomain credential issued by {actor}"),
        )
        conn.commit()
        updated = self._get_device_sync(device_id)
        return self._public_device_dict(updated) if updated else None

    async def attach_mtls_credential(
        self,
        *,
        device_id: str,
        serial_hex: str,
        fingerprint_sha256: str,
        actor: str = "admin",
    ) -> dict[str, Any] | None:
        """Bind an issued ECDSA P-256 client certificate serial to a device."""
        async with self._lock:
            return await asyncio.to_thread(
                self._attach_mtls_sync,
                device_id,
                serial_hex.lower().lstrip("0") or "0",
                fingerprint_sha256.lower(),
                actor,
            )

    def _attach_mtls_sync(
        self,
        device_id: str,
        serial_hex: str,
        fingerprint_sha256: str,
        actor: str,
    ) -> dict[str, Any] | None:
        conn = self._require_conn()
        existing = self._get_device_sync(device_id)
        if existing is None:
            return None
        now = utc_now_iso()
        auth_method = "mtls_cert" if existing["auth_method"] == "browser_cookie" else "multi"
        conn.execute(
            """
            UPDATE devices
            SET mtls_serial_hex = ?, mtls_fingerprint = ?, auth_method = ?
            WHERE device_id = ?
            """,
            (serial_hex, fingerprint_sha256, auth_method, device_id),
        )
        conn.execute(
            """
            INSERT INTO connection_history (
                device_id, timestamp, ip_address, auth_method, outcome, user_agent, path, details
            ) VALUES (?, ?, 'control_api', 'mtls_cert', 'mtls_issued', '', '/control/mtls', ?)
            """,
            (device_id, now, f"ECDSA P-256 mTLS client certificate issued by {actor}"),
        )
        conn.commit()
        updated = self._get_device_sync(device_id)
        return self._public_device_dict(updated) if updated else None

    async def list_devices(self, status: str | None = None) -> list[dict[str, Any]]:
        """List devices (redacting secret hashes), optionally filtered by status."""
        async with self._lock:
            return await asyncio.to_thread(self._list_devices_sync, status)

    def _list_devices_sync(self, status: str | None) -> list[dict[str, Any]]:
        conn = self._require_conn()
        if status:
            cur = conn.execute(
                "SELECT * FROM devices WHERE status = ? ORDER BY last_seen DESC",
                (status,),
            )
        else:
            cur = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC")
        return [self._public_device_dict(self._row_to_device(r)) for r in cur.fetchall()]

    async def list_connection_history(
        self, *, device_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Return recent connection history entries."""
        safe_limit = max(1, min(500, int(limit)))
        async with self._lock:
            return await asyncio.to_thread(self._list_history_sync, device_id, safe_limit)

    def _list_history_sync(self, device_id: str | None, limit: int) -> list[dict[str, Any]]:
        conn = self._require_conn()
        if device_id:
            cur = conn.execute(
                """
                SELECT h.*, COALESCE(d.device_name, '') AS device_name
                FROM connection_history h
                LEFT JOIN devices d ON d.device_id = h.device_id
                WHERE h.device_id = ?
                ORDER BY h.id DESC
                LIMIT ?
                """,
                (device_id, limit),
            )
        else:
            cur = conn.execute(
                """
                SELECT h.*, COALESCE(d.device_name, '') AS device_name
                FROM connection_history h
                LEFT JOIN devices d ON d.device_id = h.device_id
                ORDER BY h.id DESC
                LIMIT ?
                """,
                (limit,),
            )
        return [dict(r) for r in cur.fetchall()]

    async def log_security_event(
        self,
        *,
        severity: str,
        event_type: str,
        ip_address: str,
        details: str,
        device_id: str = "",
    ) -> None:
        """Persist a security event to the audit log."""
        async with self._lock:
            await asyncio.to_thread(
                self._log_sec_sync,
                severity=severity.upper(),
                event_type=event_type,
                device_id=device_id,
                ip_address=ip_address,
                details=details[:512],
            )

    def _log_sec_sync(
        self,
        *,
        severity: str,
        event_type: str,
        device_id: str,
        ip_address: str,
        details: str,
    ) -> None:
        conn = self._require_conn()
        conn.execute(
            """
            INSERT INTO security_events (timestamp, severity, event_type, device_id, ip_address, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (utc_now_iso(), severity, event_type, device_id, ip_address, details),
        )
        conn.commit()

    async def list_security_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent security audit events."""
        safe_limit = max(1, min(500, int(limit)))
        async with self._lock:
            return await asyncio.to_thread(self._list_sec_sync, safe_limit)

    def _list_sec_sync(self, limit: int) -> list[dict[str, Any]]:
        conn = self._require_conn()
        cur = conn.execute(
            "SELECT * FROM security_events ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(r) for r in cur.fetchall()]
