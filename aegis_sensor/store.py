"""SQLite store for the one-time codes and the audit log. One file, no server."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    actor   TEXT NOT NULL,
    event   TEXT NOT NULL,
    details TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_codes (  -- one-time codes of the "Add a device" button (onboarding.py)
    digest     TEXT PRIMARY KEY,   -- SHA-256 of the code, never the code itself
    created_by TEXT NOT NULL,
    expires_at REAL NOT NULL,
    used_at    REAL,
    device     TEXT,
    agent_id   TEXT
);
"""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str = "sensor.db"):
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    def _exec(self, sql: str, args: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.db.execute(sql, tuple(args))
            self.db.commit()
            return cur

    def _all(self, sql: str, args: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, tuple(args)).fetchall()]

    def _one(self, sql: str, args: Iterable[Any] = ()) -> dict[str, Any] | None:
        return next(iter(self._all(sql, args)), None)

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, event: str, details: dict[str, Any] | None = None) -> None:
        self._exec(
            "INSERT INTO audit(ts, actor, event, details) VALUES (?,?,?,?)",
            (now(), actor, event, json.dumps(details or {}, default=str)[:20000]),
        )

    def audit_log(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))

    # ----------------------------------------------------------- device codes
    def add_device_code(self, digest: str, user: str, expires_at: float) -> None:
        self._exec("INSERT INTO device_codes(digest, created_by, expires_at) VALUES (?,?,?)",
                   (digest, user, expires_at))

    def get_device_code(self, digest: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM device_codes WHERE digest=?", (digest,))

    def claim_device_code(self, digest: str, device: str, at: float) -> bool:
        """Use up a code. In one statement, so that it can only ever work once."""
        return self._exec("UPDATE device_codes SET used_at=?, device=? WHERE digest=? AND used_at IS NULL"
                          " AND expires_at>?", (at, device, digest, at)).rowcount == 1

    def release_device_code(self, digest: str) -> None:
        self._exec("UPDATE device_codes SET used_at=NULL, device=NULL WHERE digest=?", (digest,))

    def set_device_code_agent(self, digest: str, agent_id: str) -> None:
        self._exec("UPDATE device_codes SET agent_id=? WHERE digest=?", (agent_id, digest))
