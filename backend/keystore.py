from __future__ import annotations

import os
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB = Path(__file__).parent / "data" / "vibeguard.db"

_lock = threading.Lock()
_initialized = False


def db_path() -> Path:
    return Path(os.getenv("VIBEGUARD_DB", str(DEFAULT_DB)))


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _ensure_schema() -> None:
    global _initialized
    if _initialized:
        return
    with _lock, _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS licenses (
                key TEXT PRIMARY KEY,
                tier TEXT NOT NULL,
                email TEXT,
                created_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS usage (
                identity TEXT NOT NULL,
                day TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (identity, day)
            )
            """
        )
    _initialized = True


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def issue_key(tier: str = "pro", email: str | None = None) -> str:
    _ensure_schema()
    tier = tier if tier in ("pro", "team") else "pro"
    key = f"vg_{tier}_{secrets.token_urlsafe(18)}"
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT INTO licenses (key, tier, email, created_at, revoked) VALUES (?, ?, ?, ?, 0)",
            (key, tier, email, _now()),
        )
    return key


def lookup_key(key: str) -> str | None:
    _ensure_schema()
    with _connect() as conn:
        row = conn.execute(
            "SELECT tier FROM licenses WHERE key = ? AND revoked = 0", (key,)
        ).fetchone()
    return row["tier"] if row else None


def revoke_key(key: str) -> bool:
    _ensure_schema()
    with _lock, _connect() as conn:
        cursor = conn.execute("UPDATE licenses SET revoked = 1 WHERE key = ?", (key,))
        return cursor.rowcount > 0


def list_keys() -> list[dict]:
    _ensure_schema()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT key, tier, email, created_at, revoked FROM licenses ORDER BY created_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def consume_usage(identity: str, limit: int) -> tuple[bool, int]:
    if limit <= 0:
        return True, -1
    _ensure_schema()
    day = today()
    with _lock, _connect() as conn:
        conn.execute(
            "DELETE FROM usage WHERE day != ?", (day,)
        )
        row = conn.execute(
            "SELECT count FROM usage WHERE identity = ? AND day = ?", (identity, day)
        ).fetchone()
        used = int(row["count"]) if row else 0
        if used >= limit:
            return False, 0
        conn.execute(
            """
            INSERT INTO usage (identity, day, count) VALUES (?, ?, 1)
            ON CONFLICT(identity, day) DO UPDATE SET count = count + 1
            """,
            (identity, day),
        )
        return True, limit - used - 1


def usage_snapshot(identity: str, limit: int) -> dict:
    if limit <= 0:
        return {"limit_today": 0, "used_today": 0, "remaining_today": -1}
    _ensure_schema()
    with _connect() as conn:
        row = conn.execute(
            "SELECT count FROM usage WHERE identity = ? AND day = ?", (identity, today())
        ).fetchone()
    used = int(row["count"]) if row else 0
    return {"limit_today": limit, "used_today": used, "remaining_today": max(0, limit - used)}
