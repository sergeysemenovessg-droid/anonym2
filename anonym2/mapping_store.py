"""
Persistent mapping store with encryption.

Stores anonymization sessions in SQLite with Fernet-encrypted mapping data.
Supports lookup by session_id, fingerprint (original or anonymized).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet

from .config import settings

logger = logging.getLogger("anonym2")


def _derive_fernet_key(secret: str) -> bytes:
    """Derive a valid 32-byte Fernet key from an arbitrary string."""
    raw = hashlib.sha256(secret.encode()).digest()
    return base64.urlsafe_b64encode(raw)


class MappingStore:
    """SQLite-backed persistent mapping store with Fernet encryption."""

    def __init__(self, db_path: str | None = None) -> None:
        self._db_path = db_path or settings.database_path
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)

        key_str = settings.ensure_encryption_key()
        self._fernet = Fernet(_derive_fernet_key(key_str))
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with self._get_conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    original_fingerprint TEXT NOT NULL,
                    anonymized_fingerprint TEXT NOT NULL,
                    mapping_encrypted BLOB NOT NULL,
                    source_type TEXT DEFAULT 'text',
                    source_name TEXT DEFAULT '',
                    entities_found INTEGER DEFAULT 0,
                    entity_types TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_orig_fp ON sessions(original_fingerprint)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_anon_fp ON sessions(anonymized_fingerprint)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_created ON sessions(created_at)")

    def _encrypt_mapping(self, mapping: dict[str, str]) -> bytes:
        return self._fernet.encrypt(json.dumps(mapping, ensure_ascii=False).encode("utf-8"))

    def _decrypt_mapping(self, data: bytes) -> dict[str, str]:
        return json.loads(self._fernet.decrypt(data).decode("utf-8"))

    def save_session(
        self,
        session_id: str,
        mapping: dict[str, str],
        original_fingerprint: str,
        anonymized_fingerprint: str,
        source_type: str = "text",
        source_name: str = "",
        entities_found: int = 0,
        entity_types: list[str] | None = None,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        encrypted = self._encrypt_mapping(mapping)
        types_json = json.dumps(sorted(set(entity_types or [])))

        with self._get_conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO sessions
                   (session_id, original_fingerprint, anonymized_fingerprint,
                    mapping_encrypted, source_type, source_name,
                    entities_found, entity_types, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    session_id, original_fingerprint, anonymized_fingerprint,
                    encrypted, source_type, source_name,
                    entities_found, types_json, now, now,
                ),
            )

    def get_session(self, session_id: str) -> dict | None:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if not row:
            return None
        return self._row_to_dict(row)

    def find_by_fingerprint(self, fingerprint: str) -> list[dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions WHERE original_fingerprint = ? OR anonymized_fingerprint = ? ORDER BY created_at DESC",
                (fingerprint, fingerprint),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def list_sessions(self, limit: int = 50, offset: int = 0) -> list[dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._row_to_dict(r, include_mapping=False) for r in rows]

    def get_mapping(self, session_id: str) -> dict[str, str] | None:
        with self._get_conn() as conn:
            row = conn.execute("SELECT mapping_encrypted FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if not row:
            return None
        return self._decrypt_mapping(row["mapping_encrypted"])

    def count_sessions(self) -> int:
        with self._get_conn() as conn:
            row = conn.execute("SELECT COUNT(*) as cnt FROM sessions").fetchone()
        return row["cnt"]

    def _row_to_dict(self, row: sqlite3.Row, include_mapping: bool = True) -> dict:
        d = dict(row)
        if include_mapping and "mapping_encrypted" in d:
            d["mapping"] = self._decrypt_mapping(d.pop("mapping_encrypted"))
        else:
            d.pop("mapping_encrypted", None)
        if "entity_types" in d and isinstance(d["entity_types"], str):
            d["entity_types"] = json.loads(d["entity_types"])
        return d
