"""Bitacora forense inmutable con cadena de hashes SHA-256."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from kn3_security.core.database import Database

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    event_type: str,
    actor: str,
    payload_json: str,
    prev_hash: str,
    created_at: str,
) -> str:
    material = f"{prev_hash}|{created_at}|{event_type}|{actor}|{payload_json}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class AuditChainLogger:
    """Registra eventos criticos encadenando el hash SHA-256 del registro previo."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def append(self, event_type: str, actor: str, payload: dict[str, Any]) -> str:
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)

        with self.db.connect() as conn:
            last = conn.execute(
                "SELECT entry_hash FROM audit_log_chain ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["entry_hash"]) if last else GENESIS_HASH
            entry_hash = _compute_entry_hash(
                event_type=event_type,
                actor=actor,
                payload_json=payload_json,
                prev_hash=prev_hash,
                created_at=created_at,
            )
            conn.execute(
                """
                INSERT INTO audit_log_chain
                    (event_type, actor, payload_json, prev_hash, entry_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event_type, actor, payload_json, prev_hash, entry_hash, created_at),
            )
            conn.commit()
        return entry_hash

    def verify_integrity(self) -> tuple[bool, int | None]:
        """Verifica la integridad de toda la cadena. Devuelve (valida, id_corrupto)."""
        expected_prev = GENESIS_HASH
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, event_type, actor, payload_json, prev_hash, entry_hash, created_at
                FROM audit_log_chain
                ORDER BY id ASC
                """
            ).fetchall()

        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, int(row["id"])
            recomputed = _compute_entry_hash(
                event_type=str(row["event_type"]),
                actor=str(row["actor"]),
                payload_json=str(row["payload_json"]),
                prev_hash=str(row["prev_hash"]),
                created_at=str(row["created_at"]),
            )
            if recomputed != row["entry_hash"]:
                return False, int(row["id"])
            expected_prev = str(row["entry_hash"])
        return True, None
