"""Pruebas de la base de datos SQLite y la bitacora SHA-256 encadenada."""

from pathlib import Path

import pytest

from kn3_security.core.audit_chain import AuditChainLogger
from kn3_security.core.database import Database


def test_database_init_and_default_ids_rules(tmp_path: Path) -> None:
    db = Database(tmp_path / "kn3.db")
    db.initialize()
    rules = db.list_ids_rules(only_enabled=True)
    assert len(rules) >= 4
    assert db.get_setting("language") == "es"
    assert not db.has_accepted_disclaimer("1.0.0")


def test_asset_requires_authorization_ref(tmp_path: Path) -> None:
    db = Database(tmp_path / "kn3.db")
    db.initialize()
    with pytest.raises(ValueError):
        db.register_asset("Lab web", "https://lab.local", authorization_ref="   ")

    asset_id = db.register_asset("Lab web", "https://lab.local", authorization_ref="AUTH-LAB-1")
    assert asset_id > 0
    assert db.dashboard_summary()["assets"] == 1


def test_audit_chain_integrity_and_tamper_detection(tmp_path: Path) -> None:
    db = Database(tmp_path / "kn3.db")
    db.initialize()
    chain = AuditChainLogger(db)

    chain.append("disclaimer_accepted", "alice", {"version": "1.0.0"})
    chain.append("headers_audit_completed", "alice", {"findings": 3})

    ok, broken = chain.verify_integrity()
    assert ok is True
    assert broken is None

    # Simular manipulacion directa en la fila 1
    with db.connect() as conn:
        conn.execute("UPDATE audit_log_chain SET actor = 'mallory' WHERE id = 1")
        conn.commit()

    ok_after, broken_id = chain.verify_integrity()
    assert ok_after is False
    assert broken_id == 1
