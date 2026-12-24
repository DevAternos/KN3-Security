"""Gestion de base de datos SQLite para KN3-Security (enfoque defensivo)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS legal_acknowledgements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    disclaimer_version TEXT NOT NULL,
    disclaimer_sha256 TEXT NOT NULL,
    operator_name TEXT NOT NULL,
    accepted_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    target_uri TEXT NOT NULL,
    os_family TEXT CHECK (os_family IN ('linux', 'windows', 'network', 'web', 'unknown')) DEFAULT 'unknown',
    environment TEXT NOT NULL CHECK (environment IN ('lab', 'staging', 'production_owned')),
    authorization_ref TEXT NOT NULL,
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS audit_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER,
    module_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'stopped', 'failed')),
    operator_name TEXT NOT NULL,
    started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    finished_at TEXT,
    summary TEXT DEFAULT '',
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    category TEXT NOT NULL CHECK (
        category IN (
            'http_header',
            'cookie_flag',
            'tls_config',
            'hardening',
            'outdated_version',
            'insecure_service_config',
            'static_analysis',
            'threat_intel'
        )
    ),
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT DEFAULT '',
    remediation TEXT NOT NULL,
    reference_id TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (run_id) REFERENCES audit_runs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS traffic_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    interface_name TEXT NOT NULL,
    sampled_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    bytes_in_per_sec REAL NOT NULL CHECK (bytes_in_per_sec >= 0),
    bytes_out_per_sec REAL NOT NULL CHECK (bytes_out_per_sec >= 0),
    packets_in_per_sec REAL NOT NULL CHECK (packets_in_per_sec >= 0),
    packets_out_per_sec REAL NOT NULL CHECK (packets_out_per_sec >= 0),
    active_tcp_connections INTEGER NOT NULL DEFAULT 0,
    syn_recv_count INTEGER NOT NULL DEFAULT 0,
    anomaly_score REAL
);

CREATE TABLE IF NOT EXISTS ids_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    protocol TEXT NOT NULL CHECK (protocol IN ('any', 'tcp', 'udp', 'icmp', 'http')),
    dst_port INTEGER CHECK (dst_port IS NULL OR (dst_port BETWEEN 1 AND 65535)),
    threshold_count INTEGER NOT NULL DEFAULT 10 CHECK (threshold_count > 0),
    window_seconds INTEGER NOT NULL DEFAULT 60 CHECK (window_seconds > 0),
    pattern TEXT DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    suggested_action TEXT NOT NULL CHECK (suggested_action IN ('alert', 'rate_limit', 'suggest_block')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id INTEGER,
    source_ip TEXT,
    destination_info TEXT DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    details TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'mitigated', 'dismissed')) DEFAULT 'open',
    detected_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (rule_id) REFERENCES ids_rules(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS mitigation_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER,
    platform TEXT NOT NULL CHECK (platform IN ('linux_nftables', 'linux_iptables', 'windows_netsh')),
    action_type TEXT NOT NULL CHECK (action_type IN ('block_ip_temp', 'rate_limit', 'hardening_rule')),
    target_indicator TEXT NOT NULL,
    generated_command TEXT NOT NULL,
    ttl_seconds INTEGER CHECK (ttl_seconds IS NULL OR ttl_seconds > 0),
    status TEXT NOT NULL CHECK (status IN ('suggested', 'exported', 'applied_manually')) DEFAULT 'suggested',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS static_file_analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_name TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    shannon_entropy REAL,
    detected_type TEXT DEFAULT 'unknown',
    extracted_summary_json TEXT NOT NULL DEFAULT '{}',
    analyzed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    title TEXT NOT NULL,
    format TEXT NOT NULL CHECK (format IN ('markdown', 'pdf')),
    output_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (run_id) REFERENCES audit_runs(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS threat_intel_providers (
    provider TEXT PRIMARY KEY CHECK (provider IN ('virustotal', 'abuseipdb', 'shodan')),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    keyring_ref TEXT NOT NULL,
    last_verified_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_log_chain (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_findings_run_severity ON findings(run_id, severity);
CREATE INDEX IF NOT EXISTS idx_traffic_sampled_at ON traffic_metrics(sampled_at);
CREATE INDEX IF NOT EXISTS idx_alerts_status_severity ON alerts(status, severity);
CREATE INDEX IF NOT EXISTS idx_chain_created_at ON audit_log_chain(created_at);
"""

DEFAULT_IDS_RULES: list[tuple[Any, ...]] = [
    (
        "IDS-001",
        "Rafaga de intentos SSH fallidos",
        1,
        "tcp",
        22,
        10,
        60,
        r"(failed password|authentication failure|invalid user)",
        "high",
        "suggest_block",
    ),
    (
        "IDS-002",
        "Alto volumen de conexiones HTTP desde un mismo origen",
        1,
        "http",
        80,
        120,
        60,
        "",
        "medium",
        "rate_limit",
    ),
    (
        "IDS-003",
        "Patrones sospechosos de solicitud en logs web (revision defensiva)",
        1,
        "http",
        443,
        5,
        60,
        r"(\.\./|/etc/passwd|union\s+select|<script)",
        "high",
        "alert",
    ),
    (
        "IDS-004",
        "Intentos repetidos de acceso RDP",
        1,
        "tcp",
        3389,
        8,
        60,
        r"(logon failure|event_id=4625)",
        "high",
        "suggest_block",
    ),
]


class Database:
    """Envoltorio SQLite con claves foraneas, WAL y consultas parametrizadas."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        # ADVERTENCIA DE SEGURIDAD: Utilice exclusivamente consultas parametrizadas (?)
        # para prevenir inyeccion SQL al persistir datos externos, alertas o logs.
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def initialize(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.executemany(
                """
                INSERT OR IGNORE INTO ids_rules (
                    rule_code, name, enabled, protocol, dst_port,
                    threshold_count, window_seconds, pattern, severity, suggested_action
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                DEFAULT_IDS_RULES,
            )
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                ("language", "es"),
            )
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                ("theme", "dark"),
            )
            conn.commit()

    def get_setting(self, key: str, default: str = "") -> str:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value, updated_at)
                VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (key, value),
            )
            conn.commit()

    def has_accepted_disclaimer(self, version: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM legal_acknowledgements WHERE disclaimer_version = ? LIMIT 1",
                (version,),
            ).fetchone()
            return row is not None

    def get_latest_operator(self) -> str:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT operator_name FROM legal_acknowledgements ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return str(row["operator_name"]) if row else "local_operator"

    def record_disclaimer_acceptance(
        self, version: str, disclaimer_sha256: str, operator_name: str
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO legal_acknowledgements
                    (disclaimer_version, disclaimer_sha256, operator_name)
                VALUES (?, ?, ?)
                """,
                (version, disclaimer_sha256, operator_name.strip() or "local_operator"),
            )
            conn.commit()

    def register_asset(
        self,
        label: str,
        target_uri: str,
        authorization_ref: str,
        os_family: str = "unknown",
        environment: str = "lab",
        notes: str = "",
    ) -> int:
        if not authorization_ref.strip():
            raise ValueError("authorization_ref es obligatorio para registrar un activo.")
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO assets (label, target_uri, os_family, environment, authorization_ref, notes)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    label.strip(),
                    target_uri.strip(),
                    os_family,
                    environment,
                    authorization_ref.strip(),
                    notes,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_assets(self) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()

    def create_audit_run(
        self,
        module_name: str,
        operator_name: str,
        asset_id: int | None = None,
        status: str = "running",
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_runs (asset_id, module_name, status, operator_name)
                VALUES (?, ?, ?, ?)
                """,
                (asset_id, module_name, status, operator_name),
            )
            conn.commit()
            return int(cur.lastrowid)

    def finish_audit_run(self, run_id: int, status: str, summary: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE audit_runs
                SET status = ?, summary = ?, finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                WHERE id = ?
                """,
                (status, summary, run_id),
            )
            conn.commit()

    def add_findings(self, run_id: int, findings: list[dict[str, Any]]) -> None:
        if not findings:
            return
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO findings (
                    run_id, category, severity, title, description, evidence, remediation, reference_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        run_id,
                        f["category"],
                        f["severity"],
                        f["title"],
                        f["description"],
                        f.get("evidence", ""),
                        f["remediation"],
                        f.get("reference_id", ""),
                    )
                    for f in findings
                ],
            )
            conn.commit()

    def get_run(self, run_id: int) -> sqlite3.Row | None:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM audit_runs WHERE id = ?", (run_id,)).fetchone()

    def get_findings_for_run(self, run_id: int) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute(
                "SELECT * FROM findings WHERE run_id = ? ORDER BY id ASC",
                (run_id,),
            ).fetchall()

    def list_ids_rules(self, only_enabled: bool = False) -> list[sqlite3.Row]:
        query = "SELECT * FROM ids_rules"
        if only_enabled:
            query += " WHERE enabled = 1"
        query += " ORDER BY id ASC"
        with self.connect() as conn:
            return conn.execute(query).fetchall()

    def add_ids_rule(
        self,
        rule_code: str,
        name: str,
        protocol: str,
        threshold_count: int,
        window_seconds: int,
        severity: str,
        suggested_action: str,
        dst_port: int | None = None,
        pattern: str = "",
        enabled: bool = True,
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO ids_rules (
                    rule_code, name, enabled, protocol, dst_port,
                    threshold_count, window_seconds, pattern, severity, suggested_action
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule_code.strip(),
                    name.strip(),
                    1 if enabled else 0,
                    protocol,
                    dst_port,
                    threshold_count,
                    window_seconds,
                    pattern,
                    severity,
                    suggested_action,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def add_alert(
        self,
        severity: str,
        title: str,
        details: str,
        source_ip: str | None = None,
        destination_info: str = "",
        event_count: int = 1,
        rule_id: int | None = None,
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    rule_id, source_ip, destination_info, severity, title, details, event_count
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (rule_id, source_ip, destination_info, severity, title, details, event_count),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_alerts(self, status: str | None = None) -> list[sqlite3.Row]:
        with self.connect() as conn:
            if status:
                return conn.execute(
                    "SELECT * FROM alerts WHERE status = ? ORDER BY id DESC",
                    (status,),
                ).fetchall()
            return conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()

    def record_traffic_metric(
        self,
        interface_name: str,
        bytes_in_per_sec: float,
        bytes_out_per_sec: float,
        packets_in_per_sec: float,
        packets_out_per_sec: float,
        active_tcp_connections: int = 0,
        syn_recv_count: int = 0,
        anomaly_score: float | None = None,
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO traffic_metrics (
                    interface_name, bytes_in_per_sec, bytes_out_per_sec,
                    packets_in_per_sec, packets_out_per_sec,
                    active_tcp_connections, syn_recv_count, anomaly_score
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    interface_name,
                    max(0.0, bytes_in_per_sec),
                    max(0.0, bytes_out_per_sec),
                    max(0.0, packets_in_per_sec),
                    max(0.0, packets_out_per_sec),
                    max(0, active_tcp_connections),
                    max(0, syn_recv_count),
                    anomaly_score,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_recent_traffic(self, limit: int = 60) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute(
                "SELECT * FROM traffic_metrics ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 5000)),),
            ).fetchall()

    def add_mitigation_action(
        self,
        platform: str,
        action_type: str,
        target_indicator: str,
        generated_command: str,
        ttl_seconds: int | None = None,
        alert_id: int | None = None,
        status: str = "suggested",
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO mitigation_actions (
                    alert_id, platform, action_type, target_indicator,
                    generated_command, ttl_seconds, status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    platform,
                    action_type,
                    target_indicator,
                    generated_command,
                    ttl_seconds,
                    status,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def record_static_analysis(
        self,
        file_name: str,
        file_size_bytes: int,
        sha256: str,
        shannon_entropy: float,
        detected_type: str,
        extracted_summary_json: str,
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO static_file_analyses (
                    file_name, file_size_bytes, sha256, shannon_entropy,
                    detected_type, extracted_summary_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    file_name,
                    file_size_bytes,
                    sha256,
                    shannon_entropy,
                    detected_type,
                    extracted_summary_json,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def record_report(
        self,
        title: str,
        fmt: str,
        output_path: str,
        sha256: str,
        run_id: int | None = None,
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO reports (run_id, title, format, output_path, sha256)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, title, fmt, output_path, sha256),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_reports(self) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM reports ORDER BY id DESC").fetchall()

    def dashboard_summary(self) -> dict[str, int]:
        with self.connect() as conn:
            return {
                "assets": int(conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]),
                "audit_runs": int(conn.execute("SELECT COUNT(*) FROM audit_runs").fetchone()[0]),
                "findings": int(conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]),
                "open_alerts": int(
                    conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'open'").fetchone()[0]
                ),
                "mitigations": int(
                    conn.execute("SELECT COUNT(*) FROM mitigation_actions").fetchone()[0]
                ),
                "reports": int(conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]),
                "chain_entries": int(
                    conn.execute("SELECT COUNT(*) FROM audit_log_chain").fetchone()[0]
                ),
            }
