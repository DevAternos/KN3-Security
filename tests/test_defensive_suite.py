"""Pruebas de hardening, analisis estatico, ML/Z-score, reportes y CLI."""

import json
from pathlib import Path

from kn3_security import cli
from kn3_security.core.audit_chain import AuditChainLogger
from kn3_security.core.database import Database
from kn3_security.modules.anomaly_ml import AnomalyScorer
from kn3_security.modules.hardening import (
    evaluate_sshd_config,
    get_windows_hardening_recommendations,
)
from kn3_security.modules.reporting import export_markdown_report
from kn3_security.modules.static_analysis import analyze_file_readonly, calculate_shannon_entropy


def test_hardening_checks() -> None:
    cfg = """
    PermitRootLogin yes
    PermitEmptyPasswords yes
    PasswordAuthentication yes
    """
    findings = evaluate_sshd_config(cfg)
    assert len(findings) == 3
    assert any(f.severity == "critical" for f in findings)

    win_recs = get_windows_hardening_recommendations()
    assert len(win_recs) >= 3


def test_static_analysis_readonly(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"#!/bin/sh\necho hello_world_string\n")
    report = analyze_file_readonly(sample)
    assert report.detected_type == "script_shebang"
    assert len(report.sha256) == 64
    assert any("hello_world_string" in s for s in report.strings_sample)
    assert calculate_shannon_entropy(b"AAAAAA") == 0.0


def test_anomaly_scorer_zscore_fallback() -> None:
    scorer = AnomalyScorer()
    normal = [[10.0, 100.0], [11.0, 102.0], [9.5, 98.0], [10.2, 101.0], [9.8, 99.0], [10.5, 100.5]]
    scorer.fit(normal)
    is_anom_normal, _ = scorer.predict_is_anomaly([10.1, 100.2])
    is_anom_high, score = scorer.predict_is_anomaly([50.0, 500.0])
    assert is_anom_normal is False
    assert is_anom_high is True
    assert score > 3.0


def test_export_markdown_report_and_sidecar(tmp_path: Path) -> None:
    db = Database(tmp_path / "kn3.db")
    db.initialize()
    chain = AuditChainLogger(db)
    run_id = db.create_audit_run("headers_audit", "alice")
    db.add_findings(
        run_id,
        [
            {
                "category": "http_header",
                "severity": "medium",
                "title": "Falta HSTS",
                "description": "Sin HSTS",
                "evidence": "HTTP 200",
                "remediation": "Activar HSTS",
                "reference_id": "OWASP-Secure-Headers",
            }
        ],
    )
    db.finish_audit_run(run_id, "completed", "1 hallazgo.")

    out_path, digest = export_markdown_report(
        db, chain, tmp_path / "rep.md", run_id=run_id, actor="alice"
    )
    assert out_path.is_file()
    checksum_file = tmp_path / "rep.md.sha256"
    assert checksum_file.is_file()
    assert digest in checksum_file.read_text(encoding="utf-8")
    assert "Falta HSTS" in out_path.read_text(encoding="utf-8")


def test_cli_end_to_end_smoke(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    assert (
        cli.main(["--data-dir", str(data_dir), "disclaimer", "--accept", "--operator", "bob"]) == 0
    )
    assert cli.main(["--data-dir", str(data_dir), "status"]) == 0

    inv = tmp_path / "inv.json"
    inv.write_text(
        json.dumps([{"host": "lab1", "service": "telnet", "port": 23}]), encoding="utf-8"
    )
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "audit-inventory",
                "--file",
                str(inv),
                "--auth-ref",
                "AUTH-1",
            ]
        )
        == 0
    )

    rep_out = tmp_path / "cli_report.md"
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "export-report", "--out", str(rep_out), "--run-id", "1"]
        )
        == 0
    )
    assert rep_out.is_file()
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "suggest-block",
                "--ip",
                "192.0.2.9",
                "--platform",
                "linux_nftables",
                "--export",
                str(tmp_path / "block.sh"),
            ]
        )
        == 0
    )
    assert (tmp_path / "block.sh").is_file()
