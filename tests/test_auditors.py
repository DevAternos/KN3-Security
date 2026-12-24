"""Pruebas de auditoria pasiva de cabeceras HTTP e inventarios de configuracion."""

import json
from pathlib import Path

import pytest

from kn3_security.core.base_module import ModuleContext
from kn3_security.modules.config_audit import ConfigBaselineAuditModule, evaluate_service_inventory
from kn3_security.modules.headers_audit import HttpHeadersAuditModule, evaluate_headers


def test_evaluate_headers_flags_missing_and_cookies() -> None:
    findings = evaluate_headers(
        target_uri="https://lab.example",
        status_code=200,
        headers={"Server": "nginx/1.22.0"},
        set_cookies=["session=abc123; Path=/"],
    )
    titles = {f.title for f in findings}
    assert "Ausencia de cabecera HSTS" in titles
    assert "Ausencia de Content-Security-Policy (CSP)" in titles
    assert "Cabecera 'server' expuesta" in titles
    assert "Atributos faltantes en cookie 'session'" in titles


def test_evaluate_headers_http_plaintext_and_complete_https() -> None:
    http_findings = evaluate_headers("http://lab.example", 200, {})
    assert any(f.category == "tls_config" and f.severity == "high" for f in http_findings)

    clean = evaluate_headers(
        "https://lab.example",
        200,
        {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        },
        set_cookies=["sid=xyz; Secure; HttpOnly; SameSite=Strict"],
    )
    assert clean == []


def test_headers_module_requires_auth_ref() -> None:
    mod = HttpHeadersAuditModule()
    with pytest.raises(ValueError):
        mod.run(ModuleContext("alice", "", target_uri="https://lab.example"))


def test_config_baseline_audit(tmp_path: Path) -> None:
    records = [
        {"host": "srv-1", "service": "smbv1", "port": 445},
        {"host": "srv-2", "service": "telnet", "port": 23},
        {"host": "srv-3", "service": "openssh", "port": 22, "version": "8.2p1"},
    ]
    findings = evaluate_service_inventory(records)
    assert any(f.severity == "critical" for f in findings)
    assert any(f.category == "outdated_version" for f in findings)

    inv_file = tmp_path / "inventory.json"
    inv_file.write_text(json.dumps(records), encoding="utf-8")
    mod = ConfigBaselineAuditModule()
    loaded = mod.run(ModuleContext("alice", "AUTH-1", options={"inventory_path": str(inv_file)}))
    assert len(loaded) == len(findings)
