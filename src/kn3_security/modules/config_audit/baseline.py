"""Evaluador pasivo de inventarios de servicios y lineas base de versiones (sin escaneo activo)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from kn3_security.core.base_module import DefensiveModule, Finding, ModuleContext

INSECURE_SERVICES: dict[str, tuple[str, str, str]] = {
    "telnet": (
        "high",
        "Servicio Telnet sin cifrado declarado en inventario",
        "Deshabilite Telnet y migre la administracion remota a SSHv2 con llaves.",
    ),
    "smbv1": (
        "critical",
        "Protocolo SMBv1 habilitado",
        "Desactive SMBv1 y exija SMBv2/v3 con firma de paquetes habilitada.",
    ),
    "ftp_anonymous": (
        "high",
        "Acceso FTP anonimo habilitado",
        "Desactive el usuario anonimo y migre transferencias a SFTP o FTPS.",
    ),
    "ftp": (
        "medium",
        "Servicio FTP en texto plano",
        "Reemplace FTP por SFTP/SSH o FTPS con TLS obligatorio.",
    ),
    "http": (
        "medium",
        "Servicio HTTP expuesto sin TLS",
        "Habilite HTTPS (TLS 1.2+) y bloquee el acceso directo sin cifrar si no redirige.",
    ),
}

# Referencia minima educativa de versiones soportadas (personalizable en archivo JSON externo).
DEFAULT_MIN_VERSIONS: dict[str, tuple[int, ...]] = {
    "openssh": (9, 0),
    "nginx": (1, 24),
    "apache": (2, 4, 58),
    "openssl": (3, 0, 0),
}


def _parse_version(text: str) -> tuple[int, ...] | None:
    match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
    if not match:
        return None
    parts = [int(g) for g in match.groups() if g is not None]
    return tuple(parts)


def evaluate_service_inventory(
    records: list[dict[str, Any]],
    min_versions: dict[str, tuple[int, ...]] | None = None,
) -> list[Finding]:
    """Analiza un inventario exportado (CMDB/JSON) buscando servicios inseguros o desactualizados."""
    baseline = min_versions or DEFAULT_MIN_VERSIONS
    findings: list[Finding] = []

    for entry in records:
        host = str(entry.get("host", "unknown"))
        service = str(entry.get("service", "")).strip().lower()
        version_raw = str(entry.get("version", "")).strip()
        port = entry.get("port", "")

        if service in INSECURE_SERVICES:
            severity, title, remediation = INSECURE_SERVICES[service]
            findings.append(
                Finding(
                    category="insecure_service_config",
                    severity=severity,
                    title=title,
                    description=f"El activo '{host}' declara '{service}' (puerto {port}).",
                    evidence=f"host={host}, service={service}, port={port}",
                    remediation=remediation,
                    reference_id="CIS-Service-Baseline",
                )
            )

        if service in baseline and version_raw:
            parsed = _parse_version(version_raw)
            min_ver = baseline[service]
            if parsed is not None and parsed < min_ver:
                min_str = ".".join(str(x) for x in min_ver)
                findings.append(
                    Finding(
                        category="outdated_version",
                        severity="medium",
                        title=f"Version potencialmente desactualizada: {service}",
                        description=(
                            f"El activo '{host}' reporta {service} {version_raw}, "
                            f"por debajo de la referencia minima {min_str}."
                        ),
                        evidence=f"{host}: {service} {version_raw}",
                        remediation=f"Actualice {service} al menos a la rama {min_str} o superior soportada.",
                        reference_id="CIS-Patch-Management",
                    )
                )

    return findings


class ConfigBaselineAuditModule(DefensiveModule):
    """Audita un archivo JSON de inventario local sin emitir paquetes a la red."""

    name = "config_audit"
    description = (
        "Revisa inventarios exportados para detectar servicios inseguros o versiones obsoletas."
    )
    requires_admin = False

    def run(self, context: ModuleContext) -> list[Finding]:
        if not context.authorization_ref.strip():
            raise ValueError("Debe registrar una referencia de autorizacion antes de continuar.")

        inventory_path = context.options.get("inventory_path")
        if not inventory_path:
            raise ValueError("Debe indicar 'inventory_path' en options.")

        path = Path(str(inventory_path))
        if not path.is_file():
            raise FileNotFoundError(f"No existe el archivo de inventario: {path}")

        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("El inventario JSON debe ser una lista de objetos de servicio.")

        return evaluate_service_inventory(data)
