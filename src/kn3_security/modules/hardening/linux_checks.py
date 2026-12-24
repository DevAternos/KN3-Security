"""Verificaciones defensivas de solo lectura para sistemas Linux / Kali Linux."""

from __future__ import annotations

import os
from pathlib import Path

from kn3_security.core.base_module import DefensiveModule, Finding, ModuleContext


def evaluate_sshd_config(config_text: str) -> list[Finding]:
    """Revisa texto de sshd_config en busca de opciones inseguras (sin modificar el archivo)."""
    directives: dict[str, str] = {}
    for raw_line in config_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            directives[parts[0].lower()] = parts[1].strip().lower()

    findings: list[Finding] = []
    if directives.get("permitrootlogin") in {"yes", "without-password"}:
        findings.append(
            Finding(
                category="hardening",
                severity="high",
                title="SSH permite inicio de sesion de root",
                description="PermitRootLogin esta habilitado en la configuracion de SSH.",
                evidence=f"PermitRootLogin {directives['permitrootlogin']}",
                remediation="Establezca 'PermitRootLogin no' y use un usuario estandar con sudo.",
                reference_id="CIS-SSH-RootLogin",
            )
        )
    if directives.get("permitemptypasswords") == "yes":
        findings.append(
            Finding(
                category="hardening",
                severity="critical",
                title="SSH permite contrasenas vacias",
                description="PermitEmptyPasswords esta configurado en 'yes'.",
                evidence="PermitEmptyPasswords yes",
                remediation="Establezca 'PermitEmptyPasswords no' de inmediato.",
                reference_id="CIS-SSH-EmptyPass",
            )
        )
    if directives.get("passwordauthentication") == "yes":
        findings.append(
            Finding(
                category="hardening",
                severity="low",
                title="SSH acepta autenticacion por contrasena",
                description="Permitir contrasenas incrementa exposicion frente a intentos repetidos.",
                evidence="PasswordAuthentication yes",
                remediation="Considere usar llaves SSH Ed25519 y 'PasswordAuthentication no'.",
                reference_id="CIS-SSH-KeyAuth",
            )
        )
    return findings


class LinuxHardeningModule(DefensiveModule):
    """Ejecuta comprobaciones basicas CIS en solo lectura sobre configuraciones Linux."""

    name = "linux_hardening"
    description = "Revisa permisos sensibles y opciones basicas de sshd_config en solo lectura."
    requires_admin = False

    def run(self, context: ModuleContext) -> list[Finding]:
        if not context.authorization_ref.strip():
            raise ValueError("Debe registrar una referencia de autorizacion antes de continuar.")

        findings: list[Finding] = []
        sshd_path = Path(str(context.options.get("sshd_config_path", "/etc/ssh/sshd_config")))
        if sshd_path.is_file():
            try:
                content = sshd_path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(evaluate_sshd_config(content))
            except OSError:
                findings.append(
                    Finding(
                        category="hardening",
                        severity="info",
                        title="No fue posible leer sshd_config",
                        description=f"Permisos insuficientes para leer {sshd_path}.",
                        evidence=str(sshd_path),
                        remediation="Revise la configuracion manualmente o ejecute la lectura con permiso adecuado.",
                        reference_id="CIS-SSH-Audit",
                    )
                )

        shadow_path = Path("/etc/shadow")
        if shadow_path.exists():
            try:
                mode = os.stat(shadow_path).st_mode & 0o777
                if mode & 0o004:
                    findings.append(
                        Finding(
                            category="hardening",
                            severity="critical",
                            title="/etc/shadow es legible por otros usuarios",
                            description=f"Permisos actuales octales: {oct(mode)}.",
                            evidence=f"/etc/shadow mode={oct(mode)}",
                            remediation="Restrinja permisos con 'sudo chmod 640 /etc/shadow' y propietario root:shadow.",
                            reference_id="CIS-FilePerms-Shadow",
                        )
                    )
            except OSError:
                pass

        return findings
