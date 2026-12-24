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


KALI_SYSCTL_BASELINES: dict[str, tuple[str, str, str, str, str]] = {
    "net.ipv4.tcp_syncookies": (
        "1",
        "medium",
        "SYN cookies IPv4 no habilitadas",
        "Habilite 'net.ipv4.tcp_syncookies = 1' en /etc/sysctl.d/99-kn3-hardening.conf para mitigar agotamiento SYN.",
        "CIS-Net-Syncookies",
    ),
    "net.ipv4.conf.all.rp_filter": (
        "1",
        "medium",
        "Reverse Path Filtering desactivado",
        "Configure 'net.ipv4.conf.all.rp_filter = 1' para ayudar a filtrar direcciones IP falsificadas.",
        "CIS-Net-RPFilter",
    ),
    "net.ipv4.icmp_echo_ignore_broadcasts": (
        "1",
        "low",
        "Respuestas ICMP a broadcast habilitadas",
        "Configure 'net.ipv4.icmp_echo_ignore_broadcasts = 1' para reducir exposicion a amplificacion ICMP.",
        "CIS-Net-ICMPBroadcast",
    ),
    "net.ipv4.conf.all.accept_redirects": (
        "0",
        "low",
        "Aceptacion de redirecciones ICMP IPv4 activa",
        "Configure 'net.ipv4.conf.all.accept_redirects = 0' salvo necesidad de enrutamiento especifica.",
        "CIS-Net-Redirects",
    ),
    "net.ipv4.conf.all.send_redirects": (
        "0",
        "low",
        "Envio de redirecciones ICMP IPv4 activo",
        "Configure 'net.ipv4.conf.all.send_redirects = 0' si el equipo no actua como router.",
        "CIS-Net-SendRedirects",
    ),
    "kernel.randomize_va_space": (
        "2",
        "high",
        "ASLR del kernel no esta en modo completo",
        "Configure 'kernel.randomize_va_space = 2' para proteccion completa de aleatorizacion de memoria.",
        "CIS-Kernel-ASLR",
    ),
}


def evaluate_sysctl_values(values: dict[str, str]) -> list[Finding]:
    """Evalua en solo lectura parametros sysctl de red y kernel Linux/Kali."""
    findings: list[Finding] = []
    for key, (expected, severity, title, remediation, ref_id) in KALI_SYSCTL_BASELINES.items():
        if key not in values:
            continue
        actual = values[key].strip()
        if actual != expected:
            findings.append(
                Finding(
                    category="hardening",
                    severity=severity,
                    title=title,
                    description=f"El parametro '{key}' tiene valor '{actual}' (recomendado: '{expected}').",
                    evidence=f"{key}={actual}",
                    remediation=remediation,
                    reference_id=ref_id,
                )
            )
    return findings


def read_sysctl_snapshot(proc_sys_root: Path = Path("/proc/sys")) -> dict[str, str]:
    """Lee de forma segura los parametros de KALI_SYSCTL_BASELINES desde /proc/sys."""
    snapshot: dict[str, str] = {}
    for key in KALI_SYSCTL_BASELINES:
        target = proc_sys_root.joinpath(*key.split("."))
        if not target.is_file():
            continue
        try:
            snapshot[key] = target.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            continue
    return snapshot


class KaliHardeningModule(LinuxHardeningModule):
    """Perfil defensivo de solo lectura adaptado a Kali Linux / Debian x64."""

    name = "kali_hardening"
    description = "Auditoria defensiva en solo lectura para Kali Linux (SSH, shadow, sysctl y privilegios)."
    requires_admin = False

    def run(self, context: ModuleContext) -> list[Finding]:
        findings = super().run(context)

        sysctl_values = context.options.get("sysctl_values")
        if isinstance(sysctl_values, dict):
            snapshot = {str(k): str(v) for k, v in sysctl_values.items()}
        else:
            proc_root = Path(str(context.options.get("proc_sys_root", "/proc/sys")))
            snapshot = read_sysctl_snapshot(proc_root)
        findings.extend(evaluate_sysctl_values(snapshot))

        is_root = context.options.get("is_elevated")
        if is_root is None:
            geteuid = getattr(os, "geteuid", None)
            is_root = bool(geteuid() == 0) if callable(geteuid) else False
        if bool(is_root):
            findings.append(
                Finding(
                    category="hardening",
                    severity="medium",
                    title="Ejecucion como usuario privilegiado (root)",
                    description="En Kali Linux se recomienda operar herramientas de auditoria con usuario estandar.",
                    evidence="uid=0",
                    remediation="Inicie KN3-Security con un usuario no privilegiado y use sudo solo para cambios revisados.",
                    reference_id="CIS-Least-Privilege",
                )
            )

        nft_path = Path(str(context.options.get("nftables_conf_path", "/etc/nftables.conf")))
        if not nft_path.is_file():
            findings.append(
                Finding(
                    category="hardening",
                    severity="info",
                    title="No se encontro /etc/nftables.conf",
                    description="Revise si Kali dispone de una politica base de firewall nftables o ufw activa.",
                    evidence=str(nft_path),
                    remediation=(
                        "Revise la plantilla defensiva en /usr/share/kn3-security/kn3-filter.nft "
                        "o packaging/kali/kn3-filter.nft antes de habilitar un firewall."
                    ),
                    reference_id="CIS-Firewall-Baseline",
                )
            )

        unattended_path = Path(str(context.options.get("unattended_conf_path", "/etc/apt/apt.conf.d/20auto-upgrades")))
        if not unattended_path.is_file():
            findings.append(
                Finding(
                    category="hardening",
                    severity="info",
                    title="Actualizaciones automaticas de seguridad no configuradas",
                    description=f"No existe {unattended_path} para actualizar paquetes automaticamente.",
                    evidence=str(unattended_path),
                    remediation="Considere configurar 'unattended-upgrades' o mantener un ciclo regular con apt upgrade.",
                    reference_id="CIS-Patch-Management",
                )
            )

        return findings
