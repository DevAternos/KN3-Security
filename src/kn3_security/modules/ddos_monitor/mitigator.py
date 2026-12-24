"""Generador defensivo de reglas de firewall (solo texto para revision humana)."""

from __future__ import annotations

import ipaddress
from pathlib import Path

SUPPORTED_PLATFORMS = ("linux_nftables", "linux_iptables", "windows_netsh")


def _validate_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    # ADVERTENCIA DE SEGURIDAD: La validacion estricta con ipaddress previene
    # inyeccion de comandos al generar reglas de firewall.
    return ipaddress.ip_address(raw_ip.strip())


def _validate_port(port: int) -> int:
    value = int(port)
    if not (1 <= value <= 65535):
        raise ValueError(f"Puerto invalido: {port}")
    return value


def suggest_block_rule(platform: str, raw_ip: str, ttl_seconds: int = 3600) -> str:
    """Devuelve un comando de bloqueo temporal para revision manual (nunca se auto-ejecuta)."""
    ip_obj = _validate_ip(raw_ip)
    ip_str = str(ip_obj)
    ttl = max(60, min(int(ttl_seconds), 86400))

    if platform == "linux_nftables":
        set_name = "blocklist_v6" if ip_obj.version == 6 else "blocklist_v4"
        return f"sudo nft add element inet kn3_filter {set_name} {{ {ip_str} timeout {ttl}s }}"
    if platform == "linux_iptables":
        tool = "ip6tables" if ip_obj.version == 6 else "iptables"
        return (
            f"sudo {tool} -I INPUT -s {ip_str} -j DROP "
            f"# Bloqueo temporal sugerido ({ttl}s); revisar antes de aplicar"
        )
    if platform == "windows_netsh":
        safe_suffix = ip_str.replace(":", "_").replace(".", "_")
        return (
            f'netsh advfirewall firewall add rule name="KN3_TempBlock_{safe_suffix}" '
            f"dir=in action=block remoteip={ip_str}"
        )
    raise ValueError(f"Plataforma no soportada: {platform}")


def suggest_rate_limit_rule(
    platform: str,
    port: int,
    protocol: str = "tcp",
    rate_per_sec: int = 25,
    burst: int = 50,
) -> str:
    """Genera una regla sugerida de limitacion de tasa (rate limiting) para revision humana."""
    valid_port = _validate_port(port)
    proto = protocol.strip().lower()
    if proto not in {"tcp", "udp"}:
        raise ValueError("Protocolo permitido para rate limit: tcp o udp.")
    rate = max(1, min(int(rate_per_sec), 10000))
    valid_burst = max(rate, min(int(burst), 50000))

    if platform == "linux_nftables":
        return (
            f"sudo nft add rule inet kn3_filter input {proto} dport {valid_port} "
            f"ct state new limit rate over {rate}/second burst {valid_burst} packets drop"
        )
    if platform == "linux_iptables":
        return (
            f"sudo iptables -A INPUT -p {proto} --dport {valid_port} -m conntrack --ctstate NEW "
            f"-m hashlimit --hashlimit-above {rate}/sec --hashlimit-burst {valid_burst} "
            f"--hashlimit-mode srcip --hashlimit-name kn3_{valid_port} -j DROP"
        )
    if platform == "windows_netsh":
        return (
            f"# Windows Firewall (netsh) no aplica hashlimit por segundo nativamente; "
            f"considere QoS/IPS perimetral o proxy inverso para {proto.upper()}/{valid_port} "
            f"(limite sugerido: {rate} nuevas conexiones/s, rafaga {valid_burst})."
        )
    raise ValueError(f"Plataforma no soportada: {platform}")


def export_mitigation_script(
    platform: str,
    commands: list[str],
    output_path: Path,
) -> Path:
    """Exporta comandos revisables a un script sin ejecutarlos automaticamente."""
    if platform not in SUPPORTED_PLATFORMS:
        raise ValueError(f"Plataforma no soportada: {platform}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if platform == "windows_netsh":
        header = [
            "# KN3-Security - Script de mitigacion sugerido (NO ejecutado automaticamente)",
            "# ADVERTENCIA: Revise cada regla antes de ejecutarla en PowerShell como Administrador.",
            "",
        ]
    else:
        header = [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "# KN3-Security - Script de mitigacion sugerido (NO ejecutado automaticamente)",
            "# ADVERTENCIA: Revise cada regla y haga respaldo del firewall antes de ejecutar.",
            "",
        ]

    content = "\n".join(header + commands) + "\n"
    output_path.write_text(content, encoding="utf-8")
    return output_path
