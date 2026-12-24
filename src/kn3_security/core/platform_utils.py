"""Utilidades multiplataforma (Kali Linux, Linux y Windows 10/11) en solo lectura."""

from __future__ import annotations

import ctypes
import os
import platform


def get_os_family() -> str:
    """Devuelve 'windows', 'linux' o 'other'."""
    system = platform.system().lower()
    if system == "windows":
        return "windows"
    if system == "linux":
        return "linux"
    return "other"


def is_kali_linux() -> bool:
    """Detecta si el entorno actual corresponde a Kali Linux."""
    if get_os_family() != "linux":
        return False
    os_release = "/etc/os-release"
    if not os.path.exists(os_release):
        return False
    try:
        with open(os_release, encoding="utf-8", errors="ignore") as fh:
            content = fh.read().lower()
        return "kali" in content
    except OSError:
        return False


def is_elevated() -> bool:
    """Comprueba si el proceso actual tiene privilegios de administrador/root."""
    if get_os_family() == "windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid() == 0) if callable(geteuid) else False


def default_firewall_platform() -> str:
    """Sugiere el backend de firewall nativo segun el SO actual."""
    if get_os_family() == "windows":
        return "windows_netsh"
    return "linux_nftables"
