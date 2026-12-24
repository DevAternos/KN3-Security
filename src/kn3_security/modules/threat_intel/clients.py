"""Consultas HTTPS fijas a VirusTotal, AbuseIPDB y Shodan usando SecretStore."""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
import urllib.parse
import urllib.request
from typing import Any

from kn3_security.core.crypto_store import SecretStore

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def _validate_public_or_any_ip(raw_ip: str) -> str:
    return str(ipaddress.ip_address(raw_ip.strip()))


def _get_json(url: str, headers: dict[str, str], timeout_s: float = 10.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(
        req,
        timeout=max(1.0, min(timeout_s, 30.0)),
        context=ssl.create_default_context(),
    ) as resp:
        return dict(json.loads(resp.read().decode("utf-8")))


def lookup_virustotal_hash(file_sha256: str, store: SecretStore | None = None) -> dict[str, Any]:
    """Consulta reputacion de un hash SHA-256 en VirusTotal con la clave API del usuario."""
    if not SHA256_RE.match(file_sha256.strip()):
        raise ValueError("Hash SHA-256 invalido.")
    secrets = store or SecretStore()
    api_key = secrets.get_api_key("virustotal")
    if not api_key:
        raise RuntimeError("No se encontro clave API de VirusTotal en keyring ni en entorno.")
    url = f"https://www.virustotal.com/api/v3/files/{file_sha256.strip().lower()}"
    return _get_json(url, headers={"x-apikey": api_key, "Accept": "application/json"})


def lookup_abuseipdb_ip(raw_ip: str, store: SecretStore | None = None) -> dict[str, Any]:
    """Consulta reputacion de una IP en AbuseIPDB con la clave API del usuario."""
    ip_str = _validate_public_or_any_ip(raw_ip)
    secrets = store or SecretStore()
    api_key = secrets.get_api_key("abuseipdb")
    if not api_key:
        raise RuntimeError("No se encontro clave API de AbuseIPDB en keyring ni en entorno.")
    query = urllib.parse.urlencode({"ipAddress": ip_str, "maxAgeInDays": "90"})
    url = f"https://api.abuseipdb.com/api/v2/check?{query}"
    return _get_json(url, headers={"Key": api_key, "Accept": "application/json"})


def lookup_shodan_ip(raw_ip: str, store: SecretStore | None = None) -> dict[str, Any]:
    """Consulta informacion publica defensiva de una IP en Shodan con clave API propia."""
    ip_str = _validate_public_or_any_ip(raw_ip)
    secrets = store or SecretStore()
    api_key = secrets.get_api_key("shodan")
    if not api_key:
        raise RuntimeError("No se encontro clave API de Shodan en keyring ni en entorno.")
    query = urllib.parse.urlencode({"key": api_key})
    url = f"https://api.shodan.io/shodan/host/{urllib.parse.quote(ip_str)}?{query}"
    return _get_json(url, headers={"Accept": "application/json"})
