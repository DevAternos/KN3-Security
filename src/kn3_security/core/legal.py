"""Aviso legal obligatorio compartido entre la interfaz grafica y la CLI."""

from __future__ import annotations

import hashlib

DISCLAIMER_VERSION = "1.0.0"

DISCLAIMER_TEXT = (
    "AVISO LEGAL Y DE USO ETICO — KN3-Security (Sistema Defensivo)\n\n"
    "1. Esta herramienta es estrictamente DEFENSIVA (Blue Team): auditoria pasiva,\n"
    "   monitoreo de trafico local, IDS ligero, hardening y reportes verificables.\n"
    "2. No incluye generadores de ataques, DoS/DDoS, fuerza bruta ni payloads de explotacion.\n"
    "3. Solo debe utilizarse en sistemas, redes y aplicaciones propios o con\n"
    "   autorizacion escrita y explicita del propietario.\n"
    "4. El operador asume toda la responsabilidad legal por el uso de la aplicacion.\n"
    "5. Las reglas de firewall exportadas deben revisarse manualmente antes de ejecutarse."
)


def disclaimer_sha256() -> str:
    return hashlib.sha256(DISCLAIMER_TEXT.encode("utf-8")).hexdigest()
