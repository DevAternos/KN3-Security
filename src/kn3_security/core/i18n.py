"""Soporte de internacionalizacion basica (espanol / ingles) para KN3-Security."""

from __future__ import annotations

TRANSLATIONS: dict[str, dict[str, str]] = {
    "es": {
        "app_title": "KN3-Security — Sistema Defensivo",
        "nav_dashboard": "Dashboard",
        "nav_audit": "Auditoria",
        "nav_ddos": "Anti-DDoS",
        "nav_ids": "IDS",
        "nav_reports": "Reportes",
        "nav_settings": "Configuracion",
        "btn_scan": "Escanear",
        "btn_stop": "Detener",
        "btn_export": "Exportar reporte",
        "btn_mitigate": "Aplicar mitigacion",
        "tip_dashboard": "Metricas de red, alertas activas e integridad de la bitacora.",
        "tip_audit": "Auditoria pasiva de cabeceras HTTP, configuraciones y hardening.",
        "tip_ddos": "Monitor de trafico y generador de reglas de mitigacion para revision manual.",
        "tip_ids": "Deteccion ligera basada en reglas defensivas y alertas.",
        "tip_reports": "Exportacion de reportes Markdown/PDF con hash SHA-256.",
        "tip_settings": "Idioma (ES/EN), gestion segura de API keys y estado del sistema.",
        "disclaimer_title": "KN3-Security — Aviso legal obligatorio",
        "disclaimer_header": "Lea y acepte las condiciones antes de usar KN3-Security",
        "disclaimer_accept": "Confirmo que solo usare esta herramienta en entornos propios o autorizados.",
        "disclaimer_ok": "Aceptar y continuar",
        "disclaimer_cancel": "Salir",
    },
    "en": {
        "app_title": "KN3-Security — Defensive Suite",
        "nav_dashboard": "Dashboard",
        "nav_audit": "Audit",
        "nav_ddos": "Anti-DDoS",
        "nav_ids": "IDS",
        "nav_reports": "Reports",
        "nav_settings": "Settings",
        "btn_scan": "Scan",
        "btn_stop": "Stop",
        "btn_export": "Export report",
        "btn_mitigate": "Apply mitigation",
        "tip_dashboard": "Network metrics, open alerts, and audit chain integrity.",
        "tip_audit": "Passive HTTP header auditing, config baseline, and hardening checks.",
        "tip_ddos": "Traffic monitor and firewall mitigation rule generator for manual review.",
        "tip_ids": "Lightweight rule-based detection engine and alerts.",
        "tip_reports": "Markdown/PDF report export with SHA-256 checksum.",
        "tip_settings": "Language (ES/EN), secure API key storage, and system status.",
        "disclaimer_title": "KN3-Security — Mandatory Legal Notice",
        "disclaimer_header": "Read and accept the terms before using KN3-Security",
        "disclaimer_accept": "I confirm I will only use this tool on owned or authorized environments.",
        "disclaimer_ok": "Accept and continue",
        "disclaimer_cancel": "Exit",
    },
}


def tr(key: str, lang: str = "es") -> str:
    """Devuelve la cadena traducida segun el idioma seleccionado."""
    table = TRANSLATIONS.get(lang, TRANSLATIONS["es"])
    return table.get(key, TRANSLATIONS["es"].get(key, key))
