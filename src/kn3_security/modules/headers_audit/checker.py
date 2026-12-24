"""Auditor pasivo de cabeceras HTTP y atributos de cookies (solo sitios autorizados)."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from typing import Iterable
from urllib.parse import urlparse

from kn3_security.core.base_module import DefensiveModule, Finding, ModuleContext

REQUIRED_HEADERS: dict[str, tuple[str, str, str]] = {
    "strict-transport-security": (
        "medium",
        "Ausencia de cabecera HSTS",
        "Configure Strict-Transport-Security en HTTPS (ej. max-age=31536000; includeSubDomains).",
    ),
    "content-security-policy": (
        "medium",
        "Ausencia de Content-Security-Policy (CSP)",
        "Defina una politica CSP restrictiva para reducir el riesgo de ejecucion de scripts no autorizados.",
    ),
    "x-frame-options": (
        "low",
        "Ausencia de X-Frame-Options",
        "Anada X-Frame-Options: DENY o frame-ancestors en CSP para mitigar clickjacking.",
    ),
    "x-content-type-options": (
        "low",
        "Ausencia de X-Content-Type-Options",
        "Establezca X-Content-Type-Options: nosniff para evitar MIME sniffing.",
    ),
    "referrer-policy": (
        "info",
        "Ausencia de Referrer-Policy",
        "Configure Referrer-Policy: strict-origin-when-cross-origin o no-referrer.",
    ),
    "permissions-policy": (
        "info",
        "Ausencia de Permissions-Policy",
        "Restrinja APIs del navegador innecesarias mediante Permissions-Policy.",
    ),
}

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version")


def evaluate_headers(
    target_uri: str,
    status_code: int,
    headers: dict[str, str],
    set_cookies: Iterable[str] = (),
) -> list[Finding]:
    """Evalua pasivamente cabeceras HTTP y cookies ya recibidas (apta para uso offline)."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    is_https = urlparse(target_uri).scheme.lower() == "https"
    findings: list[Finding] = []

    for header_name, (severity, title, remediation) in REQUIRED_HEADERS.items():
        if header_name == "strict-transport-security" and not is_https:
            continue
        if header_name not in lower_headers:
            findings.append(
                Finding(
                    category="http_header",
                    severity=severity,
                    title=title,
                    description=f"La respuesta de {target_uri} no incluye {header_name}.",
                    evidence=f"HTTP {status_code}",
                    remediation=remediation,
                    reference_id="OWASP-Secure-Headers",
                )
            )

    if not is_https:
        findings.append(
            Finding(
                category="tls_config",
                severity="high",
                title="Servicio accesible mediante HTTP sin cifrar",
                description=f"El objetivo {target_uri} usa HTTP en texto plano en lugar de HTTPS.",
                evidence=f"scheme=http (HTTP {status_code})",
                remediation="Habilite TLS 1.2/1.3 y redirija el trafico HTTP a HTTPS.",
                reference_id="OWASP-TLS-CheatSheet",
            )
        )

    for disc_header in DISCLOSURE_HEADERS:
        if disc_header in lower_headers:
            findings.append(
                Finding(
                    category="insecure_service_config",
                    severity="info",
                    title=f"Cabecera '{disc_header}' expuesta",
                    description="El servidor expone detalles de tecnologia o version en las respuestas.",
                    evidence=f"{disc_header}: {lower_headers[disc_header]}",
                    remediation="Minimice o elimine cabeceras de identificacion en el servidor o proxy inverso.",
                    reference_id="CIS-Web-Banner",
                )
            )

    for raw_cookie in set_cookies:
        cookie_l = raw_cookie.lower()
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        required_flags = ["httponly", "samesite"]
        if is_https:
            required_flags.append("secure")
        missing = [flag for flag in required_flags if flag not in cookie_l]
        if missing:
            findings.append(
                Finding(
                    category="cookie_flag",
                    severity="low",
                    title=f"Atributos faltantes en cookie '{cookie_name}'",
                    description=f"La cookie carece de: {', '.join(missing)}.",
                    evidence=f"Cookie: {cookie_name}",
                    remediation="Configure Secure (en HTTPS), HttpOnly y SameSite=Lax/Strict.",
                    reference_id="OWASP-Session-Management",
                )
            )

    return findings


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _fetch_once(url: str, timeout_s: float) -> tuple[int, dict[str, str], list[str]]:
    try:
        import httpx  # type: ignore[import-not-found]
    except ImportError:
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": "KN3-Security-DefensiveAuditor/0.1"},
        )
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                hdrs = {k: v for k, v in resp.headers.items()}
                cookies = resp.headers.get_all("Set-Cookie") or []
                return int(resp.status), hdrs, list(cookies)
        except urllib.error.HTTPError as exc:
            hdrs = {k: v for k, v in exc.headers.items()} if exc.headers else {}
            cookies = exc.headers.get_all("Set-Cookie") if exc.headers else []
            return int(exc.code), hdrs, list(cookies or [])

    with httpx.Client(timeout=timeout_s, follow_redirects=False) as client:
        response = client.get(
            url,
            headers={"User-Agent": "KN3-Security-DefensiveAuditor/0.1"},
        )
        return (
            int(response.status_code),
            dict(response.headers),
            list(response.headers.get_list("set-cookie")),
        )


class HttpHeadersAuditModule(DefensiveModule):
    """Realiza una unica solicitud HTTP pasiva para revisar cabeceras y flags de cookies."""

    name = "headers_audit"
    description = "Verifica cabeceras de seguridad HTTP y atributos basicos de cookies."
    requires_admin = False

    def run(self, context: ModuleContext) -> list[Finding]:
        # ADVERTENCIA DE SEGURIDAD: Realice comprobaciones unicamente sobre
        # aplicaciones web propias o con autorizacion escrita del propietario.
        if not context.authorization_ref.strip():
            raise ValueError("Debe registrar una referencia de autorizacion antes de continuar.")

        parsed = urlparse(context.target_uri)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("La URL objetivo debe usar esquema http o https valido.")

        timeout_s = max(1.0, min(float(context.options.get("timeout", 10.0)), 30.0))
        status_code, headers, cookies = _fetch_once(context.target_uri, timeout_s)
        return evaluate_headers(context.target_uri, status_code, headers, cookies)
