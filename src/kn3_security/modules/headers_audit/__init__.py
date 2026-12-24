"""Modulo de auditoria pasiva de cabeceras de seguridad HTTP."""

from kn3_security.modules.headers_audit.checker import (
    HttpHeadersAuditModule,
    evaluate_headers,
)

__all__ = ["HttpHeadersAuditModule", "evaluate_headers"]
