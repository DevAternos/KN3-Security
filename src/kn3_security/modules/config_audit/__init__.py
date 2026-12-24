"""Auditoria defensiva de inventario de servicios y versiones conocidas."""

from kn3_security.modules.config_audit.baseline import (
    ConfigBaselineAuditModule,
    evaluate_service_inventory,
)

__all__ = ["ConfigBaselineAuditModule", "evaluate_service_inventory"]
