"""Contrato comun para todos los modulos defensivos de KN3-Security."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Finding:
    """Hallazgo estructurado de auditoria pasiva o hardening."""

    category: str
    severity: str
    title: str
    description: str
    remediation: str
    evidence: str = ""
    reference_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ModuleContext:
    """Contexto de ejecucion que exige declarar referencia de autorizacion."""

    operator_name: str
    authorization_ref: str
    target_uri: str = ""
    options: dict[str, Any] = field(default_factory=dict)


class DefensiveModule(ABC):
    """Clase base para modulos de defensa, auditoria pasiva y hardening."""

    name: str
    description: str
    requires_admin: bool = False

    @abstractmethod
    def run(self, context: ModuleContext) -> list[Finding]:
        """Ejecuta el analisis defensivo y devuelve la lista de hallazgos."""
