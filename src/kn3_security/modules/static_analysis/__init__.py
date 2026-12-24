"""Analisis estatico defensivo en solo lectura (nunca ejecuta archivos analizados)."""

from kn3_security.modules.static_analysis.inspector import (
    StaticAnalysisReport,
    analyze_file_readonly,
    calculate_shannon_entropy,
)

__all__ = ["StaticAnalysisReport", "analyze_file_readonly", "calculate_shannon_entropy"]
