"""Inspector estatico de solo lectura para archivos sospechosos (hashes, entropia, strings)."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 50 * 1024 * 1024  # Limite defensivo de 50 MB
PRINTABLE_ASCII_RE = re.compile(rb"[ -~]{6,120}")

MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "pe_executable_windows"),
    (b"\x7fELF", "elf_executable_linux"),
    (b"%PDF-", "pdf_document"),
    (b"PK\x03\x04", "zip_archive_or_office"),
    (b"\x89PNG\r\n\x1a\n", "png_image"),
    (b"#!", "script_shebang"),
)


@dataclass(frozen=True)
class StaticAnalysisReport:
    """Resumen del analisis estatico en solo lectura."""

    file_name: str
    file_size_bytes: int
    sha256: str
    shannon_entropy: float
    detected_type: str
    strings_sample: list[str]
    high_entropy_warning: bool

    def to_summary_dict(self) -> dict[str, Any]:
        return asdict(self)


def calculate_shannon_entropy(data: bytes) -> float:
    """Calcula la entropia de Shannon (0.0 a 8.0) util para detectar datos comprimidos/cifrados."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def _detect_magic_type(prefix: bytes) -> str:
    for sig, label in MAGIC_SIGNATURES:
        if prefix.startswith(sig):
            return label
    return "unknown"


def analyze_file_readonly(
    file_path: Path,
    max_strings: int = 50,
    max_bytes: int = MAX_FILE_BYTES,
) -> StaticAnalysisReport:
    """Inspecciona un archivo en modo estrictamente solo lectura sin ejecutarlo jamas."""
    # ADVERTENCIA DE SEGURIDAD: Este modulo nunca ejecuta ni importa el archivo inspeccionado.
    # Para muestras reales potencialmente maliciosas, utilice siempre una VM aislada.
    resolved = file_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Archivo no encontrado: {resolved}")

    file_size = resolved.stat().st_size
    if file_size > max_bytes:
        raise ValueError(
            f"Archivo excede el limite defensivo de lectura ({file_size} > {max_bytes} bytes)."
        )

    raw = resolved.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    entropy = calculate_shannon_entropy(raw)
    detected_type = _detect_magic_type(raw[:16])

    cap = max(1, min(int(max_strings), 200))
    strings_sample: list[str] = []
    for match in PRINTABLE_ASCII_RE.finditer(raw):
        strings_sample.append(match.group(0).decode("ascii", errors="ignore"))
        if len(strings_sample) >= cap:
            break

    return StaticAnalysisReport(
        file_name=resolved.name,
        file_size_bytes=file_size,
        sha256=digest,
        shannon_entropy=entropy,
        detected_type=detected_type,
        strings_sample=strings_sample,
        high_entropy_warning=entropy >= 7.2,
    )
