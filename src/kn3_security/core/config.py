"""Configuracion multiplataforma y rutas locales seguras para KN3-Security."""

from __future__ import annotations

import os
import platform
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "KN3-Security"
APP_VERSION = "0.1.0"
SUPPORTED_LANGUAGES = ("es", "en")
DEFAULT_LANGUAGE = "es"
DEFAULT_RETENTION_DAYS = 90


def get_data_dir() -> Path:
    """Devuelve el directorio de datos por usuario segun el sistema operativo."""
    env_override = os.environ.get("KN3_SECURITY_DATA_DIR")
    if env_override:
        return Path(env_override).expanduser().resolve()

    system = platform.system()
    if system == "Windows":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_NAME
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "kn3-security"
    return Path.home() / ".local" / "share" / "kn3-security"


@dataclass(frozen=True)
class AppConfig:
    """Configuracion en tiempo de ejecucion."""

    data_dir: Path
    db_path: Path
    reports_dir: Path
    scripts_dir: Path
    language: str = DEFAULT_LANGUAGE
    retention_days: int = DEFAULT_RETENTION_DAYS

    @classmethod
    def default(cls, data_dir: Path | None = None) -> AppConfig:
        base = data_dir.resolve() if data_dir is not None else get_data_dir()
        return cls(
            data_dir=base,
            db_path=base / "kn3_security.db",
            reports_dir=base / "reports",
            scripts_dir=base / "mitigation_scripts",
        )

    def ensure_directories(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.scripts_dir.mkdir(parents=True, exist_ok=True)
