"""Gestion segura de claves API opcionales mediante OS Keyring o variables de entorno."""

from __future__ import annotations

import os

KEYRING_SERVICE = "KN3-Security"

PROVIDER_ENV_VARS = {
    "virustotal": "KN3_VIRUSTOTAL_API_KEY",
    "abuseipdb": "KN3_ABUSEIPDB_API_KEY",
    "shodan": "KN3_SHODAN_API_KEY",
}


class SecretStore:
    """Lee y guarda claves API de Threat Intel sin persistirlas en texto plano en SQLite."""

    def __init__(self, service_name: str = KEYRING_SERVICE) -> None:
        self.service_name = service_name

    def _keyring(self):
        try:
            import keyring  # type: ignore[import-not-found]
        except ImportError:
            return None
        return keyring

    def is_keyring_available(self) -> bool:
        return self._keyring() is not None

    def get_api_key(self, provider: str) -> str | None:
        normalized = provider.strip().lower()
        if normalized not in PROVIDER_ENV_VARS:
            raise ValueError(f"Proveedor no soportado: {provider}")

        env_val = os.environ.get(PROVIDER_ENV_VARS[normalized])
        if env_val:
            return env_val.strip()

        kr = self._keyring()
        if kr is None:
            return None
        return kr.get_password(self.service_name, normalized)

    def set_api_key(self, provider: str, secret_value: str) -> None:
        normalized = provider.strip().lower()
        if normalized not in PROVIDER_ENV_VARS:
            raise ValueError(f"Proveedor no soportado: {provider}")
        if not secret_value.strip():
            raise ValueError("La clave API no puede estar vacia.")

        kr = self._keyring()
        if kr is None:
            raise RuntimeError(
                "El paquete opcional 'keyring' no esta instalado. "
                f"Use la variable de entorno {PROVIDER_ENV_VARS[normalized]}."
            )
        kr.set_password(self.service_name, normalized, secret_value.strip())
