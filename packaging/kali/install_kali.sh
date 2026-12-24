#!/usr/bin/env bash
set -euo pipefail

# Instalador asistido para Kali Linux (no ejecuta firewall ni servicios como root).
# Modos:
#   ./packaging/kali/install_kali.sh --deb   # Construye e instala el paquete .deb
#   ./packaging/kali/install_kali.sh --venv  # Crea entorno virtual .venv (usuario actual)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MODE="${1:---venv}"

case "${MODE}" in
  --deb)
    if ! command -v dpkg-deb >/dev/null 2>&1; then
      echo "Error: se requiere dpkg-deb (paquete dpkg)." >&2
      exit 1
    fi
    bash "${SCRIPT_DIR}/build_deb.sh"
    VERSION="$(python3 -c "import tomllib, pathlib; print(tomllib.loads(pathlib.Path('${REPO_ROOT}/pyproject.toml').read_text())['project']['version'])")"
    DEB_FILE="${REPO_ROOT}/dist/kn3-security_${VERSION}_all.deb"
    echo "Instalando ${DEB_FILE}..."
    sudo apt install -y "${DEB_FILE}"
    echo
    echo "Listo. Como usuario estandar ejecute:"
    echo "  kn3-security-cli disclaimer --accept --operator \"Tu Nombre\""
    echo "  kn3-security-cli hardening --auth-ref LOCAL-KALI-AUDIT --target-os kali"
    ;;
  --venv)
    if [ "$(id -u)" -eq 0 ]; then
      echo "Advertencia: se recomienda ejecutar --venv como usuario estandar, no como root." >&2
    fi
    cd "${REPO_ROOT}"
    python3 -m venv .venv
    # shellcheck disable=SC1091
    source .venv/bin/activate
    python3 -m pip install --upgrade pip
    python3 -m pip install -e ".[full,dev]"
    echo
    echo "Instalacion completada en ${REPO_ROOT}/.venv"
    echo "Active el entorno con: source .venv/bin/activate"
    echo "Ejecute la UI con: kn3-security  |  CLI: kn3-security-cli --help"
    ;;
  *)
    echo "Uso: $0 [--venv|--deb]" >&2
    exit 2
    ;;
esac
