#!/usr/bin/env bash
set -euo pipefail

# Compila ejecutables standalone para Kali Linux x64 (CLI + GUI si PySide6 esta instalado).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if ! command -v pyinstaller >/dev/null 2>&1; then
  echo "Instale PyInstaller primero: pip install pyinstaller" >&2
  exit 1
fi

cd "${REPO_ROOT}"
pyinstaller --clean --noconfirm --onefile --paths src --name kn3-security-cli src/kn3_security/cli.py
if python3 -c "import PySide6" >/dev/null 2>&1; then
  pyinstaller --clean --noconfirm "${SCRIPT_DIR}/kn3_security_kali.spec"
else
  echo "Aviso: PySide6 no detectado; se genero unicamente dist/kn3-security-cli."
fi
ls -lh dist/
