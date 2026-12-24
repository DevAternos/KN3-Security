#!/usr/bin/env bash
set -euo pipefail

# Desinstalador limpio del paquete kn3-security en Kali Linux.
# No borra automaticamente datos del usuario (~/.local/share/kn3-security).

if dpkg -s kn3-security >/dev/null 2>&1; then
  sudo apt remove -y kn3-security
  echo "Paquete kn3-security desinstalado."
  echo "Sus datos locales (BD/reportes) permanecen en ~/.local/share/kn3-security."
else
  echo "El paquete kn3-security no esta instalado via dpkg/apt."
fi
