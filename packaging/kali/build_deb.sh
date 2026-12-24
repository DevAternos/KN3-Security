#!/usr/bin/env bash
set -euo pipefail

# Construye un paquete Debian/Kali (.deb) reproducible para KN3-Security.
# Solo empaqueta modulos defensivos; no aplica reglas de firewall ni instala daemons.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
VERSION="$(python3 -c "import tomllib, pathlib; print(tomllib.loads(pathlib.Path('${REPO_ROOT}/pyproject.toml').read_text())['project']['version'])")"
PKG_NAME="kn3-security"
BUILD_ROOT="${REPO_ROOT}/build/deb/${PKG_NAME}_${VERSION}_all"
OUT_DIR="${REPO_ROOT}/dist"
OUT_DEB="${OUT_DIR}/${PKG_NAME}_${VERSION}_all.deb"

rm -rf "${BUILD_ROOT}"
mkdir -p \
  "${BUILD_ROOT}/DEBIAN" \
  "${BUILD_ROOT}/usr/lib/kn3-security" \
  "${BUILD_ROOT}/usr/bin" \
  "${BUILD_ROOT}/usr/share/applications" \
  "${BUILD_ROOT}/usr/share/icons/hicolor/scalable/apps" \
  "${BUILD_ROOT}/usr/share/kn3-security" \
  "${BUILD_ROOT}/usr/share/doc/kn3-security" \
  "${BUILD_ROOT}/usr/share/man/man1" \
  "${OUT_DIR}"

cp -r "${REPO_ROOT}/src/kn3_security" "${BUILD_ROOT}/usr/lib/kn3-security/"
find "${BUILD_ROOT}/usr/lib/kn3-security" -type d -name "__pycache__" -exec rm -rf {} +

cat > "${BUILD_ROOT}/usr/bin/kn3-security-cli" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH="/usr/lib/kn3-security${PYTHONPATH:+:${PYTHONPATH}}"
exec python3 -m kn3_security.cli "$@"
EOF
chmod 0755 "${BUILD_ROOT}/usr/bin/kn3-security-cli"

cat > "${BUILD_ROOT}/usr/bin/kn3-security" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH="/usr/lib/kn3-security${PYTHONPATH:+:${PYTHONPATH}}"
if ! python3 -c "import PySide6" >/dev/null 2>&1; then
  MSG="PySide6 no esta instalado. Ejecute: sudo apt install python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore (o use kn3-security-cli)."
  if command -v zenity >/dev/null 2>&1; then
    zenity --info --title="KN3-Security" --text="${MSG}" || true
  else
    echo "${MSG}" >&2
  fi
  exit 1
fi
exec python3 -m kn3_security.app "$@"
EOF
chmod 0755 "${BUILD_ROOT}/usr/bin/kn3-security"

install -m 0644 "${SCRIPT_DIR}/kn3-security.desktop" "${BUILD_ROOT}/usr/share/applications/"
install -m 0644 "${SCRIPT_DIR}/kn3-security-cli.desktop" "${BUILD_ROOT}/usr/share/applications/"
install -m 0644 "${SCRIPT_DIR}/kn3-security.svg" "${BUILD_ROOT}/usr/share/icons/hicolor/scalable/apps/"
install -m 0644 "${SCRIPT_DIR}/kn3-filter.nft" "${BUILD_ROOT}/usr/share/kn3-security/"
install -m 0644 "${REPO_ROOT}/README.md" "${BUILD_ROOT}/usr/share/doc/kn3-security/"
cp -r "${REPO_ROOT}/docs/"* "${BUILD_ROOT}/usr/share/doc/kn3-security/"
gzip -9 -n -c "${SCRIPT_DIR}/kn3-security-cli.1" > "${BUILD_ROOT}/usr/share/man/man1/kn3-security-cli.1.gz"
chmod 0644 "${BUILD_ROOT}/usr/share/man/man1/kn3-security-cli.1.gz"

cat > "${BUILD_ROOT}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: net
Priority: optional
Architecture: all
Depends: python3 (>= 3.11)
Recommends: python3-psutil, python3-httpx, python3-cryptography, python3-keyring, python3-jinja2
Suggests: python3-pyside6.qtwidgets, python3-pyside6.qtcore, python3-pyside6.qtgui, python3-reportlab, python3-sklearn, nftables
Maintainer: KN3-Security Team <noreply@github.com>
Homepage: https://github.com/DevAternos/KN3-Security
Description: Defensive Blue Team security suite for Kali Linux
 KN3-Security provides passive HTTP header auditing, offline inventory baseline
 checks, read-only Kali/Linux hardening reviews, local Anti-DDoS traffic
 monitoring, firewall rule suggestions (never auto-applied), lightweight IDS
 rules, read-only static file inspection, and SHA-256 verifiable reports.
EOF

cat > "${BUILD_ROOT}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
echo "KN3-Security instalado. Ejecute como usuario estandar: kn3-security-cli --help"
EOF
chmod 0755 "${BUILD_ROOT}/DEBIAN/postinst"

cat > "${BUILD_ROOT}/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "remove" ] && command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
EOF
chmod 0755 "${BUILD_ROOT}/DEBIAN/prerm"

dpkg-deb --build --root-owner-group "${BUILD_ROOT}" "${OUT_DEB}"
(cd "${OUT_DIR}" && sha256sum "$(basename "${OUT_DEB}")" > "$(basename "${OUT_DEB}").sha256")
echo "Paquete generado: ${OUT_DEB}"
echo "Checksum: ${OUT_DEB}.sha256"
