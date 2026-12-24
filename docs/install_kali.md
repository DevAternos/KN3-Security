# Guía de instalación — Edición Kali Linux (x64)

KN3-Security incluye una **edición nativa para Kali Linux / Debian x64** exclusivamente defensiva: paquete `.deb`, entradas de menú `.desktop`, icono SVG, página `man`, plantilla defensiva `nftables` y perfil de auditoría `kali_hardening` en solo lectura.

## Opción 1: Paquete nativo `.deb` (recomendada)

```bash
git clone https://github.com/DevAternos/KN3-Security.git
cd KN3-Security
chmod +x packaging/kali/*.sh
./packaging/kali/install_kali.sh --deb
```

O para solo construir el paquete y verificar su SHA-256:

```bash
bash packaging/kali/build_deb.sh
# Salida:
#   dist/kn3-security_0.1.0_all.deb
#   dist/kn3-security_0.1.0_all.deb.sha256
sha256sum -c dist/kn3-security_0.1.0_all.deb.sha256
sudo apt install -y ./dist/kn3-security_0.1.0_all.deb
```

### Dependencias opcionales para la GUI en Kali

El paquete `.deb` solo exige `python3 (>= 3.11)` para asegurar que la CLI funcione incluso en entornos mínimos. Para habilitar la interfaz gráfica PySide6 y módulos opcionales:

```bash
sudo apt install -y python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore \
  python3-psutil python3-httpx python3-cryptography python3-keyring python3-jinja2
```

## Opción 2: Entorno virtual `.venv`

```bash
./packaging/kali/install_kali.sh --venv
source .venv/bin/activate
kn3-security-cli --help
```

## Opción 3: Ejecutable standalone (PyInstaller)

```bash
pip install pyinstaller
bash packaging/kali/build_standalone.sh
```

## Primer uso en Kali (usuario estándar)

**⚠️ No ejecute la interfaz ni los comandos habituales como `root`.**

```bash
kn3-security-cli disclaimer --accept --operator "Tu Nombre"
kn3-security-cli status
kn3-security-cli hardening --auth-ref LOCAL-KALI-AUDIT --target-os kali
man kn3-security-cli
```

## Plantilla defensiva `nftables` (revisión manual)

Al instalar el `.deb`, la plantilla queda en `/usr/share/kn3-security/kn3-filter.nft` (también en `packaging/kali/kn3-filter.nft`). **No se aplica automáticamente.**

```bash
# 1. Respalde sus reglas actuales
sudo nft list ruleset > ~/nftables-backup.nft

# 2. Valide sintaxis sin modificar el firewall
sudo nft -c -f /usr/share/kn3-security/kn3-filter.nft

# 3. Solo tras revisar puertos permitidos (ej. SSH si aplica), cargue manualmente:
sudo nft -f /usr/share/kn3-security/kn3-filter.nft
```

## Desinstalación

```bash
bash packaging/kali/uninstall_kali.sh
```
