# Guía de instalación — Kali Linux (x64)

## Requisitos previos

- Python 3.11 o superior (`python3 --version`).
- `python3-venv` y `python3-pip`.
- Privilegios de usuario estándar para ejecutar la aplicación (**⚠️ no ejecute la UI como `root`**).

## Pasos de instalación

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip
git clone https://github.com/DevAternos/KN3-Security.git
cd KN3-Security
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[full,dev]"
```

## Empaquetado standalone opcional (PyInstaller)

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name kn3-security src/kn3_security/app.py
```

## Notas de seguridad

- **⚠️** Antes de aplicar cualquier script `nftables` o `iptables` exportado por el módulo Anti-DDoS, respalde sus reglas actuales (`sudo nft list ruleset > backup.nft`).
