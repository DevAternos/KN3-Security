# Guía de instalación — Windows 10 y Windows 11 (x64)

## Requisitos previos

- Python 3.11+ para Windows x64 (marcando *"Add python.exe to PATH"*).
- Cuenta de usuario estándar para auditoría y visualización (**⚠️ no abra la aplicación como Administrador salvo necesidad puntual**).
- *Nota:* el monitoreo pasivo local usa `psutil` y no requiere WinPcap/Npcap para métricas de interfaz.

## Pasos de instalación (PowerShell)

```powershell
git clone https://github.com/DevAternos/KN3-Security.git
cd KN3-Security
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[full,dev]"
```

## Empaquetado standalone opcional (PyInstaller)

```powershell
pip install pyinstaller
pyinstaller --onefile --windowed --name kn3-security src\kn3_security\app.py
```

## Notas de seguridad

- **⚠️** Los scripts `.ps1` generados con comandos `netsh advfirewall` deben revisarse línea por línea antes de ejecutarse en una consola elevada.
- **⚠️** Realice un respaldo del firewall antes de cambiar reglas: `netsh advfirewall export "$HOME\firewall-backup.wfw"`.
