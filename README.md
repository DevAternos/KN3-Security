# KN3-Security (Sistema Defensivo / Blue Team)

**KN3-Security** es una plataforma de escritorio y CLI multiplataforma (`x64`) para **Kali Linux**, **Windows 10** y **Windows 11**, centrada **exclusivamente en ciberseguridad defensiva**:

- **Auditoría pasiva de cabeceras HTTP/TLS y cookies** (`headers_audit`).
- **Auditoría de inventarios de servicios y versiones** (`config_audit`).
- **Monitoreo pasivo de tráfico local y detector estadístico Anti-DDoS** (`ddos_monitor`).
- **Generador seguro de reglas de firewall sugeridas** (`nftables`, `iptables`, `netsh advfirewall`) — nunca ejecuta comandos automáticamente.
- **IDS ligero por ventana deslizante** (`ids`) con reglas defensivas y alertas.
- **Recomendaciones de endurecimiento (*hardening*) en solo lectura** para Linux y Windows (`hardening`).
- **Análisis estático en solo lectura** (`static_analysis`): SHA-256, entropía de Shannon, tipo de archivo y *strings* sin ejecutar muestras.
- **Detección de anomalías opcional** (`anomaly_ml`): `IsolationForest` con respaldo `Z-score` en biblioteca estándar.
- **Clientes HTTPS opcionales de Threat Intel** (`threat_intel`): VirusTotal, AbuseIPDB y Shodan usando claves propias vía `keyring` o variables de entorno.
- **Reportes verificables** (`reporting`): exportación Markdown (y PDF opcional con `reportlab`) con archivo `.sha256` y bitácora inmutable `SHA-256` encadenada.

**⚠️ Advertencia ética y legal:** Este proyecto no incluye generadores de ataques, DoS/DDoS, fuerza bruta, payloads de explotación ni evasión de detección. Úselo únicamente en sistemas, redes o aplicaciones propios o con autorización explícita por escrito del propietario.

## Instalación rápida

```bash
python3 -m venv .venv
source .venv/bin/activate  # En Windows: .venv\Scripts\activate
pip install -e .           # Nucleo defensivo y CLI (cero dependencias obligatorias)
pip install -e ".[full]"   # Opcional: PySide6 (UI), httpx, psutil, keyring, reportlab, sklearn
```

## Uso básico (CLI)

```bash
kn3-security-cli disclaimer --accept --operator "Tu Nombre"
kn3-security-cli status
kn3-security-cli audit-headers --url https://mi-app-autorizada.local --auth-ref AUTH-001
kn3-security-cli hardening --auth-ref LOCAL-SELF-AUDIT
kn3-security-cli suggest-block --ip 192.0.2.10 --platform linux_nftables --ttl 3600
kn3-security-cli suggest-ratelimit --port 443 --protocol tcp --rate 25 --burst 50
kn3-security-cli export-report --out reporte_defensivo.md
```

## Interfaz gráfica (PySide6)

```bash
pip install -e ".[gui]"
kn3-security
```

## Edición Kali Linux (`.deb` + plantilla `nftables`)

```bash
bash packaging/kali/build_deb.sh
sudo apt install -y ./dist/kn3-security_0.1.0_all.deb
kn3-security-cli hardening --auth-ref LOCAL-KALI-AUDIT --target-os kali
```

Ver detalles en [docs/install_kali.md](docs/install_kali.md).

## Documentación

- [Arquitectura](docs/architecture.md)
- [Instalación en Kali Linux](docs/install_kali.md)
- [Instalación en Windows 10/11](docs/install_windows.md)
- [Checklist previo de seguridad](docs/pre_audit_checklist.md)
- [Glosario defensivo](docs/glossary.md)
- [Ejemplo de reporte](docs/sample_reports/ejemplo_reporte_defensivo.md)

## Pruebas

```bash
pytest
ruff check src tests
```