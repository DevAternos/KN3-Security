# Arquitectura de KN3-Security (Sistema Defensivo)

```mermaid
flowchart TB
    User["Analista Blue Team"] --> UI["Interfaz PySide6 (dark mode) / CLI"]
    UI --> Gate["Puerta legal obligatoria (core/legal.py)"]
    Gate --> Core["Capa Core"]

    subgraph Core["Capa Core"]
        DB["SQLite WAL (core/database.py)"]
        Chain["Bitacora SHA-256 encadenada (core/audit_chain.py)"]
        Secrets["Secretos Keyring / Env (core/crypto_store.py)"]
        I18N["Traducciones ES/EN (core/i18n.py)"]
    end

    Gate --> Modules["Modulos Defensivos"]
    subgraph Modules["Modulos Defensivos"]
        H["headers_audit"]
        C["config_audit"]
        D["ddos_monitor (collector / detector / mitigator)"]
        I["ids (rule_engine / alerts)"]
        HR["hardening (linux_checks / windows_checks)"]
        S["static_analysis (solo lectura)"]
        ML["anomaly_ml (IsolationForest / Z-score)"]
        TI["threat_intel (VT / AbuseIPDB / Shodan)"]
    end

    D --> Scripts["Scripts firewall exportados (revision humana)"]
    H --> Reports["reporting (Markdown / PDF + .sha256)"]
    C --> Reports
    HR --> Reports
    I --> Reports
    Chain --> Reports
```

## Principios de diseño

1. **Solo defensa y lectura pasiva:** ningún módulo ejecuta ataques, genera *floods*, prueba diccionarios ni modifica reglas del sistema automáticamente.
2. **Validación estricta de entradas:** `ipaddress.ip_address()` para direcciones IP, rangos `1–65535` para puertos y consultas SQL 100 % parametrizadas.
3. **Trazabilidad forense:** cada aceptación legal, auditoría, mitigación sugerida y reporte se encadena mediante `SHA-256` en `audit_log_chain`.
4. **Secretos fuera de SQLite:** las claves API se obtienen de `keyring` o variables de entorno (`KN3_VIRUSTOTAL_API_KEY`, `KN3_ABUSEIPDB_API_KEY`, `KN3_SHODAN_API_KEY`).
