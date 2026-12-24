# Reporte Defensivo KN3-Security (Ejemplo)

- **Fecha de generacion:** 2026-12-24 15:00:00 UTC
- **Estado de bitacora SHA-256:** VALIDA
- **Activos autorizados:** 1
- **Alertas abiertas:** 1
- **Hallazgos totales:** 2

## Hallazgos defensivos

| Severidad | Categoria | Titulo | Referencia |
|---|---|---|---|
| `medium` | `http_header` | Ausencia de cabecera HSTS | `OWASP-Secure-Headers` |
| `low` | `cookie_flag` | Atributos faltantes en cookie 'session' | `OWASP-Session-Management` |

### [MEDIUM] Ausencia de cabecera HSTS
- **Descripcion:** La respuesta de `https://lab.local` no incluye `strict-transport-security`.
- **Evidencia:** `HTTP 200`
- **Remediacion recomendada:** Configure `Strict-Transport-Security: max-age=31536000; includeSubDomains`.

## Alertas abiertas (IDS / Anti-DDoS)

- **[HIGH]** [IDS-001] Rafaga de intentos SSH fallidos — Origen: `192.0.2.55` (10 eventos).

---
**Aviso:** Reporte de ejemplo generado por KN3-Security (exclusivamente defensivo).
