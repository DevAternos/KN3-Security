# Checklist de seguridad previo a auditorías defensivas

- [ ] **⚠️ Autorización escrita:** confirmar permiso explícito del propietario del sistema o aplicación y registrar `authorization_ref`.
- [ ] **⚠️ Entorno confirmado:** verificar que la URL, el archivo de inventario o la interfaz pertenecen al laboratorio o infraestructura propia.
- [ ] **⚠️ Mínimo privilegio:** abrir KN3-Security con usuario estándar.
- [ ] **⚠️ Respaldo de firewall:** exportar reglas vigentes antes de aplicar manualmente cualquier mitigación sugerida.
- [ ] **⚠️ Secretos protegidos:** guardar API keys solo en `keyring` o variables de entorno; nunca en repositorios Git ni en SQLite.
- [ ] **⚠️ Integridad forense:** ejecutar `kn3-security-cli status` para comprobar que `chain_valid` sea `true` antes y después de exportar reportes.
- [ ] **⚠️ Análisis estático:** no abrir ni ejecutar muestras sospechosas fuera de una VM aislada; use únicamente `analyze-file` en solo lectura.
