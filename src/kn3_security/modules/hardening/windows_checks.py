"""Guia defensiva de endurecimiento (hardening) para Windows 10 y Windows 11."""

from __future__ import annotations

from kn3_security.core.base_module import DefensiveModule, Finding, ModuleContext


def get_windows_hardening_recommendations() -> list[Finding]:
    """Devuelve controles CIS recomendados para revision manual en Windows 10/11."""
    return [
        Finding(
            category="hardening",
            severity="high",
            title="Verificar deshabilitacion de SMBv1",
            description="SMBv1 es un protocolo obsoleto y vulnerable a ataques de red.",
            evidence="Check manual: Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
            remediation="Deshabilite SMBv1 si no es imprescindible y exija SMBv3 con firma.",
            reference_id="CIS-Win-SMBv1",
        ),
        Finding(
            category="hardening",
            severity="high",
            title="Confirmar Windows Defender Firewall activo en los 3 perfiles",
            description="Los perfiles Dominio, Privado y Publico deben filtrar trafico entrante por defecto.",
            evidence="Check manual: netsh advfirewall show allprofiles state",
            remediation="Active el firewall en todos los perfiles y restrinja reglas entrantes innecesarias.",
            reference_id="CIS-Win-Firewall",
        ),
        Finding(
            category="hardening",
            severity="medium",
            title="Revisar exposicion de Escritorio Remoto (RDP)",
            description="RDP expuesto directamente incrementa el riesgo de acceso no autorizado.",
            evidence="Check manual: Preferencias de Acceso Remoto / NLA habilitado",
            remediation="Exija NLA, MFA mediante VPN y limite acceso RDP por subred/firewall.",
            reference_id="CIS-Win-RDP",
        ),
        Finding(
            category="hardening",
            severity="medium",
            title="Verificar actualizaciones automaticas y cifrado BitLocker",
            description="Mantener parches al dia y discos cifrados protege frente a compromiso fisico y CVEs.",
            evidence="Check manual: Windows Update / manage-bde -status",
            remediation="Active actualizaciones de seguridad y cifre unidades con BitLocker.",
            reference_id="CIS-Win-Updates-BitLocker",
        ),
    ]


class WindowsHardeningAdvisor(DefensiveModule):
    """Proporciona checklist de endurecimiento de solo lectura para Windows 10/11."""

    name = "windows_hardening"
    description = "Genera recomendaciones de hardening para revision manual en Windows 10/11."
    requires_admin = False

    def run(self, context: ModuleContext) -> list[Finding]:
        if not context.authorization_ref.strip():
            raise ValueError("Debe registrar una referencia de autorizacion antes de continuar.")
        return get_windows_hardening_recommendations()
