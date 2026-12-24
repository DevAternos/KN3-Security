"""Modulo de recomendaciones de endurecimiento (hardening) en solo lectura."""

from kn3_security.modules.hardening.linux_checks import (
    KaliHardeningModule,
    LinuxHardeningModule,
    evaluate_sshd_config,
    evaluate_sysctl_values,
    read_sysctl_snapshot,
)
from kn3_security.modules.hardening.windows_checks import (
    WindowsHardeningAdvisor,
    get_windows_hardening_recommendations,
)

__all__ = [
    "KaliHardeningModule",
    "LinuxHardeningModule",
    "evaluate_sshd_config",
    "evaluate_sysctl_values",
    "read_sysctl_snapshot",
    "WindowsHardeningAdvisor",
    "get_windows_hardening_recommendations",
]
