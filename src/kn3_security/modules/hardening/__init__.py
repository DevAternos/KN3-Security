"""Modulo de recomendaciones de endurecimiento (hardening) en solo lectura."""

from kn3_security.modules.hardening.linux_checks import (
    LinuxHardeningModule,
    evaluate_sshd_config,
)
from kn3_security.modules.hardening.windows_checks import (
    WindowsHardeningAdvisor,
    get_windows_hardening_recommendations,
)

__all__ = [
    "LinuxHardeningModule",
    "evaluate_sshd_config",
    "WindowsHardeningAdvisor",
    "get_windows_hardening_recommendations",
]
