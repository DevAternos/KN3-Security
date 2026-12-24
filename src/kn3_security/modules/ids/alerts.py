"""Gestor de notificaciones visuales/sonoras para alertas IDS."""

from __future__ import annotations

import sys
from typing import Callable

from kn3_security.modules.ids.rule_engine import TriggeredAlert


class AlertNotifier:
    """Despacha alertas a la UI, log o consola con aviso sonoro opcional."""

    def __init__(
        self,
        callback: Callable[[TriggeredAlert], None] | None = None,
        enable_sound: bool = False,
    ) -> None:
        self.callback = callback
        self.enable_sound = enable_sound

    def notify(self, alert: TriggeredAlert) -> None:
        if self.callback is not None:
            self.callback(alert)
        if self.enable_sound and alert.severity in {"high", "critical"}:
            # Emite campana terminal estandar (sin dependencias de audio externas).
            sys.stdout.write("\a")
            sys.stdout.flush()
