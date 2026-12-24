"""Motor ligero IDS por ventana deslizante sobre eventos y logs locales."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Iterable

MAX_MESSAGE_LENGTH = 4096
MAX_PATTERN_LENGTH = 256


@dataclass(frozen=True)
class IDSRule:
    """Regla defensiva simplificada estilo firma/umbral."""

    rule_code: str
    name: str
    protocol: str
    threshold_count: int
    window_seconds: int
    severity: str
    suggested_action: str
    dst_port: int | None = None
    pattern: str = ""
    enabled: bool = True
    rule_id: int | None = None


@dataclass(frozen=True)
class LogEvent:
    """Evento normalizado de red o sistema para evaluacion defensiva."""

    timestamp: float
    source_ip: str
    protocol: str
    dst_port: int | None
    message: str


@dataclass(frozen=True)
class TriggeredAlert:
    """Alerta disparada cuando un origen alcanza el umbral de una regla."""

    rule_code: str
    rule_id: int | None
    source_ip: str
    severity: str
    title: str
    details: str
    event_count: int
    suggested_action: str


class RuleEngine:
    """Evalua eventos en memoria aplicando ventanas temporales por (regla, IP origen)."""

    def __init__(self, rules: Iterable[IDSRule]) -> None:
        self._rules: list[tuple[IDSRule, re.Pattern[str] | None]] = []
        self._windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self.load_rules(rules)

    def load_rules(self, rules: Iterable[IDSRule]) -> None:
        compiled: list[tuple[IDSRule, re.Pattern[str] | None]] = []
        for rule in rules:
            if not rule.enabled:
                continue
            regex: re.Pattern[str] | None = None
            if rule.pattern:
                if len(rule.pattern) > MAX_PATTERN_LENGTH:
                    raise ValueError(f"Patron demasiado largo en regla {rule.rule_code}.")
                regex = re.compile(rule.pattern, re.IGNORECASE)
            compiled.append((rule, regex))
        self._rules = compiled
        self._windows.clear()

    def process_event(self, event: LogEvent) -> list[TriggeredAlert]:
        alerts: list[TriggeredAlert] = []
        event_proto = event.protocol.strip().lower()
        safe_message = event.message[:MAX_MESSAGE_LENGTH]

        for rule, regex in self._rules:
            rule_proto = rule.protocol.strip().lower()
            if rule_proto != "any" and rule_proto != event_proto:
                continue
            if rule.dst_port is not None and event.dst_port != rule.dst_port:
                continue
            if regex is not None and regex.search(safe_message) is None:
                continue

            key = (rule.rule_code, event.source_ip)
            win = self._windows[key]
            win.append(event.timestamp)
            cutoff = event.timestamp - float(rule.window_seconds)
            while win and win[0] < cutoff:
                win.popleft()

            if len(win) >= rule.threshold_count:
                count = len(win)
                win.clear()
                alerts.append(
                    TriggeredAlert(
                        rule_code=rule.rule_code,
                        rule_id=rule.rule_id,
                        source_ip=event.source_ip,
                        severity=rule.severity,
                        title=f"[{rule.rule_code}] {rule.name}",
                        details=(
                            f"Origen {event.source_ip} registro {count} coincidencias "
                            f"en <= {rule.window_seconds}s ({event_proto}:{event.dst_port})."
                        ),
                        event_count=count,
                        suggested_action=rule.suggested_action,
                    )
                )

        return alerts
