"""Motor ligero IDS basado en reglas defensivas y alertas."""

from kn3_security.modules.ids.alerts import AlertNotifier
from kn3_security.modules.ids.rule_engine import IDSRule, LogEvent, RuleEngine, TriggeredAlert

__all__ = ["IDSRule", "LogEvent", "RuleEngine", "TriggeredAlert", "AlertNotifier"]
