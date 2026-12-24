"""Detector estadistico defensivo de picos y patrones compatibles con DDoS."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from statistics import mean, pstdev

from kn3_security.modules.ddos_monitor.collector import TrafficSample


@dataclass(frozen=True)
class DetectionResult:
    """Resultado de evaluacion de una muestra de trafico."""

    is_alert: bool
    severity: str
    reasons: tuple[str, ...]
    z_score_pps: float
    recommended_action: str


class DDoSPatternDetector:
    """Evalua muestras de trafico entrante usando umbrales y desviacion estadistica."""

    def __init__(
        self,
        max_packets_in_per_sec: float = 5000.0,
        max_bytes_in_per_sec: float = 25_000_000.0,
        max_syn_recv: int = 200,
        z_threshold: float = 3.5,
        baseline_window: int = 30,
    ) -> None:
        self.max_packets_in_per_sec = max_packets_in_per_sec
        self.max_bytes_in_per_sec = max_bytes_in_per_sec
        self.max_syn_recv = max_syn_recv
        self.z_threshold = z_threshold
        self._history_pps: deque[float] = deque(maxlen=max(5, baseline_window))

    def evaluate(self, sample: TrafficSample) -> DetectionResult:
        reasons: list[str] = []
        severity = "info"
        z_score = 0.0

        if len(self._history_pps) >= 5:
            avg = mean(self._history_pps)
            std = pstdev(self._history_pps)
            if std > 0:
                z_score = (sample.packets_in_per_sec - avg) / std
                if z_score >= self.z_threshold and sample.packets_in_per_sec > 50:
                    reasons.append(f"Pico anomalo de paquetes entrantes (z-score={z_score:.2f}).")
                    severity = "medium"

        if sample.packets_in_per_sec >= self.max_packets_in_per_sec:
            reasons.append(
                f"Tasa de paquetes entrantes elevada ({sample.packets_in_per_sec:.0f} pps)."
            )
            severity = "high"

        if sample.bytes_in_per_sec >= self.max_bytes_in_per_sec:
            reasons.append(
                f"Ancho de banda entrante elevado ({sample.bytes_in_per_sec / 1_000_000:.2f} MB/s)."
            )
            severity = "high"

        if sample.syn_recv_count >= self.max_syn_recv:
            reasons.append(f"Acumulacion elevada de sockets SYN_RECV ({sample.syn_recv_count}).")
            severity = "critical"

        self._history_pps.append(sample.packets_in_per_sec)

        if not reasons:
            return DetectionResult(
                is_alert=False,
                severity="info",
                reasons=(),
                z_score_pps=z_score,
                recommended_action="none",
            )

        action = "suggest_block" if severity in {"high", "critical"} else "rate_limit"
        return DetectionResult(
            is_alert=True,
            severity=severity,
            reasons=tuple(reasons),
            z_score_pps=z_score,
            recommended_action=action,
        )
