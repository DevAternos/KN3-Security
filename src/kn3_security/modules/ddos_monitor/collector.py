"""Recolector pasivo de metricas de red locales (psutil opcional o /proc/net/dev)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class TrafficSample:
    """Instantanea de tasas de trafico observadas en el host local."""

    interface_name: str
    bytes_in_per_sec: float
    bytes_out_per_sec: float
    packets_in_per_sec: float
    packets_out_per_sec: float
    active_tcp_connections: int = 0
    syn_recv_count: int = 0


def _read_counters(interface_name: str | None) -> tuple[str, int, int, int, int]:
    """Lee contadores acumulados (rx_bytes, tx_bytes, rx_pkts, tx_pkts) en solo lectura."""
    try:
        import psutil  # type: ignore[import-not-found]
    except ImportError:
        proc_net = Path("/proc/net/dev")
        if proc_net.is_file():
            rx_b = tx_b = rx_p = tx_p = 0
            selected_name = interface_name or "all"
            for line in proc_net.read_text(encoding="utf-8", errors="ignore").splitlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                iface = iface.strip()
                if interface_name and iface != interface_name:
                    continue
                if not interface_name and iface == "lo":
                    continue
                cols = rest.split()
                if len(cols) >= 10:
                    rx_b += int(cols[0])
                    rx_p += int(cols[1])
                    tx_b += int(cols[8])
                    tx_p += int(cols[9])
            return selected_name, rx_b, tx_b, rx_p, tx_p
        return interface_name or "unavailable", 0, 0, 0, 0

    counters = psutil.net_io_counters(pernic=bool(interface_name))
    if interface_name:
        nic = counters.get(interface_name)
        if nic is None:
            raise ValueError(f"Interfaz no encontrada: {interface_name}")
        return (
            interface_name,
            int(nic.bytes_recv),
            int(nic.bytes_sent),
            int(nic.packets_recv),
            int(nic.packets_sent),
        )
    return (
        "all",
        int(counters.bytes_recv),
        int(counters.bytes_sent),
        int(counters.packets_recv),
        int(counters.packets_sent),
    )


def _count_tcp_states() -> tuple[int, int]:
    """Devuelve (conexiones_tcp_activas, conexiones_syn_recv) usando psutil si existe."""
    try:
        import psutil  # type: ignore[import-not-found]
    except ImportError:
        return 0, 0
    try:
        conns = psutil.net_connections(kind="tcp")
    except Exception:
        return 0, 0
    active = sum(1 for c in conns if c.status == "ESTABLISHED")
    syn_recv = sum(1 for c in conns if c.status == "SYN_RECV")
    return active, syn_recv


def sample_interface_traffic(
    interface_name: str | None = None,
    interval_seconds: float = 1.0,
) -> TrafficSample:
    """Mide tasas por segundo comparando dos lecturas pasivas locales."""
    interval = max(0.1, min(float(interval_seconds), 10.0))
    name, rx_b1, tx_b1, rx_p1, tx_p1 = _read_counters(interface_name)
    time.sleep(interval)
    _, rx_b2, tx_b2, rx_p2, tx_p2 = _read_counters(interface_name)
    active_tcp, syn_recv = _count_tcp_states()

    return TrafficSample(
        interface_name=name,
        bytes_in_per_sec=max(0.0, (rx_b2 - rx_b1) / interval),
        bytes_out_per_sec=max(0.0, (tx_b2 - tx_b1) / interval),
        packets_in_per_sec=max(0.0, (rx_p2 - rx_p1) / interval),
        packets_out_per_sec=max(0.0, (tx_p2 - tx_p1) / interval),
        active_tcp_connections=active_tcp,
        syn_recv_count=syn_recv,
    )
