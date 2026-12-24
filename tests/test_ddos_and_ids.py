"""Pruebas del detector Anti-DDoS, generador de firewall e IDS ligero."""

from pathlib import Path

import pytest

from kn3_security.modules.ddos_monitor import (
    DDoSPatternDetector,
    TrafficSample,
    export_mitigation_script,
    suggest_block_rule,
    suggest_rate_limit_rule,
)
from kn3_security.modules.ids import AlertNotifier, IDSRule, LogEvent, RuleEngine


def test_ddos_detector_flags_spike_and_syn_recv() -> None:
    detector = DDoSPatternDetector(max_packets_in_per_sec=1000, max_syn_recv=150)
    for pps in (100, 105, 98, 102, 101, 99):
        res = detector.evaluate(TrafficSample("eth0", 10_000, 5_000, pps, 50, 10, 2))
        assert res.is_alert is False

    spike = detector.evaluate(TrafficSample("eth0", 1_000_000, 5_000, 1500, 50, 300, 180))
    assert spike.is_alert is True
    assert spike.severity == "critical"
    assert spike.recommended_action == "suggest_block"


def test_mitigator_validates_ip_and_generates_rules(tmp_path: Path) -> None:
    nft = suggest_block_rule("linux_nftables", "192.0.2.10", ttl_seconds=600)
    assert "blocklist_v4" in nft and "timeout 600s" in nft

    ipt_v6 = suggest_block_rule("linux_iptables", "2001:db8::1", ttl_seconds=300)
    assert "ip6tables" in ipt_v6

    win = suggest_block_rule("windows_netsh", "192.0.2.20")
    assert "netsh advfirewall" in win

    rl = suggest_rate_limit_rule("linux_nftables", 443, "tcp", 20, 40)
    assert "limit rate over 20/second" in rl

    with pytest.raises(ValueError):
        suggest_block_rule("linux_nftables", "192.0.2.10; rm -rf /")

    with pytest.raises(ValueError):
        suggest_rate_limit_rule("linux_nftables", 99999)

    script = export_mitigation_script("linux_nftables", [nft, rl], tmp_path / "block.sh")
    assert script.is_file()
    assert "#!/usr/bin/env bash" in script.read_text(encoding="utf-8")


def test_ids_rule_engine_sliding_window() -> None:
    rule = IDSRule(
        rule_code="IDS-TEST",
        name="Intentos SSH repetidos",
        protocol="tcp",
        dst_port=22,
        threshold_count=3,
        window_seconds=60,
        pattern="failed password",
        severity="high",
        suggested_action="suggest_block",
    )
    engine = RuleEngine([rule])
    captured = []
    notifier = AlertNotifier(callback=captured.append, enable_sound=False)

    for ts in (10.0, 20.0, 35.0):
        alerts = engine.process_event(
            LogEvent(ts, "198.51.100.7", "tcp", 22, "Failed password for invalid user")
        )
        for alert in alerts:
            notifier.notify(alert)

    assert len(captured) == 1
    assert captured[0].source_ip == "198.51.100.7"
    assert captured[0].event_count == 3
