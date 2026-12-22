"""Unit tests for core.simulator offline Scapy traffic generation."""

from __future__ import annotations

from core.detector import AnomalyDetector
from core.models import CaptureConfig
from core.parser import parse_packet
from core.simulator import TrafficSimulator


def test_simulator_generates_parseable_mixed_traffic() -> None:
    sim = TrafficSimulator(seed=42)
    det = AnomalyDetector(CaptureConfig(port_scan_threshold=5))

    protocols: set[str] = set()
    rules: set[str] = set()
    for _ in range(120):
        pkt = sim.next_packet()
        ev = det.inspect(parse_packet(pkt))
        protocols.add(ev.protocol)
        if ev.anomaly_rule:
            rules.add(ev.anomaly_rule)

    assert {"TCP", "DNS", "ARP", "ICMP"}.issubset(protocols)
    assert len(rules) >= 3
