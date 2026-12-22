"""Unit tests for core.detector passive anomaly detection heuristics."""

from __future__ import annotations

from core.detector import AnomalyDetector
from core.models import CaptureConfig, PacketEvent, Severity


def test_arp_spoof_conflict_detected() -> None:
    det = AnomalyDetector()
    first = PacketEvent(
        timestamp=10.0,
        src_ip="192.168.1.1",
        dst_ip="192.168.1.10",
        protocol="ARP",
        length=42,
        summary="ARP is-at",
        details={"arp_op": 2, "src_mac": "aa:bb:cc:00:00:01"},
    )
    second = PacketEvent(
        timestamp=11.0,
        src_ip="192.168.1.1",
        dst_ip="192.168.1.10",
        protocol="ARP",
        length=42,
        summary="ARP is-at",
        details={"arp_op": 2, "src_mac": "de:ad:be:ef:00:99"},
    )

    det.inspect(first)
    assert first.severity == Severity.INFO
    assert first.anomaly_rule is None

    det.inspect(second)
    assert second.severity == Severity.CRITICAL
    assert second.anomaly_rule == "ARP_SPOOF_CONFLICT"
    assert second.details["previous_mac"] == "aa:bb:cc:00:00:01"
    assert second.details["observed_mac"] == "de:ad:be:ef:00:99"


def test_tcp_stealth_probes_detected() -> None:
    det = AnomalyDetector()
    null_ev = PacketEvent(
        timestamp=1.0,
        src_ip="192.168.1.50",
        src_port=40000,
        dst_ip="192.168.1.35",
        dst_port=80,
        protocol="TCP",
        length=54,
        summary="TCP NULL",
        details={"tcp_flags": "NONE"},
    )
    xmas_ev = PacketEvent(
        timestamp=2.0,
        src_ip="192.168.1.50",
        src_port=40001,
        dst_ip="192.168.1.35",
        dst_port=443,
        protocol="TCP",
        length=54,
        summary="TCP XMAS",
        details={"tcp_flags": "FIN,PSH,URG"},
    )

    det.inspect(null_ev)
    det.inspect(xmas_ev)

    assert null_ev.severity == Severity.HIGH
    assert null_ev.anomaly_rule == "TCP_STEALTH_SCAN"
    assert xmas_ev.severity == Severity.HIGH
    assert xmas_ev.anomaly_rule == "TCP_STEALTH_SCAN"


def test_port_scan_sliding_window() -> None:
    cfg = CaptureConfig(port_scan_threshold=4, port_scan_window_s=10.0)
    det = AnomalyDetector(cfg)

    for idx, port in enumerate([100, 101, 102, 103]):
        ev = PacketEvent(
            timestamp=100.0 + idx * 0.5,
            src_ip="10.0.0.9",
            src_port=55000,
            dst_ip="10.0.0.2",
            dst_port=port,
            protocol="TCP",
            length=60,
            summary="TCP SYN",
            details={"tcp_flags": "SYN"},
        )
        det.inspect(ev)
        if idx < 3:
            assert ev.anomaly_rule is None
        else:
            assert ev.anomaly_rule == "PORT_SCAN_DETECTED"
            assert ev.severity == Severity.HIGH


def test_dns_long_label_and_cleartext_service() -> None:
    cfg = CaptureConfig(dns_label_max_len=30)
    det = AnomalyDetector(cfg)

    dns_ev = PacketEvent(
        timestamp=1.0,
        src_ip="192.168.1.15",
        src_port=50000,
        dst_ip="192.168.1.1",
        dst_port=53,
        protocol="DNS",
        length=120,
        summary="DNS query",
        details={"dns_qname": ("a" * 40) + ".example.net"},
    )
    det.inspect(dns_ev)
    assert dns_ev.anomaly_rule == "DNS_LONG_LABEL"
    assert dns_ev.severity == Severity.MEDIUM

    telnet_ev = PacketEvent(
        timestamp=2.0,
        src_ip="192.168.1.10",
        src_port=50001,
        dst_ip="192.168.1.35",
        dst_port=23,
        protocol="TCP",
        length=64,
        summary="TCP SYN",
        details={"tcp_flags": "SYN"},
    )
    det.inspect(telnet_ev)
    assert telnet_ev.anomaly_rule == "CLEARTEXT_SERVICE"
    assert telnet_ev.severity == Severity.LOW


def test_high_rate_burst_and_oversized_packet() -> None:
    cfg = CaptureConfig(burst_threshold_pps=3, oversized_frame_bytes=1514)
    det = AnomalyDetector(cfg)

    for i in range(3):
        ev = PacketEvent(
            timestamp=50.0 + i * 0.1,
            src_ip="192.168.1.40",
            src_port=40000,
            dst_ip="192.168.1.1",
            dst_port=443,
            protocol="TCP",
            length=1600,
            summary="TCP payload",
            details={"tcp_flags": "ACK"},
        )
        det.inspect(ev)
        if i < 2:
            assert ev.anomaly_rule == "OVERSIZED_PACKET"
            assert ev.severity == Severity.LOW
        else:
            assert ev.anomaly_rule == "HIGH_RATE_BURST"
            assert ev.severity == Severity.MEDIUM
            assert len(ev.details["matched_rules"]) == 2
