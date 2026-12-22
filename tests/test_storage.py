"""Unit tests for storage.database SQLite persistence and storage.exporter JSON/CSV exports."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from core.models import PacketEvent, Severity
from storage.database import ScanDatabase
from storage.exporter import export_csv, export_json


def _sample_events(session_id: int = 1) -> list[PacketEvent]:
    return [
        PacketEvent(
            session_id=session_id,
            timestamp=1700000001.0,
            src_ip="192.168.1.10",
            src_port=51000,
            dst_ip="93.184.216.34",
            dst_port=443,
            protocol="TCP",
            length=66,
            summary="TCP [SYN] benign",
            severity=Severity.INFO,
            details={"tcp_flags": "SYN"},
        ),
        PacketEvent(
            session_id=session_id,
            timestamp=1700000002.0,
            src_ip="192.168.1.1",
            dst_ip="192.168.1.10",
            protocol="ARP",
            length=42,
            summary="IP changed MAC",
            severity=Severity.CRITICAL,
            anomaly_rule="ARP_SPOOF_CONFLICT",
            details={"previous_mac": "aa:bb:cc:00:00:01", "observed_mac": "de:ad:be:ef:00:01"},
        ),
    ]


def test_sqlite_session_and_event_filtering() -> None:
    db = ScanDatabase(":memory:")
    try:
        sid = db.create_session("SIMULATION", "sim0", "")
        events = _sample_events(session_id=sid)
        assert db.insert_events(events) == 2
        assert db.count_events(sid) == 2

        anomalies = db.query_events(session_id=sid, anomalies_only=True)
        assert len(anomalies) == 1
        assert anomalies[0].anomaly_rule == "ARP_SPOOF_CONFLICT"
        assert anomalies[0].severity == Severity.CRITICAL

        filtered = db.query_events(session_id=sid, query="93.184")
        assert len(filtered) == 1
        assert filtered[0].dst_port == 443

        db.close_session(sid, total_packets=2, total_anomalies=1)
        sessions = db.list_sessions()
        assert len(sessions) == 1
        assert sessions[0]["total_packets"] == 2
        assert sessions[0]["total_anomalies"] == 1
        assert sessions[0]["ended_at"] is not None
    finally:
        db.close()


def test_export_json_and_csv(tmp_path: Path) -> None:
    events = _sample_events()

    json_path = export_json(events, output_path=tmp_path / "audit.json")
    assert json_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["tool"] == "NetSentinel"
    assert data["total_events"] == 2
    assert data["total_anomalies"] == 1
    assert data["events"][1]["anomaly_rule"] == "ARP_SPOOF_CONFLICT"

    csv_path = export_csv(events, output_path=tmp_path / "audit.csv")
    assert csv_path.exists()
    with csv_path.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 2
    assert rows[0]["protocol"] == "TCP"
    assert rows[1]["severity"] == "CRITICAL"
    assert rows[1]["anomaly_rule"] == "ARP_SPOOF_CONFLICT"
