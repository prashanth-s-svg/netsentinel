"""JSON and CSV exporters for NetSentinel packet telemetry and audit findings."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from core.models import PacketEvent

CSV_FIELDS: list[str] = [
    "timestamp",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "length",
    "severity",
    "anomaly_rule",
    "summary",
    "details_json",
]


def _default_export_path(prefix: str, ext: str, output_dir: str | Path = "exports") -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"{prefix}_{stamp}.{ext}"


def export_json(
    events: Iterable[PacketEvent],
    output_path: str | Path | None = None,
    output_dir: str | Path = "exports",
) -> Path:
    """Export PacketEvent records to a structured JSON file and return the file path."""
    path = Path(output_path) if output_path else _default_export_path("netsentinel_audit", "json", output_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    event_list = [ev.to_dict() for ev in events]
    payload = {
        "tool": "NetSentinel",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "total_events": len(event_list),
        "total_anomalies": sum(1 for item in event_list if item["anomaly_rule"]),
        "events": event_list,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def export_csv(
    events: Iterable[PacketEvent],
    output_path: str | Path | None = None,
    output_dir: str | Path = "exports",
) -> Path:
    """Export PacketEvent records to a flat CSV file and return the file path."""
    path = Path(output_path) if output_path else _default_export_path("netsentinel_audit", "csv", output_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for ev in events:
            data = ev.to_dict()
            writer.writerow(
                {
                    "timestamp": data["timestamp"],
                    "src_ip": data["src_ip"],
                    "src_port": "" if data["src_port"] is None else data["src_port"],
                    "dst_ip": data["dst_ip"],
                    "dst_port": "" if data["dst_port"] is None else data["dst_port"],
                    "protocol": data["protocol"],
                    "length": data["length"],
                    "severity": data["severity"],
                    "anomaly_rule": data["anomaly_rule"],
                    "summary": data["summary"],
                    "details_json": json.dumps(data["details"], default=str),
                }
            )
    return path
