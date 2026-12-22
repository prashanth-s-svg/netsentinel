"""Data models for NetSentinel packet telemetry and engine configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity levels ordered from informational to critical."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        try:
            return cls(value.upper())
        except ValueError:
            return cls.INFO


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(slots=True)
class PacketEvent:
    """Normalized representation of a captured or simulated network packet."""

    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    length: int
    summary: str
    src_port: int | None = None
    dst_port: int | None = None
    severity: Severity = Severity.INFO
    anomaly_rule: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    id: int | None = None
    session_id: int | None = None

    @property
    def formatted_time(self) -> str:
        """Return UTC HH:MM:SS.mmm timestamp string."""
        dt = datetime.fromtimestamp(self.timestamp, tz=timezone.utc)
        return dt.strftime("%H:%M:%S.") + f"{dt.microsecond // 1000:03d}"

    @property
    def iso_time(self) -> str:
        """Return ISO-8601 UTC timestamp string."""
        return datetime.fromtimestamp(self.timestamp, tz=timezone.utc).isoformat()

    @property
    def src_display(self) -> str:
        if self.src_port is not None:
            return f"{self.src_ip}:{self.src_port}"
        return self.src_ip

    @property
    def dst_display(self) -> str:
        if self.dst_port is not None:
            return f"{self.dst_ip}:{self.dst_port}"
        return self.dst_ip

    @property
    def is_anomaly(self) -> bool:
        return self.anomaly_rule is not None and self.severity != Severity.INFO

    def matches_filter(
        self,
        query: str = "",
        min_severity: Severity = Severity.INFO,
        anomalies_only: bool = False,
    ) -> bool:
        """Return True when this event satisfies active UI/query filters."""
        if anomalies_only and not self.is_anomaly:
            return False
        if self.severity.rank < min_severity.rank:
            return False
        needle = query.strip().lower()
        if not needle:
            return True
        haystack = " ".join(
            [
                self.src_display,
                self.dst_display,
                self.protocol,
                self.severity.value,
                self.anomaly_rule or "",
                self.summary,
            ]
        ).lower()
        return needle in haystack

    def to_dict(self) -> dict[str, Any]:
        """Serialize event to a JSON/CSV-friendly dictionary."""
        return {
            "id": self.id,
            "session_id": self.session_id,
            "timestamp": self.iso_time,
            "epoch": self.timestamp,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "severity": self.severity.value,
            "anomaly_rule": self.anomaly_rule or "",
            "summary": self.summary,
            "details": self.details,
        }


@dataclass(slots=True)
class CaptureConfig:
    """Configuration options for the passive capture and anomaly engine."""

    simulate: bool = True
    interface: str | None = None
    bpf_filter: str = ""
    sim_rate_pps: float = 4.0
    burst_threshold_pps: int = 20
    port_scan_threshold: int = 6
    port_scan_window_s: float = 10.0
    icmp_burst_threshold: int = 8
    dns_label_max_len: int = 45
    oversized_frame_bytes: int = 1514


@dataclass(slots=True)
class EngineStats:
    """Live telemetry counters exposed to the TUI status bar."""

    running: bool = False
    paused: bool = False
    mode: str = "SIMULATION"
    interface: str = "sim0"
    session_id: int | None = None
    total_packets: int = 0
    total_anomalies: int = 0
    packet_rate_pps: float = 0.0
    dropped_events: int = 0
    error_count: int = 0
    last_error: str = ""
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {s.value: 0 for s in Severity}
    )

    def copy(self) -> "EngineStats":
        return EngineStats(
            running=self.running,
            paused=self.paused,
            mode=self.mode,
            interface=self.interface,
            session_id=self.session_id,
            total_packets=self.total_packets,
            total_anomalies=self.total_anomalies,
            packet_rate_pps=self.packet_rate_pps,
            dropped_events=self.dropped_events,
            error_count=self.error_count,
            last_error=self.last_error,
            severity_counts=dict(self.severity_counts),
        )
