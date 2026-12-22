"""Thread-safe SQLite repository for NetSentinel capture sessions and packet events."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from core.models import PacketEvent, Severity

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    ended_at REAL,
    mode TEXT NOT NULL,
    interface TEXT NOT NULL,
    bpf_filter TEXT NOT NULL DEFAULT '',
    total_packets INTEGER NOT NULL DEFAULT 0,
    total_anomalies INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    timestamp REAL NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER,
    protocol TEXT NOT NULL,
    length INTEGER NOT NULL,
    summary TEXT NOT NULL,
    severity TEXT NOT NULL,
    anomaly_rule TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events (session_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events (severity);
CREATE INDEX IF NOT EXISTS idx_events_protocol ON events (protocol);
"""


class ScanDatabase:
    """Manages SQLite storage for audit sessions and analyzed packet events."""

    def __init__(self, db_path: str | Path = "data/netsentinel.db") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def create_session(self, mode: str, interface: str, bpf_filter: str = "") -> int:
        """Create a new audit session row and return its integer ID."""
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO sessions (started_at, mode, interface, bpf_filter)
                VALUES (?, ?, ?, ?)
                """,
                (now, mode, interface, bpf_filter),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def close_session(self, session_id: int, total_packets: int, total_anomalies: int) -> None:
        """Finalize an audit session with its end timestamp and counters."""
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                UPDATE sessions
                SET ended_at = ?, total_packets = ?, total_anomalies = ?
                WHERE id = ?
                """,
                (now, int(total_packets), int(total_anomalies), int(session_id)),
            )
            self._conn.commit()

    def insert_events(self, events: Iterable[PacketEvent]) -> int:
        """Bulk insert PacketEvent records into SQLite and return row count inserted."""
        rows = [
            (
                int(ev.session_id or 0),
                float(ev.timestamp),
                ev.src_ip,
                ev.src_port,
                ev.dst_ip,
                ev.dst_port,
                ev.protocol,
                int(ev.length),
                ev.summary,
                ev.severity.value,
                ev.anomaly_rule,
                json.dumps(ev.details, default=str),
            )
            for ev in events
        ]
        if not rows:
            return 0
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO events (
                    session_id, timestamp, src_ip, src_port, dst_ip, dst_port,
                    protocol, length, summary, severity, anomaly_rule, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent audit sessions ordered newest first."""
        with self._lock:
            cur = self._conn.execute(
                """
                SELECT id, started_at, ended_at, mode, interface, bpf_filter,
                       total_packets, total_anomalies
                FROM sessions
                ORDER BY id DESC
                LIMIT ?
                """,
                (int(limit),),
            )
            return [dict(row) for row in cur.fetchall()]

    def query_events(
        self,
        session_id: int | None = None,
        min_severity: Severity = Severity.INFO,
        query: str = "",
        anomalies_only: bool = False,
        limit: int = 1000,
    ) -> list[PacketEvent]:
        """Fetch stored PacketEvents matching optional filter criteria."""
        clauses: list[str] = []
        params: list[Any] = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(int(session_id))
        if anomalies_only:
            clauses.append("anomaly_rule IS NOT NULL AND severity != 'INFO'")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, session_id, timestamp, src_ip, src_port, dst_ip, dst_port,
                   protocol, length, summary, severity, anomaly_rule, details_json
            FROM events
            {where_sql}
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
        """
        params.append(int(limit))

        with self._lock:
            cur = self._conn.execute(sql, params)
            rows = cur.fetchall()

        results: list[PacketEvent] = []
        for row in rows:
            try:
                details = json.loads(row["details_json"]) if row["details_json"] else {}
            except json.JSONDecodeError:
                details = {}
            ev = PacketEvent(
                id=int(row["id"]),
                session_id=int(row["session_id"]),
                timestamp=float(row["timestamp"]),
                src_ip=str(row["src_ip"]),
                src_port=int(row["src_port"]) if row["src_port"] is not None else None,
                dst_ip=str(row["dst_ip"]),
                dst_port=int(row["dst_port"]) if row["dst_port"] is not None else None,
                protocol=str(row["protocol"]),
                length=int(row["length"]),
                summary=str(row["summary"]),
                severity=Severity.from_str(str(row["severity"])),
                anomaly_rule=row["anomaly_rule"],
                details=details,
            )
            if ev.matches_filter(query=query, min_severity=min_severity, anomalies_only=anomalies_only):
                results.append(ev)
        return results

    def count_events(self, session_id: int | None = None) -> int:
        """Return total number of stored events (optionally scoped to one session)."""
        with self._lock:
            if session_id is not None:
                cur = self._conn.execute(
                    "SELECT COUNT(*) FROM events WHERE session_id = ?", (int(session_id),)
                )
            else:
                cur = self._conn.execute("SELECT COUNT(*) FROM events")
            return int(cur.fetchone()[0])

    def close(self) -> None:
        """Close the underlying SQLite connection cleanly."""
        with self._lock:
            self._conn.close()
