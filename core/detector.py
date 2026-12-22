"""Stateful passive anomaly detection rules for local network auditing."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from core.models import CaptureConfig, PacketEvent, Severity

# Legacy or commonly unencrypted ports worth highlighting during defensive audits.
CLEARTEXT_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    69: "TFTP",
    110: "POP3",
    143: "IMAP",
    389: "LDAP",
    445: "SMB",
    514: "Syslog",
    3389: "RDP",
}

_MAX_TRACKED_HOSTS = 2048


class AnomalyDetector:
    """Evaluates normalized PacketEvents against passive defensive heuristics."""

    def __init__(self, config: CaptureConfig | None = None) -> None:
        self.config = config or CaptureConfig()
        # IP -> last observed MAC address (for ARP conflict detection)
        self._arp_table: dict[str, str] = {}
        # src_ip -> deque of (timestamp, dst_port) for port-scan heuristic
        self._port_hits: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        # src_ip -> deque of packet timestamps (1-second burst rate)
        self._rate_hits: dict[str, deque[float]] = defaultdict(deque)
        # src_ip -> deque of ICMP echo-request timestamps (10-second window)
        self._icmp_hits: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        """Clear all sliding windows and passive state."""
        self._arp_table.clear()
        self._port_hits.clear()
        self._rate_hits.clear()
        self._icmp_hits.clear()

    def _evict_if_needed(self, mapping: dict[Any, Any]) -> None:
        if len(mapping) > _MAX_TRACKED_HOSTS:
            # Drop the oldest inserted key to keep memory strictly bounded.
            oldest_key = next(iter(mapping))
            mapping.pop(oldest_key, None)

    def inspect(self, event: PacketEvent) -> PacketEvent:
        """Run all passive anomaly rules on `event` and annotate it in place."""
        findings: list[tuple[Severity, str, str]] = []
        ts = event.timestamp

        # 1. ARP IP-MAC conflict detection
        if event.protocol == "ARP" and event.details.get("arp_op") in (1, 2):
            src_mac = str(event.details.get("src_mac", "")).lower()
            if event.src_ip not in ("0.0.0.0", "unknown") and src_mac:
                known_mac = self._arp_table.get(event.src_ip)
                if known_mac is None:
                    self._arp_table[event.src_ip] = src_mac
                    self._evict_if_needed(self._arp_table)
                elif known_mac != src_mac:
                    findings.append(
                        (
                            Severity.CRITICAL,
                            "ARP_SPOOF_CONFLICT",
                            f"IP {event.src_ip} changed MAC {known_mac} -> {src_mac}",
                        )
                    )
                    # Update table so subsequent legitimate packets show conflict until reset
                    event.details["previous_mac"] = known_mac
                    event.details["observed_mac"] = src_mac

        # 2. Abnormal TCP flag combinations (NULL, XMAS, SYN+FIN, FIN-only)
        if event.protocol == "TCP":
            flags_str = str(event.details.get("tcp_flags", ""))
            flags = set(flags_str.split(",")) if flags_str and flags_str != "NONE" else set()
            if flags_str == "NONE":
                findings.append(
                    (Severity.HIGH, "TCP_STEALTH_SCAN", "TCP NULL probe (no flags set)")
                )
            elif {"FIN", "PSH", "URG"}.issubset(flags):
                findings.append(
                    (Severity.HIGH, "TCP_STEALTH_SCAN", "TCP XMAS probe (FIN,PSH,URG)")
                )
            elif {"SYN", "FIN"}.issubset(flags):
                findings.append(
                    (Severity.HIGH, "TCP_STEALTH_SCAN", "Abnormal TCP SYN+FIN flags")
                )
            elif flags == {"FIN"}:
                findings.append(
                    (Severity.MEDIUM, "TCP_FIN_PROBE", "Unsolicited TCP FIN-only probe")
                )

        # 3. Port scan heuristic (sliding window of distinct destination ports per source IP)
        if event.protocol in ("TCP", "UDP") and event.dst_port is not None:
            window = self._port_hits[event.src_ip]
            window.append((ts, event.dst_port))
            self._evict_if_needed(self._port_hits)
            cutoff = ts - self.config.port_scan_window_s
            while window and window[0][0] < cutoff:
                window.popleft()
            distinct_ports = {p for _, p in window}
            if len(distinct_ports) >= self.config.port_scan_threshold:
                findings.append(
                    (
                        Severity.HIGH,
                        "PORT_SCAN_DETECTED",
                        f"{event.src_ip} probed {len(distinct_ports)} distinct ports in {self.config.port_scan_window_s:.0f}s",
                    )
                )

        # 4. High packet-rate burst per source IP (1-second window)
        if event.src_ip != "unknown":
            rate_win = self._rate_hits[event.src_ip]
            rate_win.append(ts)
            self._evict_if_needed(self._rate_hits)
            cutoff = ts - 1.0
            while rate_win and rate_win[0] < cutoff:
                rate_win.popleft()
            if len(rate_win) >= self.config.burst_threshold_pps:
                findings.append(
                    (
                        Severity.MEDIUM,
                        "HIGH_RATE_BURST",
                        f"{event.src_ip} burst rate {len(rate_win)} pps (threshold {self.config.burst_threshold_pps})",
                    )
                )

        # 5. ICMP echo-request burst (10-second window)
        if event.protocol == "ICMP" and event.details.get("icmp_type") == 8:
            icmp_win = self._icmp_hits[event.src_ip]
            icmp_win.append(ts)
            self._evict_if_needed(self._icmp_hits)
            cutoff = ts - 10.0
            while icmp_win and icmp_win[0] < cutoff:
                icmp_win.popleft()
            if len(icmp_win) >= self.config.icmp_burst_threshold:
                findings.append(
                    (
                        Severity.MEDIUM,
                        "ICMP_ECHO_BURST",
                        f"{event.src_ip} sent {len(icmp_win)} ICMP echo requests in 10s",
                    )
                )

        # 6. DNS unusually long label heuristic (tunneling / misconfiguration check)
        if event.protocol == "DNS":
            qname = str(event.details.get("dns_qname", ""))
            if qname:
                longest_label = max((len(part) for part in qname.split(".")), default=0)
                if longest_label > self.config.dns_label_max_len:
                    findings.append(
                        (
                            Severity.MEDIUM,
                            "DNS_LONG_LABEL",
                            f"DNS label length {longest_label} exceeds {self.config.dns_label_max_len} ({qname[:48]}...)",
                        )
                    )

        # 7. Oversized frame heuristic
        if event.length > self.config.oversized_frame_bytes:
            findings.append(
                (
                    Severity.LOW,
                    "OVERSIZED_PACKET",
                    f"Frame length {event.length}B exceeds {self.config.oversized_frame_bytes}B MTU baseline",
                )
            )

        # 8. Cleartext / sensitive legacy service port visibility
        if event.protocol in ("TCP", "UDP") and event.dst_port in CLEARTEXT_PORTS:
            service = CLEARTEXT_PORTS[event.dst_port]
            findings.append(
                (
                    Severity.LOW,
                    "CLEARTEXT_SERVICE",
                    f"Traffic to {service} port {event.dst_port}",
                )
            )

        if findings:
            findings.sort(key=lambda item: item[0].rank, reverse=True)
            top_severity, top_rule, top_reason = findings[0]
            event.severity = top_severity
            event.anomaly_rule = top_rule
            event.details["matched_rules"] = [
                {"severity": sev.value, "rule": rule, "reason": reason}
                for sev, rule, reason in findings
            ]
            event.summary = f"{top_reason} | {event.summary}"

        return event
