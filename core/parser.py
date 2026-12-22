"""Scapy packet parser converting raw frames into normalized PacketEvent records."""

from __future__ import annotations

import logging
import time
from typing import Any

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Packet, get_if_list
from scapy.layers.inet6 import IPv6

from core.models import PacketEvent

logger = logging.getLogger(__name__)

_TCP_FLAG_NAMES: list[tuple[str, str]] = [
    ("F", "FIN"),
    ("S", "SYN"),
    ("R", "RST"),
    ("P", "PSH"),
    ("A", "ACK"),
    ("U", "URG"),
    ("E", "ECE"),
    ("C", "CWR"),
]


def list_interfaces() -> list[str]:
    """Return available network interfaces without raising if capture libs are absent."""
    try:
        ifaces = sorted(str(i) for i in get_if_list() if i)
        return ifaces
    except Exception as exc:  # pragma: no cover - depends on OS networking stack
        logger.warning("Could not enumerate network interfaces: %s", exc)
        return []


def extract_tcp_flags(tcp_layer: Any) -> str:
    """Return a normalized comma-joined TCP flag list (e.g. 'SYN,ACK' or 'NONE')."""
    try:
        raw_flags = str(tcp_layer.flags)
    except Exception:
        return "UNKNOWN"
    names = [long for short, long in _TCP_FLAG_NAMES if short in raw_flags]
    return ",".join(names) if names else "NONE"


def _decode_dns_qname(dns_layer: Any) -> str:
    """Safely extract and decode a DNS query name."""
    try:
        if dns_layer.haslayer(DNSQR):
            qname = dns_layer[DNSQR].qname
            if isinstance(qname, bytes):
                return qname.decode("utf-8", errors="replace").rstrip(".")
            return str(qname).rstrip(".")
    except Exception:
        pass
    return ""


def parse_packet(packet: Packet, timestamp: float | None = None) -> PacketEvent:
    """Parse a Scapy packet into a PacketEvent.

    Malformed or partial layers are tolerated gracefully so live sniffing never crashes.
    """
    ts = float(timestamp) if timestamp is not None else float(getattr(packet, "time", time.time()))
    try:
        pkt_len = int(len(packet))
    except Exception:
        pkt_len = 0

    src_ip = "unknown"
    dst_ip = "unknown"
    src_port: int | None = None
    dst_port: int | None = None
    protocol = "OTHER"
    summary_parts: list[str] = []
    details: dict[str, Any] = {}

    if packet.haslayer(Ether):
        eth = packet[Ether]
        details["src_mac"] = str(eth.src)
        details["dst_mac"] = str(eth.dst)

    if packet.haslayer(ARP):
        arp = packet[ARP]
        protocol = "ARP"
        src_ip = str(arp.psrc)
        dst_ip = str(arp.pdst)
        op = int(arp.op) if arp.op is not None else 0
        op_name = "who-has" if op == 1 else ("is-at" if op == 2 else f"op={op}")
        src_mac = str(arp.hwsrc)
        details["arp_op"] = op
        details["arp_op_name"] = op_name
        details["src_mac"] = src_mac
        details["dst_mac"] = str(arp.hwdst)
        summary_parts.append(f"ARP {op_name} {src_ip} -> {dst_ip} ({src_mac})")
        return PacketEvent(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            length=pkt_len,
            summary=" ".join(summary_parts),
            details=details,
        )

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        details["ip_version"] = 4
        details["ttl"] = int(ip_layer.ttl)
    elif packet.haslayer(IPv6):
        ip6_layer = packet[IPv6]
        src_ip = str(ip6_layer.src)
        dst_ip = str(ip6_layer.dst)
        details["ip_version"] = 6
        details["hop_limit"] = int(ip6_layer.hlim)

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        protocol = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        flags = extract_tcp_flags(tcp)
        details["tcp_flags"] = flags
        details["window"] = int(tcp.window)
        summary_parts.append(f"TCP [{flags}] {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        if packet.haslayer(DNS):
            dns = packet[DNS]
            protocol = "DNS"
            qname = _decode_dns_qname(dns)
            is_response = bool(dns.qr)
            details["dns_qr"] = "response" if is_response else "query"
            if qname:
                details["dns_qname"] = qname
                summary_parts.append(
                    f"DNS {'response' if is_response else 'query'} {qname}"
                )
            else:
                summary_parts.append(f"DNS {'response' if is_response else 'query'}")
        else:
            protocol = "UDP"
            summary_parts.append(f"UDP {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        protocol = "ICMP"
        icmp_type = int(icmp.type)
        icmp_code = int(icmp.code)
        details["icmp_type"] = icmp_type
        details["icmp_code"] = icmp_code
        label = {
            8: "echo-request",
            0: "echo-reply",
            3: "dest-unreachable",
            11: "time-exceeded",
        }.get(icmp_type, f"type={icmp_type}")
        summary_parts.append(f"ICMP {label} (code {icmp_code})")
    else:
        try:
            summary_parts.append(packet.summary())
        except Exception:
            summary_parts.append(f"{protocol} frame ({pkt_len} bytes)")

    return PacketEvent(
        timestamp=ts,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        length=pkt_len,
        summary=" ".join(summary_parts).strip(),
        details=details,
    )
