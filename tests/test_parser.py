"""Unit tests for core.parser Scapy packet parsing logic."""

from __future__ import annotations

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw

from core.parser import extract_tcp_flags, parse_packet


def test_parse_tcp_syn_packet() -> None:
    pkt = (
        Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02")
        / IP(src="192.168.1.10", dst="192.168.1.35", ttl=64)
        / TCP(sport=54321, dport=443, flags="S")
    )
    ev = parse_packet(pkt, timestamp=1700000000.25)

    assert ev.protocol == "TCP"
    assert ev.src_ip == "192.168.1.10"
    assert ev.src_port == 54321
    assert ev.dst_ip == "192.168.1.35"
    assert ev.dst_port == 443
    assert ev.details["tcp_flags"] == "SYN"
    assert ev.details["ttl"] == 64
    assert ev.details["src_mac"] == "aa:bb:cc:00:00:01"
    assert ev.length == len(pkt)
    assert ev.timestamp == 1700000000.25


def test_parse_tcp_null_and_xmas_flags() -> None:
    null_tcp = TCP(sport=40000, dport=80, flags="")
    xmas_tcp = TCP(sport=40001, dport=80, flags="FPU")
    assert extract_tcp_flags(null_tcp) == "NONE"
    assert extract_tcp_flags(xmas_tcp) == "FIN,PSH,URG"


def test_parse_dns_query_packet() -> None:
    pkt = (
        Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02")
        / IP(src="192.168.1.15", dst="192.168.1.1")
        / UDP(sport=50000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="docs.python.org"))
    )
    ev = parse_packet(pkt)

    assert ev.protocol == "DNS"
    assert ev.dst_port == 53
    assert ev.details["dns_qr"] == "query"
    assert ev.details["dns_qname"] == "docs.python.org"
    assert "docs.python.org" in ev.summary


def test_parse_arp_reply_packet() -> None:
    pkt = Ether(src="aa:bb:cc:00:01:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2,
        psrc="192.168.1.1",
        hwsrc="aa:bb:cc:00:01:01",
        pdst="192.168.1.10",
        hwdst="aa:bb:cc:00:01:10",
    )
    ev = parse_packet(pkt)

    assert ev.protocol == "ARP"
    assert ev.src_ip == "192.168.1.1"
    assert ev.dst_ip == "192.168.1.10"
    assert ev.details["arp_op"] == 2
    assert ev.details["arp_op_name"] == "is-at"
    assert ev.details["src_mac"] == "aa:bb:cc:00:01:01"


def test_parse_icmp_echo_packet() -> None:
    pkt = (
        Ether(src="aa:bb:cc:00:01:22", dst="aa:bb:cc:00:01:01")
        / IP(src="192.168.1.22", dst="192.168.1.1")
        / ICMP(type=8, code=0)
        / Raw(load=b"hello")
    )
    ev = parse_packet(pkt)

    assert ev.protocol == "ICMP"
    assert ev.details["icmp_type"] == 8
    assert "echo-request" in ev.summary
