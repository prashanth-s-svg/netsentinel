"""Offline Safe/Simulation Mode traffic generator producing authentic Scapy packets."""

from __future__ import annotations

import random
import string
import time

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Packet, Raw

_LOCAL_HOSTS: list[tuple[str, str]] = [
    ("192.168.1.1", "aa:bb:cc:00:01:01"),   # gateway
    ("192.168.1.10", "aa:bb:cc:00:01:10"),  # workstation
    ("192.168.1.15", "aa:bb:cc:00:01:15"),  # laptop
    ("192.168.1.22", "aa:bb:cc:00:01:22"),  # printer/IoT
    ("192.168.1.35", "aa:bb:cc:00:01:35"),  # lab server
    ("192.168.1.50", "aa:bb:cc:00:01:50"),  # audit scanner node
]

_EXTERNAL_IPS = [
    "93.184.216.34",
    "151.101.1.69",
    "142.250.190.78",
    "1.1.1.1",
    "8.8.8.8",
]

_NORMAL_DOMAINS = [
    "updates.example.org",
    "api.internal.local",
    "ntp.pool.example.net",
    "docs.python.org",
    "status.example.com",
]


class TrafficSimulator:
    """Generates realistic benign and anomalous local network Scapy packets offline."""

    def __init__(self, seed: int | None = None) -> None:
        self._rng = random.Random(seed)
        self._counter = 0
        self._scan_port_cursor = 20
        self._mac_by_ip = dict(_LOCAL_HOSTS)
        self._arp_seeded = False

    def _random_label(self, length: int) -> str:
        alphabet = string.ascii_lowercase + string.digits
        return "".join(self._rng.choice(alphabet) for _ in range(length))

    def _seed_gateway_arp(self) -> Packet:
        self._arp_seeded = True
        ip, mac = _LOCAL_HOSTS[0]
        return Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, psrc=ip, hwsrc=mac, pdst="192.168.1.10", hwdst="aa:bb:cc:00:01:10"
        )

    def next_packet(self) -> Packet:
        """Return the next simulated Scapy packet with a mix of benign & audit events."""
        self._counter += 1
        if not self._arp_seeded:
            pkt = self._seed_gateway_arp()
            pkt.time = time.time()
            return pkt

        roll = self._rng.random()
        if roll < 0.06:
            pkt = self._make_arp_conflict()
        elif roll < 0.14:
            pkt = self._make_stealth_tcp_probe()
        elif roll < 0.25:
            pkt = self._make_port_scan_step()
        elif roll < 0.31:
            pkt = self._make_dns_long_label()
        elif roll < 0.36:
            pkt = self._make_cleartext_service()
        elif roll < 0.40:
            pkt = self._make_oversized_packet()
        elif roll < 0.46:
            pkt = self._make_icmp_ping()
        elif roll < 0.62:
            pkt = self._make_normal_dns()
        elif roll < 0.72:
            pkt = self._make_normal_arp()
        else:
            pkt = self._make_normal_tcp()

        pkt.time = time.time()
        return pkt

    def _make_normal_tcp(self) -> Packet:
        src_ip, src_mac = self._rng.choice(_LOCAL_HOSTS[1:5])
        dst_ip = self._rng.choice(_EXTERNAL_IPS)
        dport = self._rng.choice([443, 443, 443, 80, 22, 8080])
        sport = self._rng.randint(40000, 62000)
        flags = self._rng.choice(["S", "A", "PA", "SA"])
        payload = b"X" * self._rng.randint(0, 240)
        return (
            Ether(src=src_mac, dst=self._mac_by_ip["192.168.1.1"])
            / IP(src=src_ip, dst=dst_ip, ttl=64)
            / TCP(sport=sport, dport=dport, flags=flags)
            / Raw(load=payload)
        )

    def _make_normal_dns(self) -> Packet:
        src_ip, src_mac = self._rng.choice(_LOCAL_HOSTS[1:5])
        domain = self._rng.choice(_NORMAL_DOMAINS)
        return (
            Ether(src=src_mac, dst=self._mac_by_ip["192.168.1.1"])
            / IP(src=src_ip, dst="192.168.1.1", ttl=64)
            / UDP(sport=self._rng.randint(45000, 60000), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domain))
        )

    def _make_normal_arp(self) -> Packet:
        src_ip, src_mac = self._rng.choice(_LOCAL_HOSTS[:4])
        dst_ip, _ = self._rng.choice(_LOCAL_HOSTS[:4])
        return Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1, psrc=src_ip, hwsrc=src_mac, pdst=dst_ip
        )

    def _make_icmp_ping(self) -> Packet:
        src_ip, src_mac = _LOCAL_HOSTS[3]
        return (
            Ether(src=src_mac, dst=self._mac_by_ip["192.168.1.1"])
            / IP(src=src_ip, dst="192.168.1.1", ttl=64)
            / ICMP(type=8, code=0)
            / Raw(load=b"ping-telemetry")
        )

    def _make_arp_conflict(self) -> Packet:
        # Simulated rogue MAC claiming the gateway IP (defensive test signal)
        spoofed_mac = f"de:ad:be:ef:00:{self._rng.randint(10, 99)}"
        return Ether(src=spoofed_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,
            psrc="192.168.1.1",
            hwsrc=spoofed_mac,
            pdst="192.168.1.10",
            hwdst="aa:bb:cc:00:01:10",
        )

    def _make_stealth_tcp_probe(self) -> Packet:
        src_ip, src_mac = _LOCAL_HOSTS[5]
        dst_ip = "192.168.1.35"
        flags = self._rng.choice(["", "FPU", "SF", "F"])
        return (
            Ether(src=src_mac, dst=self._mac_by_ip[dst_ip])
            / IP(src=src_ip, dst=dst_ip, ttl=64)
            / TCP(sport=self._rng.randint(40000, 60000), dport=self._rng.choice([22, 80, 443, 8443]), flags=flags)
        )

    def _make_port_scan_step(self) -> Packet:
        src_ip, src_mac = _LOCAL_HOSTS[5]
        dst_ip = "192.168.1.35"
        dport = self._scan_port_cursor
        self._scan_port_cursor += 1
        if self._scan_port_cursor > 1050:
            self._scan_port_cursor = 20
        return (
            Ether(src=src_mac, dst=self._mac_by_ip[dst_ip])
            / IP(src=src_ip, dst=dst_ip, ttl=64)
            / TCP(sport=51000, dport=dport, flags="S")
        )

    def _make_dns_long_label(self) -> Packet:
        src_ip, src_mac = _LOCAL_HOSTS[2]
        long_label = self._random_label(58)
        qname = f"{long_label}.metrics.example.net"
        return (
            Ether(src=src_mac, dst=self._mac_by_ip["192.168.1.1"])
            / IP(src=src_ip, dst="192.168.1.1", ttl=64)
            / UDP(sport=self._rng.randint(45000, 60000), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )

    def _make_cleartext_service(self) -> Packet:
        src_ip, src_mac = _LOCAL_HOSTS[1]
        dst_ip, dst_mac = _LOCAL_HOSTS[4]
        dport = self._rng.choice([21, 23, 445, 3389, 389])
        return (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip, ttl=64)
            / TCP(sport=self._rng.randint(40000, 60000), dport=dport, flags="S")
        )

    def _make_oversized_packet(self) -> Packet:
        src_ip, src_mac = _LOCAL_HOSTS[4]
        dst_ip, dst_mac = _LOCAL_HOSTS[1]
        return (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip, ttl=64)
            / UDP(sport=9000, dport=9001)
            / Raw(load=b"J" * 1650)
        )
