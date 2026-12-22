"""CLI entry point for NetSentinel passive packet anomaly detector."""

from __future__ import annotations

import argparse
from pathlib import Path

from core.models import CaptureConfig
from ui.app import NetSentinelApp


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentinel",
        description="NetSentinel: Passive local network packet anomaly detector (Textual TUI).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--simulate",
        action="store_true",
        default=True,
        help="Run in offline Safe/Simulation Mode with synthetic Scapy traffic (default).",
    )
    mode_group.add_argument(
        "--live",
        action="store_true",
        help="Capture passively from a real local network interface (requires capture privileges).",
    )
    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        help="Network interface name for live capture (e.g., eth0, wlan0).",
    )
    parser.add_argument(
        "--bpf",
        default="",
        help="Optional BPF capture filter for live mode (e.g., 'tcp or udp or arp').",
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=4.0,
        help="Mock packet generation rate (packets/sec) in Simulation Mode.",
    )
    parser.add_argument(
        "--db",
        default="data/netsentinel.db",
        help="Path to SQLite database file for persisting scan logs.",
    )
    parser.add_argument(
        "--exports",
        default="exports",
        help="Directory for JSON/CSV exported audit reports.",
    )
    parser.add_argument(
        "--no-autostart",
        action="store_true",
        help="Open dashboard in stopped state instead of immediately starting capture.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    simulate = not args.live

    config = CaptureConfig(
        simulate=simulate,
        interface=args.interface,
        bpf_filter=args.bpf,
        sim_rate_pps=max(0.5, float(args.rate)),
    )
    app = NetSentinelApp(
        config=config,
        db_path=Path(args.db),
        export_dir=Path(args.exports),
        auto_start=not args.no_autostart,
    )
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
