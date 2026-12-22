# NetSentinel

**NetSentinel** is a standalone Python **passive packet anomaly detector** with an interactive **Textual terminal UI** designed for authorized local network auditing and offline defensive simulation.

## Architecture

```text
netsentinel/
├── core/
│   ├── models.py        # PacketEvent, Severity, CaptureConfig, EngineStats
│   ├── parser.py        # Safe Scapy packet parser + interface enumeration
│   ├── detector.py      # Stateful passive anomaly detection engine
│   ├── simulator.py     # Offline Safe/Simulation Mode Scapy packet generator
│   └── engine.py        # Async capture/analysis orchestrator
├── storage/
│   ├── database.py      # Thread-safe SQLite session & event repository
│   └── exporter.py      # JSON and CSV report exporters
├── ui/
│   ├── app.py           # Textual TUI dashboard
│   ├── app.tcss         # Dark NOC terminal stylesheet
│   └── modals.py        # Packet/finding inspector modal
├── tests/
│   ├── test_parser.py
│   ├── test_detector.py
│   ├── test_simulator.py
│   ├── test_storage.py
│   └── test_ui.py
├── main.py              # CLI entry point
├── pyproject.toml
└── requirements.txt
```

## Features

- **Async Passive Engine (`/core`)**: Uses Scapy inside a background daemon thread (or pure async offline generator in Simulation Mode) decoupled via an `asyncio.Queue` so the UI never freezes.
- **Safe/Simulation Mode (Default)**: Generates realistic benign and anomalous Scapy packets offline without requiring elevated privileges or live network traffic.
- **Defensive Anomaly Rules**:
  - `ARP_SPOOF_CONFLICT` (`CRITICAL`) — IP-to-MAC change detected on the local segment
  - `TCP_STEALTH_SCAN` (`HIGH`) — TCP `NULL`, `XMAS`, or `SYN+FIN` probes
  - `PORT_SCAN_DETECTED` (`HIGH`) — Distinct destination ports probed within a sliding window
  - `HIGH_RATE_BURST` (`MEDIUM`) — Per-source packet burst threshold exceeded
  - `ICMP_ECHO_BURST` (`MEDIUM`) — Repeated ICMP echo requests within 10 seconds
  - `DNS_LONG_LABEL` (`MEDIUM`) — Unusually long DNS query label
  - `TCP_FIN_PROBE` (`MEDIUM`) — Unsolicited TCP FIN-only packet
  - `OVERSIZED_PACKET` (`LOW`) — Frame exceeding standard 1514-byte MTU baseline
  - `CLEARTEXT_SERVICE` (`LOW`) — Legacy unencrypted service ports (FTP, Telnet, TFTP, POP3, IMAP, LDAP, SMB, Syslog, RDP)
- **Interactive Terminal UI (`/ui`)**: Live telemetry `DataTable`, search/severity/`Anomalies Only` filters, Start/Pause/Stop controls, Simulation/Live interface switcher, live KPI strip, status bar, collapsible engine/error logs, and row detail inspector modal.
- **SQLite Persistence & Exports (`/storage`)**: WAL-mode SQLite logging (`data/netsentinel.db`) plus one-keystroke JSON (`j`) and CSV (`c`) exports saved to `exports/`.

## Setup & Usage

```bash
cd netsentinel
source .venv/bin/activate

# Launch in offline Safe/Simulation Mode (default)
python main.py --simulate --rate 4

# Launch in passive Live Mode (requires CAP_NET_RAW / authorized interface)
python main.py --live -i eth0 --bpf "tcp or udp or arp or icmp"

# Run unit & headless UI tests
pytest -v
```

## Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `s` | Start / Resume capture |
| `p` | Pause capture |
| `x` | Stop capture |
| `f` | Focus filter box |
| `a` | Toggle Anomalies Only |
| `j` | Export filtered events to JSON |
| `c` | Export filtered events to CSV |
| `l` | Toggle engine/error log pane |
| `Enter` | Inspect selected packet/finding |
| `q` | Quit |
