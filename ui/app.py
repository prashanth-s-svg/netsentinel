"""Interactive Textual terminal dashboard for NetSentinel."""

from __future__ import annotations

import asyncio
from collections import deque
from pathlib import Path

from rich.markup import escape
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    RichLog,
    Select,
    Static,
    Switch,
)

from core.engine import AuditEngine
from core.models import CaptureConfig, PacketEvent, Severity
from core.parser import list_interfaces
from storage.database import ScanDatabase
from storage.exporter import export_csv, export_json
from ui.modals import EventDetailModal

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.INFO: "#8b949e",
    Severity.LOW: "#58a6ff",
    Severity.MEDIUM: "#e3b341",
    Severity.HIGH: "#f0883e",
    Severity.CRITICAL: "bold #ff5555",
}


class NetSentinelApp(App[None]):
    """Standalone Textual TUI for passive packet anomaly auditing."""

    CSS_PATH = "app.tcss"
    TITLE = "NetSentinel"
    SUB_TITLE = "Passive Packet Anomaly Detector (Authorized Local Auditing)"

    BINDINGS = [
        Binding("s", "start_capture", "Start/Resume"),
        Binding("p", "pause_capture", "Pause"),
        Binding("x", "stop_capture", "Stop"),
        Binding("f", "focus_filter", "Filter"),
        Binding("a", "toggle_anomalies", "Anomalies Only"),
        Binding("j", "export_json", "Export JSON"),
        Binding("c", "export_csv", "Export CSV"),
        Binding("l", "toggle_logs", "Toggle Logs"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        config: CaptureConfig | None = None,
        db_path: str | Path = "data/netsentinel.db",
        export_dir: str | Path = "exports",
        auto_start: bool = True,
        max_buffer: int = 1000,
        max_table_rows: int = 250,
    ) -> None:
        super().__init__()
        self.config = config or CaptureConfig()
        self.db_path = str(db_path)
        self.export_dir = Path(export_dir)
        self.auto_start = auto_start
        self.max_table_rows = max_table_rows

        self._events: deque[PacketEvent] = deque(maxlen=max_buffer)
        self._row_map: dict[str, PacketEvent] = {}
        self._row_seq = 0
        self._filter_query = ""
        self._min_severity = Severity.INFO
        self._anomalies_only = False
        self._available_interfaces = list_interfaces() or ["lo"]
        self._last_log_line = "Ready"

        self.storage = ScanDatabase(self.db_path)
        self.engine = AuditEngine(
            config=self.config,
            storage=self.storage,
            on_event=self._handle_engine_event,
            on_log=self._handle_engine_log,
        )

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        iface_options = [("sim0 (offline)", "sim0")] + [
            (iface, iface) for iface in self._available_interfaces
        ]
        default_iface = (
            "sim0"
            if self.config.simulate
            else (self.config.interface or self._available_interfaces[0])
        )
        known_ifaces = {val for _, val in iface_options}
        if default_iface not in known_ifaces:
            iface_options.append((default_iface, default_iface))

        with Horizontal(id="control-bar"):
            yield Button("Start", id="btn-start", variant="success")
            yield Button("Pause", id="btn-pause", variant="warning")
            yield Button("Stop", id="btn-stop", variant="error")
            yield Label("Sim Mode:", id="mode-label")
            yield Switch(value=self.config.simulate, id="sim-switch")
            yield Select(
                options=iface_options,
                value=default_iface,
                allow_blank=False,
                id="iface-select",
            )
            yield Button("JSON", id="btn-json", variant="primary")
            yield Button("CSV", id="btn-csv", variant="primary")
            yield Button("Clear", id="btn-clear")

        with Horizontal(id="filter-bar"):
            yield Input(
                placeholder="Filter by IP, port, protocol, rule, or summary (press 'f')...",
                id="filter-input",
            )
            yield Select(
                options=[
                    ("All Levels", Severity.INFO.value),
                    ("LOW+", Severity.LOW.value),
                    ("MEDIUM+", Severity.MEDIUM.value),
                    ("HIGH+", Severity.HIGH.value),
                    ("CRITICAL", Severity.CRITICAL.value),
                ],
                value=Severity.INFO.value,
                allow_blank=False,
                id="severity-select",
            )
            yield Label("Anomalies:", id="anomalies-label")
            yield Switch(value=False, id="anomalies-switch")

        with Horizontal(id="kpi-strip"):
            yield Static("MODE: SIM", id="kpi-mode", classes="kpi-card")
            yield Static("RATE: 0.0 pps", id="kpi-rate", classes="kpi-card")
            yield Static("PACKETS: 0", id="kpi-total", classes="kpi-card")
            yield Static("ANOMALIES: 0", id="kpi-anomalies", classes="kpi-card")
            yield Static("ERRORS: 0", id="kpi-errors", classes="kpi-card")

        with Vertical(id="telemetry-container"):
            yield DataTable(id="telemetry-table", cursor_type="row", zebra_stripes=True)

        with Vertical(id="log-container"):
            yield Label("Engine & Error Logs (press 'l' to toggle)", id="log-title")
            yield RichLog(id="event-log", highlight=False, markup=True, wrap=True)

        yield Static("Status: Initializing...", id="status-bar")
        yield Footer()

    async def on_mount(self) -> None:
        table = self.query_one("#telemetry-table", DataTable)
        table.add_columns("Time", "Source", "Target", "Proto", "Len", "Severity", "Rule / Summary")
        self.set_interval(0.5, self._refresh_status_widgets)
        self._write_log("INFO", f"SQLite log database ready: {self.db_path}")
        if self.auto_start:
            await self.engine.start()
        self._refresh_status_widgets()

    async def on_unmount(self) -> None:
        await self.engine.stop()
        self.storage.close()

    def _write_log(self, level: str, message: str) -> None:
        self._last_log_line = f"[{level}] {message}"
        color = {
            "INFO": "#58a6ff",
            "WARNING": "#e3b341",
            "ERROR": "#ff5555",
            "SUCCESS": "#56d364",
        }.get(level.upper(), "#c9d1d9")
        try:
            log = self.query_one("#event-log", RichLog)
            log.write(f"[{color}]{escape(level.upper()):<7}[/] {escape(message)}")
        except Exception:
            pass

    def _handle_engine_log(self, level: str, message: str) -> None:
        self._write_log(level, message)

    def _handle_engine_event(self, event: PacketEvent) -> None:
        self._events.append(event)
        if event.matches_filter(self._filter_query, self._min_severity, self._anomalies_only):
            self._append_table_row(event)

    def _append_table_row(self, event: PacketEvent) -> None:
        table = self.query_one("#telemetry-table", DataTable)
        self._row_seq += 1
        row_key = f"ev-{self._row_seq}"
        self._row_map[row_key] = event

        sev_style = _SEVERITY_STYLES.get(event.severity, "#e6edf3")
        summary_label = f"{event.anomaly_rule}: {event.summary}" if event.anomaly_rule else event.summary
        if len(summary_label) > 96:
            summary_label = summary_label[:93] + "..."

        table.add_row(
            Text(event.formatted_time, style="#8b949e"),
            Text(event.src_display),
            Text(event.dst_display),
            Text(event.protocol, style="bold #79c0ff"),
            Text(str(event.length), style="#8b949e"),
            Text(event.severity.value, style=sev_style),
            Text(summary_label, style=sev_style if event.is_anomaly else "#c9d1d9"),
            key=row_key,
        )

        # Keep table size bounded so terminal rendering stays snappy.
        while table.row_count > self.max_table_rows:
            first_key = next(iter(self._row_map), None)
            if first_key is None:
                break
            self._row_map.pop(first_key, None)
            try:
                table.remove_row(first_key)
            except Exception:
                break

    def _rebuild_table(self) -> None:
        table = self.query_one("#telemetry-table", DataTable)
        table.clear()
        self._row_map.clear()
        matched = [
            ev
            for ev in self._events
            if ev.matches_filter(self._filter_query, self._min_severity, self._anomalies_only)
        ]
        for ev in matched[-self.max_table_rows :]:
            self._append_table_row(ev)

    def _refresh_status_widgets(self) -> None:
        stats = self.engine.stats
        state = "RUNNING" if (stats.running and not stats.paused) else ("PAUSED" if stats.paused else "STOPPED")
        mode_tag = "SIM" if stats.mode == "SIMULATION" else "LIVE"

        self.query_one("#kpi-mode", Static).update(f"MODE: {mode_tag} ({state})")
        self.query_one("#kpi-rate", Static).update(f"RATE: {stats.packet_rate_pps:.1f} pps")
        self.query_one("#kpi-total", Static).update(f"PACKETS: {stats.total_packets}")
        self.query_one("#kpi-anomalies", Static).update(f"ANOMALIES: {stats.total_anomalies}")
        self.query_one("#kpi-errors", Static).update(f"ERRORS: {stats.error_count}")

        sev = stats.severity_counts
        status_text = (
            f"Iface: {stats.interface} | Session: {stats.session_id or '-'} | "
            f"CRIT:{sev.get('CRITICAL', 0)} HIGH:{sev.get('HIGH', 0)} MED:{sev.get('MEDIUM', 0)} "
            f"LOW:{sev.get('LOW', 0)} | Shown: {len(self._row_map)}/{len(self._events)} | "
            f"Last: {self._last_log_line[:60]}"
        )
        self.query_one("#status-bar", Static).update(Text(status_text))

    # --- UI Event Handlers ---

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-start":
            await self.action_start_capture()
        elif bid == "btn-pause":
            self.action_pause_capture()
        elif bid == "btn-stop":
            await self.action_stop_capture()
        elif bid == "btn-json":
            await self.action_export_json()
        elif bid == "btn-csv":
            await self.action_export_csv()
        elif bid == "btn-clear":
            self._events.clear()
            self._rebuild_table()
            self._write_log("INFO", "Telemetry display cleared (SQLite logs preserved)")

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "filter-input":
            self._filter_query = event.value
            self._rebuild_table()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "severity-select" and event.value is not Select.BLANK:
            self._min_severity = Severity.from_str(str(event.value))
            self._rebuild_table()
        elif event.select.id == "iface-select" and event.value is not Select.BLANK:
            selected = str(event.value)
            if selected == "sim0":
                self.config.simulate = True
                self.config.interface = None
                self.query_one("#sim-switch", Switch).value = True
            else:
                self.config.interface = selected

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "anomalies-switch":
            self._anomalies_only = event.value
            self._rebuild_table()
        elif event.switch.id == "sim-switch":
            self.config.simulate = event.value
            if not event.value and self.config.interface is None:
                self.config.interface = self._available_interfaces[0]
            self._write_log(
                "INFO",
                f"Capture mode set to {'SIMULATION' if event.value else 'LIVE'} (restart capture to apply)",
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        key = str(event.row_key.value)
        packet_event = self._row_map.get(key)
        if packet_event is not None:
            self.push_screen(EventDetailModal(packet_event))

    # --- Actions / Keybindings ---

    async def action_start_capture(self) -> None:
        self.engine.config = self.config
        await self.engine.start()
        self._refresh_status_widgets()

    def action_pause_capture(self) -> None:
        self.engine.pause()
        self._refresh_status_widgets()

    async def action_stop_capture(self) -> None:
        await self.engine.stop()
        self._refresh_status_widgets()

    def action_focus_filter(self) -> None:
        self.query_one("#filter-input", Input).focus()

    def action_toggle_anomalies(self) -> None:
        sw = self.query_one("#anomalies-switch", Switch)
        sw.value = not sw.value

    def action_toggle_logs(self) -> None:
        log_box = self.query_one("#log-container", Vertical)
        log_box.toggle_class("hidden")

    def _filtered_events(self) -> list[PacketEvent]:
        return [
            ev
            for ev in self._events
            if ev.matches_filter(self._filter_query, self._min_severity, self._anomalies_only)
        ]

    async def action_export_json(self) -> None:
        events = self._filtered_events()
        path = await asyncio.to_thread(export_json, events, None, self.export_dir)
        msg = f"Exported {len(events)} events to {path}"
        self._write_log("SUCCESS", msg)
        self.notify(msg, title="JSON Export Complete")

    async def action_export_csv(self) -> None:
        events = self._filtered_events()
        path = await asyncio.to_thread(export_csv, events, None, self.export_dir)
        msg = f"Exported {len(events)} events to {path}"
        self._write_log("SUCCESS", msg)
        self.notify(msg, title="CSV Export Complete")
