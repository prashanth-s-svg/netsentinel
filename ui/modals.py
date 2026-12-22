"""Modal dialogs for inspecting full NetSentinel packet/anomaly details."""

from __future__ import annotations

import json

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Static

from core.models import PacketEvent


class EventDetailModal(ModalScreen[None]):
    """Displays full metadata, matched anomaly rules, and JSON payload for a packet."""

    BINDINGS = [("escape", "close", "Close"), ("q", "close", "Close")]

    def __init__(self, event: PacketEvent) -> None:
        super().__init__()
        self._event = event

    def compose(self) -> ComposeResult:
        ev = self._event
        with Vertical(id="detail-dialog"):
            yield Label(
                f"Packet / Finding Inspector  [{ev.severity.value}]",
                id="detail-title",
            )
            with VerticalScroll(id="detail-scroll"):
                summary_text = Text()
                summary_text.append("Timestamp:  ", style="bold cyan")
                summary_text.append(f"{ev.iso_time}\n")
                summary_text.append("Source:     ", style="bold cyan")
                summary_text.append(f"{ev.src_display}\n")
                summary_text.append("Target:     ", style="bold cyan")
                summary_text.append(f"{ev.dst_display}\n")
                summary_text.append("Protocol:   ", style="bold cyan")
                summary_text.append(f"{ev.protocol}   ")
                summary_text.append("Length: ", style="bold cyan")
                summary_text.append(f"{ev.length} bytes\n")
                summary_text.append("Rule:       ", style="bold cyan")
                summary_text.append(f"{ev.anomaly_rule or 'None (benign)'}\n")
                summary_text.append("Summary:    ", style="bold cyan")
                summary_text.append(f"{ev.summary}\n\n")
                summary_text.append("Structured Details (JSON):\n", style="bold cyan")
                summary_text.append(json.dumps(ev.details, indent=2, default=str))
                yield Static(summary_text, id="detail-body")
            yield Button("Close (Esc)", variant="primary", id="detail-close")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "detail-close":
            self.dismiss()

    def action_close(self) -> None:
        self.dismiss()
