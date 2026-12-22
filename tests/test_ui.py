"""Headless Textual UI smoke and interaction tests in Simulation Mode."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual.widgets import DataTable, Input, Static

from core.models import CaptureConfig
from ui.app import NetSentinelApp


async def test_app_simulation_mode_end_to_end(tmp_path: Path) -> None:
    db_file = tmp_path / "test_audit.db"
    export_dir = tmp_path / "exports"
    config = CaptureConfig(simulate=True, sim_rate_pps=20.0)
    app = NetSentinelApp(
        config=config,
        db_path=db_file,
        export_dir=export_dir,
        auto_start=True,
    )

    async with app.run_test(size=(140, 42)) as pilot:
        # Let Simulation Mode generate several packets and render into the table.
        await asyncio.sleep(0.75)
        await pilot.pause()

        table = app.query_one("#telemetry-table", DataTable)
        assert table.row_count >= 5
        assert app.engine.stats.total_packets >= 5

        kpi_mode = str(app.query_one("#kpi-mode", Static).render())
        assert "SIM" in kpi_mode

        # Test Pause / Resume via keyboard shortcuts.
        await pilot.press("p")
        await pilot.pause()
        assert app.engine.stats.paused is True

        await pilot.press("s")
        await pilot.pause()
        assert app.engine.stats.paused is False

        # Test Filter input.
        filter_input = app.query_one("#filter-input", Input)
        filter_input.value = "ARP"
        await pilot.pause()
        for ev in app._row_map.values():
            assert "arp" in f"{ev.protocol} {ev.summary} {ev.anomaly_rule or ''}".lower()
        filter_input.value = ""
        await pilot.pause()

        # Test JSON & CSV exports.
        await pilot.press("j")
        await pilot.press("c")
        await asyncio.sleep(0.2)
        await pilot.pause()

        json_files = list(export_dir.glob("*.json"))
        csv_files = list(export_dir.glob("*.csv"))
        assert len(json_files) == 1
        assert len(csv_files) == 1

        # Verify SQLite persisted events.
        await pilot.press("x")
        await asyncio.sleep(0.2)
        assert app.storage.count_events() >= 5
