"""Asynchronous capture and analysis orchestrator for NetSentinel."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any

from core.detector import AnomalyDetector
from core.models import CaptureConfig, EngineStats, PacketEvent
from core.parser import list_interfaces, parse_packet
from core.simulator import TrafficSimulator

logger = logging.getLogger(__name__)

EventCallback = Callable[[PacketEvent], None]
LogCallback = Callable[[str, str], None]  # (level, message)


class AuditEngine:
    """Runs passive Scapy capture or offline simulation asynchronously."""

    def __init__(
        self,
        config: CaptureConfig | None = None,
        storage: Any | None = None,
        on_event: EventCallback | None = None,
        on_log: LogCallback | None = None,
        max_queue_size: int = 2000,
    ) -> None:
        self.config = config or CaptureConfig()
        self.storage = storage
        self.detector = AnomalyDetector(self.config)
        self.simulator = TrafficSimulator()
        self._on_event = on_event
        self._on_log = on_log
        self._max_queue_size = max_queue_size

        self._queue: asyncio.Queue[PacketEvent] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._producer_task: asyncio.Task[None] | None = None
        self._consumer_task: asyncio.Task[None] | None = None
        self._stop_sniff = threading.Event()
        self._sniff_thread: threading.Thread | None = None

        self._paused = False
        self._running = False
        self._rate_window: deque[float] = deque()
        self._db_batch: list[PacketEvent] = []
        self._stats = EngineStats(
            mode="SIMULATION" if self.config.simulate else "LIVE",
            interface="sim0" if self.config.simulate else (self.config.interface or "auto"),
        )

    @property
    def stats(self) -> EngineStats:
        """Return a snapshot of current engine metrics with updated packet rate."""
        now = time.time()
        cutoff = now - 2.0
        while self._rate_window and self._rate_window[0] < cutoff:
            self._rate_window.popleft()
        self._stats.packet_rate_pps = len(self._rate_window) / 2.0
        self._stats.running = self._running
        self._stats.paused = self._paused
        return self._stats.copy()

    def _emit_log(self, level: str, message: str) -> None:
        if level == "ERROR":
            self._stats.error_count += 1
            self._stats.last_error = message
        if self._on_log is not None:
            self._on_log(level, message)

    def _enqueue_packet_threadsafe(self, raw_packet: Any) -> None:
        """Parse and enqueue a Scapy packet from a background capture thread."""
        if self._paused or not self._running:
            return
        try:
            event = parse_packet(raw_packet)
            event = self.detector.inspect(event)
        except Exception as exc:
            self._emit_log("ERROR", f"Packet parse error: {exc}")
            return

        if self._loop is None or self._queue is None:
            return

        def _put() -> None:
            if self._queue is None:
                return
            if self._queue.full():
                self._stats.dropped_events += 1
                return
            self._queue.put_nowait(event)

        self._loop.call_soon_threadsafe(_put)

    async def start(self) -> None:
        """Start capture (simulation or live interface) and background consumer."""
        if self._running:
            if self._paused:
                self.resume()
            return

        self._loop = asyncio.get_running_loop()
        self._queue = asyncio.Queue(maxsize=self._max_queue_size)
        self._running = True
        self._paused = False
        self._stop_sniff.clear()
        self._rate_window.clear()
        self.detector.config = self.config
        self.detector.reset()

        mode = "SIMULATION" if self.config.simulate else "LIVE"
        iface = "sim0" if self.config.simulate else (self.config.interface or self._pick_default_interface())
        self._stats = EngineStats(running=True, paused=False, mode=mode, interface=iface)

        if self.storage is not None:
            try:
                session_id = await asyncio.to_thread(
                    self.storage.create_session,
                    mode,
                    iface,
                    self.config.bpf_filter,
                )
                self._stats.session_id = session_id
            except Exception as exc:
                self._emit_log("ERROR", f"Failed to create DB session: {exc}")

        self._consumer_task = asyncio.create_task(self._consume_loop(), name="netsentinel-consumer")

        if self.config.simulate:
            self._emit_log("INFO", f"Started offline Simulation Mode on {iface} ({self.config.sim_rate_pps:.1f} pps)")
            self._producer_task = asyncio.create_task(self._simulate_loop(), name="netsentinel-simulator")
        else:
            self._emit_log("INFO", f"Starting passive live capture on interface '{iface}'")
            self._sniff_thread = threading.Thread(
                target=self._run_live_sniff,
                args=(iface,),
                daemon=True,
                name="netsentinel-sniffer",
            )
            self._sniff_thread.start()

    def _pick_default_interface(self) -> str:
        ifaces = list_interfaces()
        if not ifaces:
            return "eth0"
        non_lo = [i for i in ifaces if i != "lo"]
        return non_lo[0] if non_lo else ifaces[0]

    def _run_live_sniff(self, iface: str) -> None:
        """Blocking Scapy sniff loop run inside a dedicated daemon thread."""
        try:
            from scapy.all import sniff

            kwargs: dict[str, Any] = {
                "iface": iface,
                "store": False,
                "prn": self._enqueue_packet_threadsafe,
                "stop_filter": lambda _pkt: self._stop_sniff.is_set(),
                "timeout": None,
            }
            if self.config.bpf_filter.strip():
                kwargs["filter"] = self.config.bpf_filter.strip()
            sniff(**kwargs)
        except PermissionError:
            if self._loop:
                self._loop.call_soon_threadsafe(
                    self._emit_log,
                    "ERROR",
                    f"Permission denied capturing on '{iface}'. Run with CAP_NET_RAW/sudo or use Simulation Mode.",
                )
        except OSError as exc:
            if self._loop:
                self._loop.call_soon_threadsafe(
                    self._emit_log,
                    "ERROR",
                    f"Live capture failed on '{iface}': {exc}",
                )
        except Exception as exc:
            if self._loop:
                self._loop.call_soon_threadsafe(
                    self._emit_log,
                    "ERROR",
                    f"Unexpected capture error on '{iface}': {exc}",
                )
        finally:
            self._running = False

    async def _simulate_loop(self) -> None:
        """Generate mock Scapy packets at the configured rate without blocking the UI."""
        try:
            while self._running:
                if self._paused:
                    await asyncio.sleep(0.1)
                    continue
                delay = 1.0 / max(0.2, self.config.sim_rate_pps)
                raw_pkt = self.simulator.next_packet()
                try:
                    event = parse_packet(raw_pkt)
                    event = self.detector.inspect(event)
                    if self._queue is not None:
                        if self._queue.full():
                            self._stats.dropped_events += 1
                        else:
                            self._queue.put_nowait(event)
                except Exception as exc:
                    self._emit_log("ERROR", f"Simulation packet error: {exc}")
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            pass

    async def _consume_loop(self) -> None:
        """Drain event queue, update stats, notify UI, and flush batches to SQLite."""
        last_flush = time.monotonic()
        try:
            while self._running or (self._queue is not None and not self._queue.empty()):
                if self._queue is None:
                    break
                try:
                    event = await asyncio.wait_for(self._queue.get(), timeout=0.25)
                except asyncio.TimeoutError:
                    if self._db_batch and (time.monotonic() - last_flush) >= 0.5:
                        await self._flush_batch()
                        last_flush = time.monotonic()
                    continue

                now = time.time()
                self._stats.total_packets += 1
                self._rate_window.append(now)
                sev_key = event.severity.value
                self._stats.severity_counts[sev_key] = self._stats.severity_counts.get(sev_key, 0) + 1
                if event.is_anomaly:
                    self._stats.total_anomalies += 1

                if self._stats.session_id is not None:
                    event.session_id = self._stats.session_id
                    self._db_batch.append(event)

                if self._on_event is not None:
                    try:
                        self._on_event(event)
                    except Exception as exc:
                        self._emit_log("ERROR", f"UI callback error: {exc}")

                if len(self._db_batch) >= 25 or (self._db_batch and (time.monotonic() - last_flush) >= 0.5):
                    await self._flush_batch()
                    last_flush = time.monotonic()
        except asyncio.CancelledError:
            pass
        finally:
            if self._db_batch:
                await self._flush_batch()

    async def _flush_batch(self) -> None:
        if not self._db_batch or self.storage is None:
            self._db_batch.clear()
            return
        batch = list(self._db_batch)
        self._db_batch.clear()
        try:
            await asyncio.to_thread(self.storage.insert_events, batch)
        except Exception as exc:
            self._emit_log("ERROR", f"SQLite write error: {exc}")

    def pause(self) -> None:
        if self._running and not self._paused:
            self._paused = True
            self._emit_log("INFO", "Capture paused")

    def resume(self) -> None:
        if self._running and self._paused:
            self._paused = False
            self._emit_log("INFO", "Capture resumed")

    async def stop(self) -> None:
        """Stop capture cleanly, flush remaining events, and close the DB session."""
        if not self._running and self._consumer_task is None:
            return
        self._running = False
        self._paused = False
        self._stop_sniff.set()

        if self._producer_task is not None:
            self._producer_task.cancel()
            try:
                await self._producer_task
            except asyncio.CancelledError:
                pass
            self._producer_task = None

        if self._sniff_thread is not None and self._sniff_thread.is_alive():
            await asyncio.to_thread(self._sniff_thread.join, 1.5)
            self._sniff_thread = None

        if self._consumer_task is not None:
            try:
                await asyncio.wait_for(self._consumer_task, timeout=2.0)
            except asyncio.TimeoutError:
                self._consumer_task.cancel()
            self._consumer_task = None

        await self._flush_batch()

        if self.storage is not None and self._stats.session_id is not None:
            try:
                await asyncio.to_thread(
                    self.storage.close_session,
                    self._stats.session_id,
                    self._stats.total_packets,
                    self._stats.total_anomalies,
                )
            except Exception as exc:
                self._emit_log("ERROR", f"Failed to close DB session: {exc}")

        self._emit_log("INFO", "Capture stopped")
