"""Background system telemetry sampler for TRAX GHOST OSINT web dashboard."""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

import psutil

from ghost.utils.platform_info import get_system_summary


class SystemHealthSampler:
    """Thread-safe real-time and historical host telemetry collector using psutil."""

    def __init__(self, interval_seconds: float = 1.5, max_samples: int = 300) -> None:
        self.interval_seconds = interval_seconds
        self._history: deque[dict[str, Any]] = deque(maxlen=max_samples)
        self._latest_detail: dict[str, Any] | None = None
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        # Baseline counters for delta network throughput
        self._last_net = psutil.net_io_counters()
        self._last_net_ts = time.monotonic()
        # Prime psutil cpu_percent so first reading isn't 0.0
        psutil.cpu_percent(interval=None)
        psutil.cpu_percent(interval=None, percpu=True)

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run_loop, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.sample_once()
            except Exception:
                pass
            self._stop_event.wait(self.interval_seconds)

    def sample_once(self) -> dict[str, Any]:
        now = time.monotonic()
        now_utc = datetime.now(timezone.utc)

        cpu_total = round(float(psutil.cpu_percent(interval=None)), 1)
        cpu_cores = [round(float(v), 1) for v in psutil.cpu_percent(interval=None, percpu=True)]
        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()
        disk = psutil.disk_usage("/")
        net = psutil.net_io_counters()
        boot_ts = psutil.boot_time()

        try:
            load1, load5, load15 = (round(float(x), 2) for x in os.getloadavg())
        except (AttributeError, OSError):
            load1, load5, load15 = 0.0, 0.0, 0.0

        with self._lock:
            elapsed = max(0.05, now - self._last_net_ts)
            rx_delta = max(0, net.bytes_recv - self._last_net.bytes_recv)
            tx_delta = max(0, net.bytes_sent - self._last_net.bytes_sent)
            self._last_net = net
            self._last_net_ts = now

            rx_kbps = round((rx_delta / elapsed) / 1024.0, 2)
            tx_kbps = round((tx_delta / elapsed) / 1024.0, 2)

            procs: list[dict[str, Any]] = []
            for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
                try:
                    info = proc.info
                    procs.append(
                        {
                            "pid": int(info.get("pid") or 0),
                            "name": str(info.get("name") or "unknown"),
                            "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 1),
                            "memory_percent": round(float(info.get("memory_percent") or 0.0), 2),
                        }
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

            procs.sort(key=lambda p: (p["cpu_percent"], p["memory_percent"]), reverse=True)

            history_point = {
                "timestamp": now_utc.isoformat(),
                "epoch_ms": int(now_utc.timestamp() * 1000),
                "label": now_utc.strftime("%H:%M:%S"),
                "cpu_percent": cpu_total,
                "ram_percent": round(float(mem.percent), 1),
                "disk_percent": round(float(disk.percent), 1),
                "net_rx_kbps": rx_kbps,
                "net_tx_kbps": tx_kbps,
            }

            detail = {
                **history_point,
                "cpu_cores_count": len(cpu_cores) or (psutil.cpu_count(logical=True) or 1),
                "cpu_per_core": cpu_cores,
                "load_avg": [load1, load5, load15],
                "ram_used_bytes": int(mem.used),
                "ram_total_bytes": int(mem.total),
                "swap_percent": round(float(swap.percent), 1),
                "disk_used_bytes": int(disk.used),
                "disk_total_bytes": int(disk.total),
                "net_total_rx_bytes": int(net.bytes_recv),
                "net_total_tx_bytes": int(net.bytes_sent),
                "process_count": len(psutil.pids()),
                "uptime_seconds": round(max(0.0, time.time() - boot_ts), 1),
                "system": get_system_summary(),
                "top_processes": procs[:8],
            }

            self._history.append(history_point)
            self._latest_detail = detail
            return detail

    def get_snapshot(self, limit: int = 120) -> dict[str, Any]:
        with self._lock:
            has_detail = self._latest_detail is not None
        if not has_detail:
            self.sample_once()
        with self._lock:
            history_list = list(self._history)
            if limit > 0:
                history_list = history_list[-limit:]
            return {
                "current": self._latest_detail,
                "history": history_list,
                "sample_interval_ms": int(self.interval_seconds * 1000),
            }
