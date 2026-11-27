"""Module 11: Wi-Fi Diagnostics — defensive OS wireless interface & status checks."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import time
from typing import Any

import psutil
from rich.console import Console
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.modules.base import BaseModule


class WiFiDiagnosticsModule(BaseModule):
    module_id = "wifi"
    menu_number = 11
    name = "WIFI DIAGNOSTICS"
    description = "OS-level wireless interface, connection status, security & signal diagnostics"

    def _probe_linux_nmcli(self) -> dict[str, Any] | None:
        if not shutil.which("nmcli"):
            return None
        try:
            out = subprocess.run(
                ["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,SECURITY,DEVICE", "dev", "wifi"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if out.returncode != 0:
                return None
            networks = []
            for line in out.stdout.strip().splitlines():
                parts = line.split(":")
                if len(parts) >= 5:
                    networks.append(
                        {
                            "active": parts[0] == "yes",
                            "ssid": parts[1] or "<hidden>",
                            "signal": parts[2],
                            "security": parts[3] or "OPEN",
                            "device": parts[4],
                        }
                    )
            return {"tool": "nmcli", "networks": networks}
        except (OSError, subprocess.SubprocessError):
            return None

    def _probe_linux_iwconfig(self) -> dict[str, Any] | None:
        if not shutil.which("iwconfig"):
            return None
        try:
            out = subprocess.run(["iwconfig"], capture_output=True, text=True, timeout=4)
            return {"tool": "iwconfig", "raw": out.stdout.strip()}
        except (OSError, subprocess.SubprocessError):
            return None

    def _probe_windows_netsh(self) -> dict[str, Any] | None:
        if not shutil.which("netsh"):
            return None
        try:
            out = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if out.returncode == 0:
                return {"tool": "netsh", "raw": out.stdout.strip()}
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    def _probe_termux(self) -> dict[str, Any] | None:
        if not shutil.which("termux-wifi-connectioninfo"):
            return None
        try:
            out = subprocess.run(
                ["termux-wifi-connectioninfo"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if out.returncode == 0:
                return {"tool": "termux-wifi-connectioninfo", "raw": out.stdout.strip()}
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    def run(self, save: bool = True, **kwargs: Any) -> ModuleResult:
        t0 = time.perf_counter()
        sys_name = platform.system()
        wifi_ifaces = [
            name
            for name in psutil.net_if_addrs().keys()
            if any(prefix in name.lower() for prefix in ("wl", "wifi", "wlan", "wi-fi", "ath"))
        ]
        stats = psutil.net_if_stats()
        iface_details = [
            {
                "name": name,
                "is_up": bool(stats[name].isup) if name in stats else False,
                "speed_mbps": stats[name].speed if name in stats else 0,
            }
            for name in wifi_ifaces
        ]

        os_probe: dict[str, Any] | None = None
        if os.environ.get("TERMUX_VERSION") or os.path.exists("/data/data/com.termux"):
            os_probe = self._probe_termux()
        elif sys_name == "Windows":
            os_probe = self._probe_windows_netsh()
        elif sys_name == "Linux":
            os_probe = self._probe_linux_nmcli() or self._probe_linux_iwconfig()

        findings: list[Finding] = []
        if not iface_details:
            findings.append(
                Finding(
                    title="No wireless hardware interfaces detected by OS",
                    severity=Severity.INFO,
                    description="Container, VM, or wired-only host without active Wi-Fi adapters.",
                    recommendation="Run on a host with a wireless adapter or install Termux:API on Android.",
                )
            )
        else:
            findings.append(
                Finding(
                    title=f"Detected {len(iface_details)} wireless interface(s)",
                    severity=Severity.INFO,
                    description=", ".join(f"{i['name']} ({'UP' if i['is_up'] else 'DOWN'})" for i in iface_details),
                )
            )

        if os_probe and os_probe.get("networks"):
            for net in os_probe["networks"]:
                if net["active"] and "OPEN" in str(net["security"]).upper():
                    findings.append(
                        Finding(
                            title="Connected to an unencrypted (OPEN) Wi-Fi network",
                            severity=Severity.HIGH,
                            description=f"Active SSID {net['ssid']!r} has no wireless encryption.",
                            recommendation="Use WPA2-AES or WPA3 and enable VPN on untrusted networks.",
                        )
                    )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target="local-wifi",
            summary=f"{len(iface_details)} wireless interface(s) detected; OS probe: {os_probe['tool'] if os_probe else 'none available'}",
            data={
                "interfaces": iface_details,
                "os_probe": os_probe or {"tool": "unavailable", "message": "OS Wi-Fi utility not present"},
            },
            findings=findings,
            recommendations=[
                "Prefer WPA3 or WPA2-PSK (AES/CCMP) and disable legacy WEP/TKIP.",
            ],
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="wifi", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        res = self.run()
        table = Table(title="Wi-Fi Diagnostics", border_style="green")
        table.add_column("Interface / Probe", style="cyan")
        table.add_column("Details", style="white")
        for iface in res.data["interfaces"]:
            table.add_row(iface["name"], f"UP={iface['is_up']} | Speed={iface['speed_mbps']} Mbps")
        probe = res.data["os_probe"]
        table.add_row("OS Utility", str(probe.get("tool", "unavailable")))
        console.print(table)
        return res
