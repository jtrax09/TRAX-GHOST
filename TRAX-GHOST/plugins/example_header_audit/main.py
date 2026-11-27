"""Sample TRAX GHOST plugin implementing BaseModule."""

from __future__ import annotations

import time
from typing import Any

from rich.console import Console

from ghost.core.models import Finding, ModuleResult, Severity
from ghost.modules.base import BaseModule


class ExampleHeaderAuditPlugin(BaseModule):
    module_id = "example_header_audit"
    menu_number = -1
    name = "EXAMPLE HEADER AUDIT PLUGIN"
    description = "Checks a list of provided header keys against baseline expectations"

    def run(self, headers: dict[str, str] | None = None, **kwargs: Any) -> ModuleResult:
        t0 = time.perf_counter()
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        missing = [h for h in ("strict-transport-security", "x-content-type-options") if h not in hdrs]
        findings = [
            Finding(
                title=f"Header audit checked {len(hdrs)} header(s)",
                severity=Severity.LOW if missing else Severity.INFO,
                description=f"Missing baseline headers: {', '.join(missing) or 'none'}",
            )
        ]
        return ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target="headers",
            summary=f"Checked {len(hdrs)} headers ({len(missing)} missing)",
            data={"missing": missing},
            findings=findings,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    def run_interactive(self, console: Console) -> ModuleResult | None:
        res = self.run(headers={"x-content-type-options": "nosniff"})
        console.print(f"[green]{res.summary}[/green]")
        return res
