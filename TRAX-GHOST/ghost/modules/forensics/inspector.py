"""Module 12: Digital Forensics — read-only evidence metadata, hashes & integrity."""

from __future__ import annotations

import hmac
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import validate_existing_file, validate_hex_hash
from ghost.modules.base import BaseModule
from ghost.modules.files.toolkit import compute_file_hashes, detect_file_signature
from ghost.utils.formatting import format_bytes


class DigitalForensicsModule(BaseModule):
    module_id = "forensics"
    menu_number = 12
    name = "DIGITAL FORENSICS"
    description = "Non-destructive evidence metadata, magic signatures, hashes & integrity"

    def run(
        self,
        evidence_path: str,
        baseline_sha256: str = "",
        case_id: str = "CASE-001",
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        path = validate_existing_file(evidence_path)
        # Strictly read-only inspection via stat() and binary read
        st = path.stat()
        hashes = compute_file_hashes(path)
        signature = detect_file_signature(path)
        ext = path.suffix.lower()

        timestamps = {
            "modified_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            "accessed_utc": datetime.fromtimestamp(st.st_atime, tz=timezone.utc).isoformat(),
            "metadata_changed_utc": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat(),
        }

        findings: list[Finding] = [
            Finding(
                title=f"Acquired read-only forensic record for {path.name}",
                severity=Severity.INFO,
                description=f"Case {case_id}: size {format_bytes(st.st_size)}, signature '{signature}'.",
                evidence=f"SHA-256: {hashes['sha256']}",
            )
        ]

        integrity_verified: bool | None = None
        if baseline_sha256:
            clean_base = validate_hex_hash(baseline_sha256)
            integrity_verified = hmac.compare_digest(hashes["sha256"], clean_base)
            findings.append(
                Finding(
                    title=f"Evidence integrity verification: {'PASSED' if integrity_verified else 'FAILED'}",
                    severity=Severity.INFO if integrity_verified else Severity.CRITICAL,
                    description="Comparison against provided baseline SHA-256.",
                    evidence=hashes["sha256"],
                    recommendation="" if integrity_verified else "Chain of custody integrity mismatch detected!",
                )
            )

        if ext in {".png", ".jpg", ".pdf", ".txt", ".docx"} and "Executable" in signature:
            findings.append(
                Finding(
                    title="Potential file masquerading: executable signature with non-executable extension",
                    severity=Severity.HIGH,
                    description=f"Extension {ext} contradicts detected signature {signature}.",
                    recommendation="Quarantine copy and perform static analysis.",
                )
            )

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=str(path),
            summary=f"Forensic evidence {path.name} ({format_bytes(st.st_size)}) SHA-256={hashes['sha256'][:16]}...",
            data={
                "case_id": case_id,
                "evidence_file": str(path),
                "size_bytes": st.st_size,
                "size_human": format_bytes(st.st_size),
                "signature": signature,
                "permissions_octal": oct(stat.S_IMODE(st.st_mode)),
                "inode": st.st_ino,
                "timestamps": timestamps,
                "hashes": hashes,
                "integrity_verified": integrity_verified,
                "read_only_preserved": True,
            },
            findings=findings,
            recommendations=[
                "Store forensic evidence hashes in write-protected custody logs.",
                "Perform deeper inspection on copies rather than original artifacts.",
            ],
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="evidence", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        path = Prompt.ask("Enter evidence file path (read-only)")
        case_id = Prompt.ask("Enter case identifier", default="CASE-001")
        baseline = Prompt.ask("Optional baseline SHA-256 (leave blank to skip)", default="")
        res = self.run(evidence_path=path, baseline_sha256=baseline, case_id=case_id)
        table = Table(title=f"Forensic Evidence — {res.data['case_id']}", border_style="green")
        table.add_column("Attribute", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("File", res.data["evidence_file"])
        table.add_row("Signature", res.data["signature"])
        table.add_row("Size", res.data["size_human"])
        table.add_row("Modified (UTC)", res.data["timestamps"]["modified_utc"])
        table.add_row("SHA-256", res.data["hashes"]["sha256"])
        table.add_row("SHA-512", res.data["hashes"]["sha512"][:64] + "...")
        console.print(table)
        return res
