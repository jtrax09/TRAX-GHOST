"""Module 4: File Toolkit — info, type detection, hashing, metadata & integrity."""

from __future__ import annotations

import hashlib
import hmac
import mimetypes
import os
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
from ghost.core.validators import ValidationError, validate_existing_file, validate_existing_path, validate_hex_hash
from ghost.modules.base import BaseModule
from ghost.utils.formatting import format_bytes


MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"GIF87a", "GIF Image"),
    (b"GIF89a", "GIF Image"),
    (b"%PDF-", "PDF Document"),
    (b"PK\x03\x04", "ZIP / OOXML / JAR Archive"),
    (b"\x1f\x8b\x08", "GZIP Archive"),
    (b"\x7fELF", "ELF Executable / Shared Object"),
    (b"MZ", "PE / DOS Executable"),
    (b"SQLite format 3\x00", "SQLite 3 Database"),
    (b"\xca\xfe\xba\xbe", "Mach-O / Java Class"),
    (b"Rar!\x1a\x07", "RAR Archive"),
]


def detect_file_signature(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            head = fh.read(32)
    except OSError:
        return "Unreadable"
    if not head:
        return "Empty File"
    for sig, label in MAGIC_SIGNATURES:
        if head.startswith(sig):
            return label
    # Heuristic text detection
    sample = head[:32]
    if all(b in (9, 10, 13) or 32 <= b <= 126 for b in sample):
        return "Plain Text / Script"
    return "Binary / Unknown"


def compute_file_hashes(path: Path) -> dict[str, str]:
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    h_sha512 = hashlib.sha512()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
            h_sha512.update(chunk)
    return {
        "md5": h_md5.hexdigest(),
        "sha1": h_sha1.hexdigest(),
        "sha256": h_sha256.hexdigest(),
        "sha512": h_sha512.hexdigest(),
    }


class FileToolkitModule(BaseModule):
    module_id = "files"
    menu_number = 4
    name = "FILE TOOLKIT"
    description = "File inspection, magic-byte type identification, hashing & integrity checks"

    def inspect_file(self, path: Path, expected_hash: str = "") -> dict[str, Any]:
        st = path.stat()
        max_bytes = int(self.config.get("max_file_hash_mb", 256)) * 1024 * 1024
        if st.st_size > max_bytes:
            raise ValidationError(f"File exceeds configured hash cap ({max_bytes} bytes).")

        hashes = compute_file_hashes(path)
        sig_type = detect_file_signature(path)
        mime_type, _ = mimetypes.guess_type(str(path))
        integrity_match: bool | None = None
        if expected_hash:
            clean_hash = validate_hex_hash(expected_hash)
            algo_map = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
            algo = algo_map.get(len(clean_hash))
            if algo and algo in hashes:
                integrity_match = hmac.compare_digest(hashes[algo], clean_hash)
            else:
                integrity_match = False

        return {
            "path": str(path),
            "name": path.name,
            "size_bytes": st.st_size,
            "size_human": format_bytes(st.st_size),
            "signature_type": sig_type,
            "mime_type": mime_type or "application/octet-stream",
            "permissions_octal": oct(stat.S_IMODE(st.st_mode)),
            "created_utc": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat(),
            "modified_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            "hashes": hashes,
            "integrity_match": integrity_match,
        }

    def analyze_directory(self, dir_path: Path, max_entries: int = 200) -> dict[str, Any]:
        entries: list[dict[str, Any]] = []
        total_size = 0
        for idx, item in enumerate(sorted(dir_path.iterdir())):
            if idx >= max_entries:
                break
            try:
                st = item.stat()
                total_size += st.st_size if item.is_file() else 0
                entries.append(
                    {
                        "name": item.name,
                        "kind": "dir" if item.is_dir() else "file",
                        "size_bytes": st.st_size if item.is_file() else 0,
                        "signature": detect_file_signature(item) if item.is_file() else "Directory",
                    }
                )
            except OSError:
                continue
        return {
            "directory": str(dir_path),
            "entry_count": len(entries),
            "total_file_bytes": total_size,
            "total_file_human": format_bytes(total_size),
            "entries": entries,
        }

    def run(
        self,
        path: str,
        expected_hash: str = "",
        compare_path: str = "",
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        target_path = validate_existing_path(path)
        findings: list[Finding] = []
        recommendations: list[str] = []

        if target_path.is_dir():
            data = self.analyze_directory(target_path)
            summary = f"Directory {target_path.name}: {data['entry_count']} entries ({data['total_file_human']})"
            findings.append(
                Finding(
                    title=f"Analyzed directory {target_path}",
                    severity=Severity.INFO,
                    description=summary,
                )
            )
        else:
            file_path = validate_existing_file(str(target_path))
            data = self.inspect_file(file_path, expected_hash=expected_hash)
            if compare_path:
                other_path = validate_existing_file(compare_path)
                other_hashes = compute_file_hashes(other_path)
                same = hmac.compare_digest(data["hashes"]["sha256"], other_hashes["sha256"])
                data["compared_with"] = str(other_path)
                data["files_identical"] = same
                findings.append(
                    Finding(
                        title=f"File comparison: {'MATCH' if same else 'MISMATCH'}",
                        severity=Severity.INFO if same else Severity.MEDIUM,
                        description=f"SHA-256 comparison between {file_path.name} and {other_path.name}.",
                        evidence=data["hashes"]["sha256"],
                    )
                )

            if data["integrity_match"] is False:
                findings.append(
                    Finding(
                        title="File integrity hash mismatch",
                        severity=Severity.HIGH,
                        description="Computed cryptographic hash does not match the expected baseline hash.",
                        evidence=data["hashes"]["sha256"],
                        recommendation="Treat file as tampered or corrupted; restore from trusted source.",
                    )
                )
            elif data["integrity_match"] is True:
                findings.append(
                    Finding(
                        title="File integrity hash verified",
                        severity=Severity.INFO,
                        description="Computed hash matches the expected value.",
                        evidence=data["hashes"]["sha256"],
                    )
                )

            # Extension vs magic mismatch check
            ext = file_path.suffix.lower()
            sig = data["signature_type"]
            if ext in {".txt", ".jpg", ".png", ".pdf"} and "Executable" in sig:
                findings.append(
                    Finding(
                        title="File extension mismatches executable magic signature",
                        severity=Severity.HIGH,
                        description=f"File has extension {ext} but magic signature indicates {sig}.",
                        recommendation="Do not open or execute; inspect with Malware Analysis module.",
                    )
                )

            summary = f"{file_path.name} ({data['size_human']}, {sig}) SHA-256: {data['hashes']['sha256'][:16]}..."

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=str(target_path),
            summary=summary,
            data=data,
            findings=findings,
            recommendations=recommendations,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="file", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        p = Prompt.ask("Enter file or directory path")
        exp = Prompt.ask("Optional expected hash for verification (leave blank to skip)", default="")
        cmp_p = Prompt.ask("Optional second file path to compare (leave blank to skip)", default="")
        res = self.run(path=p, expected_hash=exp, compare_path=cmp_p)
        table = Table(title="File Toolkit Result", border_style="green")
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="white")
        for k in ("name", "size_human", "signature_type", "mime_type", "permissions_octal", "modified_utc"):
            if k in res.data:
                table.add_row(k, str(res.data[k]))
        if "hashes" in res.data:
            table.add_row("SHA-256", res.data["hashes"]["sha256"])
            table.add_row("SHA-512", res.data["hashes"]["sha512"][:64] + "...")
        if "entries" in res.data:
            table.add_row("Directory Entries", str(res.data["entry_count"]))
            table.add_row("Total Size", res.data["total_file_human"])
        console.print(table)
        return res
