"""Base contract and safe execution helpers for all OSINT third-party adapters."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

import requests

from ghost.core.config import ConfigManager
from ghost.core.constants import APP_NAME, APP_VERSION
from ghost.osint.models import (
    ConfidenceLevel,
    EngineAvailability,
    EngineExecutionResult,
    EngineStatus,
    NormalizedFinding,
    VerificationStatus,
)

if TYPE_CHECKING:
    from ghost.osint.db.repository import OSINTRepository


class BaseOSINTEngine(ABC):
    """Abstract adapter for genuine third-party OSINT tools and APIs."""

    engine_id: str = ""
    name: str = ""
    category: str = ""  # username, domain, email, website, url, image, evidence, ip, dns, network, link
    license_name: str = "Unknown"
    official_repo: str = ""
    install_instructions: str = ""
    binary_names: tuple[str, ...] = ()
    python_packages: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("--version",)
    requires_api_key: bool = False
    api_key_providers: tuple[str, ...] = ()
    api_key_env_vars: tuple[str, ...] = ()
    builtin_online_api: bool = False
    builtin_local: bool = False

    def __init__(self, config: ConfigManager, repo: OSINTRepository) -> None:
        self.config = config
        self.repo = repo

    def _find_binary(self) -> str | None:
        for b in self.binary_names:
            found = shutil.which(b)
            if found:
                return found
        return None

    def _find_python_package(self) -> str | None:
        for pkg in self.python_packages:
            if importlib.util.find_spec(pkg) is not None:
                return pkg
        return None

    def _probe_version(self, binary_path: str) -> str:
        try:
            proc = subprocess.run(
                [binary_path, *self.version_args],
                capture_output=True,
                text=True,
                timeout=4,
            )
            out = (proc.stdout or proc.stderr or "").strip().splitlines()
            return out[0][:100] if out else "installed"
        except Exception:
            return "installed"

    def check_availability(self) -> EngineAvailability:
        binary_path = self._find_binary()
        py_pkg = self._find_python_package()
        is_pure_api_adapter = bool(
            self.requires_api_key and not self.binary_names and not self.python_packages
        )
        installed = bool(
            binary_path
            or py_pkg
            or self.builtin_online_api
            or self.builtin_local
            or is_pure_api_adapter
        )

        missing_deps: list[str] = []
        if not installed:
            if self.binary_names:
                missing_deps.append(f"CLI binary ({' or '.join(self.binary_names)})")
            if self.python_packages:
                missing_deps.append(f"Python package ({' or '.join(self.python_packages)})")

        api_configured = True
        if self.requires_api_key:
            api_configured = all(
                bool(self.repo.resolve_api_key(p)) for p in self.api_key_providers
            )

        version = ""
        exe_or_pkg = ""
        if binary_path:
            exe_or_pkg = binary_path
            version = self._probe_version(binary_path)
        elif py_pkg:
            exe_or_pkg = f"python:{py_pkg}"
            version = "python-module"
        elif self.builtin_online_api or is_pure_api_adapter:
            exe_or_pkg = "official-http-api"
            version = "built-in"
        elif self.builtin_local:
            exe_or_pkg = "local-engine"
            version = "built-in"

        if not installed:
            status = EngineStatus.MISSING_DEPENDENCY
        elif self.requires_api_key and not api_configured:
            status = EngineStatus.API_KEY_REQUIRED
        else:
            status = EngineStatus.READY

        return EngineAvailability(
            engine_id=self.engine_id,
            name=self.name,
            category=self.category,
            status=status,
            installed=installed,
            version=version,
            executable_or_package=exe_or_pkg,
            requires_api_key=self.requires_api_key,
            api_key_configured=api_configured,
            api_key_env_vars=list(self.api_key_env_vars),
            missing_dependencies=missing_deps,
            install_instructions=self.install_instructions,
            license_name=self.license_name,
            official_repo=self.official_repo,
        )

    def run_subprocess(self, cmd: list[str], timeout: float = 45.0) -> tuple[int, str, str]:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""

    def http_request(
        self,
        method: str,
        url: str,
        *,
        timeout: float = 10.0,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> requests.Response:
        if self.config.offline_mode:
            raise RuntimeError("Offline mode is enabled; external OSINT HTTP requests are blocked.")
        req_headers = {
            "User-Agent": f"{APP_NAME.replace(' ', '-')}/{APP_VERSION} (Authorized Defensive OSINT)"
        }
        if headers:
            req_headers.update(headers)
        return requests.request(
            method=method.upper(),
            url=url,
            timeout=timeout,
            headers=req_headers,
            params=params,
            data=data,
            json=json_body,
        )

    def _unavailable_result(
        self, target: str, av: EngineAvailability, t0: float
    ) -> EngineExecutionResult:
        msg = (
            f"{self.name} is not ready ({av.status.value}). "
            + (f"Missing: {', '.join(av.missing_dependencies)}. " if av.missing_dependencies else "")
            + (f"Install: {av.install_instructions}" if av.install_instructions else "")
        ).strip()
        finding = NormalizedFinding(
            investigation_id=None,
            engine_name=self.name,
            finding_category=self.category,
            finding_title=f"{self.name} unavailable ({av.status.value})",
            verification_status=VerificationStatus.SCAN_ERROR,
            confidence_level=ConfidenceLevel.NONE,
            confidence_score=0.0,
            error_or_limitation=msg,
            summary=msg,
        )
        return EngineExecutionResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            category=self.category,
            target=target,
            status=av.status.value,
            findings=[finding],
            warnings=[msg],
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    @abstractmethod
    def execute(
        self,
        target: str,
        *,
        timeout: float = 30.0,
        options: dict[str, Any] | None = None,
    ) -> EngineExecutionResult:
        """Execute engine against validated target and return normalized findings."""

    def test_execution(self) -> dict[str, Any]:
        """Non-destructive diagnostic verifying availability and adapter readiness."""
        av = self.check_availability()
        is_ready = av.status == EngineStatus.READY
        details = (
            f"Ready ({av.version or 'built-in'})"
            if is_ready
            else (
                f"{av.status.value}: "
                + (f"missing {', '.join(av.missing_dependencies)}; " if av.missing_dependencies else "")
                + av.install_instructions
            )
        )
        return {
            "engine_id": self.engine_id,
            "name": self.name,
            "status": av.status.value,
            "installed": av.installed,
            "version": av.version,
            "api_key_configured": av.api_key_configured,
            "ok": is_ready,
            "available": is_ready,
            "details": details,
            "install_instructions": av.install_instructions,
        }
