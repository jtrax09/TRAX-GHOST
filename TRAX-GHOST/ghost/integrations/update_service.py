"""Optional update check integration."""

from __future__ import annotations

from typing import Any

import requests

from ghost.core.constants import APP_VERSION
from ghost.integrations.http_client import OfflineModeError, safe_request


def parse_semver(version: str) -> tuple[int, ...]:
    cleaned = version.strip().lstrip("vV")
    parts: list[int] = []
    for token in cleaned.split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def check_remote_release(
    manifest_url: str, offline_mode: bool = False, timeout: float = 6.0
) -> dict[str, Any]:
    if offline_mode:
        return {
            "checked": False,
            "current_version": APP_VERSION,
            "status": "offline",
            "message": "Offline mode enabled; remote release check skipped.",
        }
    try:
        resp = safe_request("GET", manifest_url, offline_mode=False, timeout=timeout)
        if resp.status_code == 404:
            return {
                "checked": False,
                "current_version": APP_VERSION,
                "status": "no_remote_manifest",
                "message": "Remote release feed not published at configured URL (local build active).",
            }
        resp.raise_for_status()
        payload = resp.json()
        latest = str(payload.get("tag_name") or payload.get("version") or APP_VERSION).lstrip("vV")
        update_available = parse_semver(latest) > parse_semver(APP_VERSION)
        return {
            "checked": True,
            "current_version": APP_VERSION,
            "latest_version": latest,
            "update_available": update_available,
            "release_url": payload.get("html_url", ""),
            "status": "update_available" if update_available else "up_to_date",
        }
    except (requests.RequestException, ValueError, OfflineModeError) as exc:
        return {
            "checked": False,
            "current_version": APP_VERSION,
            "status": "unreachable",
            "message": f"Remote check unavailable: {exc}",
        }
