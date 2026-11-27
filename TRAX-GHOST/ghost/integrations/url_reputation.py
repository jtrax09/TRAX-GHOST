"""Optional URL reputation integration (URLhaus public lookup API)."""

from __future__ import annotations

from typing import Any

import requests

from ghost.integrations.http_client import OfflineModeError, safe_request


def check_url_reputation(
    url: str, offline_mode: bool = False, timeout: float = 6.0
) -> dict[str, Any]:
    if offline_mode:
        return {
            "available": False,
            "source": "offline",
            "status": "skipped",
            "reason": "Offline mode enabled.",
        }
    try:
        resp = safe_request(
            "POST",
            "https://urlhaus-api.abuse.ch/v1/url/",
            offline_mode=False,
            timeout=timeout,
            data={"url": url},
        )
        if resp.status_code >= 400:
            return {
                "available": False,
                "source": "external:urlhaus.abuse.ch",
                "status": "unavailable",
                "reason": f"HTTP {resp.status_code}",
            }
        payload = resp.json()
        return {
            "available": True,
            "source": "external:urlhaus.abuse.ch (externally sourced)",
            "query_status": payload.get("query_status", "unknown"),
            "threat": payload.get("threat", ""),
            "url_status": payload.get("url_status", ""),
            "tags": payload.get("tags") or [],
        }
    except (requests.RequestException, ValueError, OfflineModeError) as exc:
        return {
            "available": False,
            "source": "external:urlhaus.abuse.ch",
            "status": "error",
            "reason": str(exc),
        }
