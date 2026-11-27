"""Optional IP geolocation & public IP lookup integration."""

from __future__ import annotations

from typing import Any

import requests

from ghost.integrations.http_client import OfflineModeError, safe_request


def fetch_public_ip(offline_mode: bool = False, timeout: float = 6.0) -> dict[str, Any]:
    if offline_mode:
        return {"available": False, "source": "offline", "error": "Offline mode enabled."}
    try:
        resp = safe_request("GET", "https://api.ipify.org?format=json", offline_mode=False, timeout=timeout)
        resp.raise_for_status()
        payload = resp.json()
        return {
            "available": True,
            "ip": payload.get("ip", ""),
            "source": "external:api.ipify.org (approximate/externally sourced)",
        }
    except (requests.RequestException, ValueError, OfflineModeError) as exc:
        return {"available": False, "source": "external:api.ipify.org", "error": str(exc)}


def fetch_ip_geolocation(
    ip_address: str, offline_mode: bool = False, timeout: float = 6.0
) -> dict[str, Any]:
    if offline_mode:
        return {"available": False, "source": "offline", "error": "Offline mode enabled."}
    try:
        resp = safe_request(
            "GET",
            f"https://ipwho.is/{ip_address}",
            offline_mode=False,
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        if not data.get("success", True):
            return {
                "available": False,
                "source": "external:ipwho.is",
                "error": str(data.get("message", "Lookup failed")),
            }
        conn = data.get("connection") or {}
        return {
            "available": True,
            "country": data.get("country", "Unknown"),
            "region": data.get("region", "Unknown"),
            "city": data.get("city", "Unknown"),
            "isp": conn.get("isp", "Unknown"),
            "org": conn.get("org", "Unknown"),
            "asn": conn.get("asn", "Unknown"),
            "timezone": (data.get("timezone") or {}).get("id", "Unknown"),
            "source": "external:ipwho.is (approximate/externally sourced)",
        }
    except (requests.RequestException, ValueError, OfflineModeError) as exc:
        return {"available": False, "source": "external:ipwho.is", "error": str(exc)}
