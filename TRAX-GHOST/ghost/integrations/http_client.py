"""Safe HTTP client wrapper enforcing timeouts, offline mode, and User-Agent."""

from __future__ import annotations

from typing import Any

import requests

from ghost.core.constants import APP_NAME, APP_VERSION


class OfflineModeError(RuntimeError):
    """Raised when an online integration is requested while offline_mode is enabled."""


def safe_request(
    method: str,
    url: str,
    *,
    offline_mode: bool = False,
    timeout: float = 8.0,
    allow_redirects: bool = True,
    headers: dict[str, str] | None = None,
    data: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
) -> requests.Response:
    if offline_mode:
        raise OfflineModeError("Offline mode is enabled; external network request skipped.")

    req_headers = {
        "User-Agent": f"{APP_NAME.replace(' ', '-')}/{APP_VERSION} (Defensive Security Assessment)"
    }
    if headers:
        req_headers.update(headers)

    return requests.request(
        method=method.upper(),
        url=url,
        timeout=timeout,
        allow_redirects=allow_redirects,
        headers=req_headers,
        data=data,
        json=json_body,
    )
