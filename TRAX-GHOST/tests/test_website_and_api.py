"""Tests for Website Security, API Security, and offline mode blocking."""

from __future__ import annotations

import pytest

from ghost.core.bootstrap import AppContext
from ghost.integrations.http_client import OfflineModeError


def test_website_security_against_mock_server(
    isolated_ctx: AppContext, mock_http_server: str
) -> None:
    mod = isolated_ctx.registry.get("website")
    res = mod.run(url=f"{mock_http_server}/redirect")
    assert res.data["status_code"] == 200
    assert len(res.data["redirects"]) == 1
    assert "Content-Security-Policy" in res.data["security_headers_present"]
    assert "Referrer-Policy" in res.data["security_headers_missing"]


def test_api_security_detects_cors_and_error_leak(
    isolated_ctx: AppContext, mock_http_server: str
) -> None:
    mod = isolated_ctx.registry.get("api")
    res = mod.run(url=f"{mock_http_server}/api/leaky")
    assert res.data["status_code"] == 500
    titles = [f.title for f in res.findings]
    assert any("Permissive CORS wildcard" in t for t in titles)
    assert any("Verbose stack trace" in t for t in titles)


def test_offline_mode_blocks_external_http_checks(isolated_ctx: AppContext) -> None:
    isolated_ctx.config.set("offline_mode", True, persist=False)
    with pytest.raises(OfflineModeError):
        isolated_ctx.registry.get("website").run(url="https://example.com")
    with pytest.raises(OfflineModeError):
        isolated_ctx.registry.get("api").run(url="https://api.example.com/v1")
