"""Tests for Network, Subdomains, IP Lookup, Ports, DNS, Wi-Fi, and Monitor."""

from __future__ import annotations

import socket
import threading
from types import SimpleNamespace

import pytest

from ghost.core.bootstrap import AppContext
from ghost.core.validators import ValidationError


def test_network_and_wifi_and_monitor(isolated_ctx: AppContext) -> None:
    isolated_ctx.config.set("offline_mode", True, persist=False)

    net_res = isolated_ctx.registry.get("network").run(action="info")
    assert len(net_res.data["interfaces"]) >= 1

    wifi_res = isolated_ctx.registry.get("wifi").run()
    assert "interfaces" in wifi_res.data

    mon_res = isolated_ctx.registry.get("monitor").run()
    assert mon_res.data["cpu_cores"] >= 1
    assert mon_res.data["memory_total"] > 0


def test_ip_lookup_private_and_offline_public(isolated_ctx: AppContext) -> None:
    isolated_ctx.config.set("offline_mode", True, persist=False)
    ip_mod = isolated_ctx.registry.get("iplookup")

    priv = ip_mod.run(ip="192.168.10.5")
    assert priv.data["classification"] == "private (RFC1918/RFC4193)"

    pub = ip_mod.run(ip="8.8.8.8")
    assert pub.data["classification"] == "public"
    assert any("Offline mode" in w for w in pub.warnings)


def test_authorized_port_scanner_against_local_listener(isolated_ctx: AppContext) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    open_port = srv.getsockname()[1]

    # Reserve a closed port by binding and immediately closing
    tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp.bind(("127.0.0.1", 0))
    closed_port = tmp.getsockname()[1]
    tmp.close()

    try:
        mod = isolated_ctx.registry.get("ports")
        res = mod.run(target="127.0.0.1", ports=f"{open_port},{closed_port}", rate_limit_ms=0)
        states = {r["port"]: r["state"] for r in res.data["results"]}
        assert states[open_port] == "open"
        assert states[closed_port] == "closed"
    finally:
        srv.close()

    with pytest.raises(ValidationError):
        isolated_ctx.registry.get("ports").run(target="127.0.0.1", ports="1-5000")


def test_dns_lookup_and_subdomains_with_mocked_resolver(
    isolated_ctx: AppContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Ans:
        def __init__(self, text: str) -> None:
            self._t = text

        def to_text(self) -> str:
            return self._t

    import dns.resolver

    class _FakeResolver:
        def __init__(self) -> None:
            self.timeout = 2.0
            self.lifetime = 2.0
            self.nameservers = []

        def resolve(self, qname: str, rtype: str):
            mapping = {
                ("example.com", "A"): [_Ans("93.184.216.34")],
                ("example.com", "MX"): [_Ans("10 mail.example.com.")],
                ("example.com", "NS"): [_Ans("ns1.example.com."), _Ans("ns2.example.com.")],
                ("example.com", "TXT"): [_Ans('"v=spf1 -all"')],
                ("_dmarc.example.com", "TXT"): [_Ans('"v=DMARC1; p=reject;"')],
                ("www.example.com", "A"): [_Ans("93.184.216.34")],
                ("api.example.com", "A"): [_Ans("93.184.216.35")],
            }
            if (qname, rtype) in mapping:
                return mapping[(qname, rtype)]
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.resolver, "Resolver", _FakeResolver)

    dns_mod = isolated_ctx.registry.get("dns")
    res = dns_mod.run(domain="example.com")
    assert res.data["records"]["A"] == ["93.184.216.34"]
    assert res.data["records"]["DMARC"] == ['"v=DMARC1; p=reject;"']

    sub_mod = isolated_ctx.registry.get("subdomains")
    sub_res = sub_mod.run(domain="example.com", wordlist=["www", "api", "nonexistent"], rate_limit_ms=0)
    found = {item["subdomain"] for item in sub_res.data["verified_subdomains"]}
    assert "www.example.com" in found
    assert "api.example.com" in found
