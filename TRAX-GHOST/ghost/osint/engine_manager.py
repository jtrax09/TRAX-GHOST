"""Engine Manager: registers, probes, validates, and tests all 33 real OSINT adapters."""

from __future__ import annotations

from typing import Any

from ghost.core.config import ConfigManager
from ghost.osint.db.repository import OSINTRepository
from ghost.osint.engines.base import BaseOSINTEngine
from ghost.osint.engines.domain import (
    AmassEngine,
    CrtShEngine,
    DNSxEngine,
    ICANNLookupEngine,
    SubfinderEngine,
    TheHarvesterEngine,
    WhoisEngine,
)
from ghost.osint.engines.email_intel import (
    EpieosEngine,
    GHuntEngine,
    HIBPEngine,
    HoleheEngine,
)
from ghost.osint.engines.image_forensics import (
    ArchiveWebEngine,
    ExifToolEngine,
    GoogleLensEngine,
    InVIDWeVerifyEngine,
    TinEyeEngine,
)
from ghost.osint.engines.ip_network import (
    CensysEngine,
    DNSVizEngine,
    GreyNoiseEngine,
    IPinfoEngine,
    RIPEstatEngine,
    ShodanEngine,
)
from ghost.osint.engines.link_analysis import GephiEngine, MaltegoEngine
from ghost.osint.engines.username import (
    BlackbirdEngine,
    MaigretEngine,
    SherlockEngine,
    SocialAnalyzerEngine,
    WhatsMyNameEngine,
)
from ghost.osint.engines.web_url import (
    DNSDumpsterEngine,
    SecurityTrailsEngine,
    URLhausEngine,
    UrlscanEngine,
    VirusTotalEngine,
    WaybackMachineEngine,
)
from ghost.osint.models import EngineAvailability


CATEGORY_COMPATIBILITY: dict[str, list[str]] = {
    "username": ["sherlock", "maigret", "whatsmyname", "blackbird", "social_analyzer"],
    "domain": ["theharvester", "amass", "subfinder", "dnsx", "crtsh", "icann_lookup", "whois"],
    "email": ["hibp", "holehe", "epieos", "ghunt"],
    "website": ["virustotal", "urlscan", "wayback", "dnsdumpster", "securitytrails", "urlhaus"],
    "url": ["virustotal", "urlscan", "wayback", "urlhaus"],
    "image": ["exiftool", "google_lens", "tineye"],
    "evidence": ["invid_weverify", "archiveweb", "exiftool"],
    "ip": ["shodan", "censys", "greynoise", "ripestat", "ipinfo"],
    "dns": ["dnsx", "dnsviz", "crtsh"],
    "network": ["ripestat", "shodan", "ipinfo", "greynoise"],
    "link": ["gephi", "maltego"],
}


class EngineManager:
    """Central lifecycle and availability manager for all third-party OSINT engines."""

    def __init__(self, config: ConfigManager, repo: OSINTRepository) -> None:
        self.config = config
        self.repo = repo
        self._engines: dict[str, BaseOSINTEngine] = {}
        self._register_all()

    def _register_all(self) -> None:
        classes: list[type[BaseOSINTEngine]] = [
            # Username
            SherlockEngine,
            MaigretEngine,
            WhatsMyNameEngine,
            BlackbirdEngine,
            SocialAnalyzerEngine,
            # Domain
            TheHarvesterEngine,
            AmassEngine,
            SubfinderEngine,
            DNSxEngine,
            CrtShEngine,
            ICANNLookupEngine,
            WhoisEngine,
            # Email
            HIBPEngine,
            HoleheEngine,
            EpieosEngine,
            GHuntEngine,
            # Website & URL
            VirusTotalEngine,
            UrlscanEngine,
            WaybackMachineEngine,
            DNSDumpsterEngine,
            SecurityTrailsEngine,
            URLhausEngine,
            # Image & Digital Evidence
            ExifToolEngine,
            GoogleLensEngine,
            TinEyeEngine,
            InVIDWeVerifyEngine,
            ArchiveWebEngine,
            # IP & Network
            ShodanEngine,
            CensysEngine,
            GreyNoiseEngine,
            RIPEstatEngine,
            IPinfoEngine,
            DNSVizEngine,
            # Link Analysis
            GephiEngine,
            MaltegoEngine,
        ]
        for cls in classes:
            inst = cls(self.config, self.repo)
            self._engines[inst.engine_id] = inst

    def get(self, engine_id: str) -> BaseOSINTEngine | None:
        return self._engines.get(engine_id)

    def all_engines(self) -> list[BaseOSINTEngine]:
        return list(self._engines.values())

    def check_all(self, sync_db: bool = True) -> list[EngineAvailability]:
        results = [eng.check_availability() for eng in self._engines.values()]
        if sync_db:
            self.repo.sync_engines(results)
        return results

    def compatible_engines(self, category: str) -> list[BaseOSINTEngine]:
        cat = category.lower().strip()
        ids = CATEGORY_COMPATIBILITY.get(cat, [])
        if not ids:
            return [e for e in self._engines.values() if e.category == cat]
        return [self._engines[eid] for eid in ids if eid in self._engines]

    def test_engine(self, engine_id: str) -> dict[str, Any]:
        eng = self.get(engine_id)
        if eng is None:
            raise ValueError(f"Unknown OSINT engine: {engine_id!r}")
        return eng.test_execution()
