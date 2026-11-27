"""Application bootstrapper wiring ConfigManager, DatabaseManager, and ModuleRegistry."""

from __future__ import annotations

from pathlib import Path

from ghost.core.config import ConfigManager
from ghost.core.registry import ModuleRegistry
from ghost.database.db import DatabaseManager
from ghost.modules.api import APISecurityModule
from ghost.modules.crypto import CryptographyLabModule
from ghost.modules.dns import DNSIntelligenceModule
from ghost.modules.files import FileToolkitModule
from ghost.modules.forensics import DigitalForensicsModule
from ghost.modules.help_mod import HelpModule
from ghost.modules.history import ScanHistoryModule
from ghost.modules.iplookup import IPLookupModule
from ghost.modules.malware import MalwareAnalysisModule
from ghost.modules.monitor import SystemMonitorModule
from ghost.modules.network import NetworkIntelligenceModule
from ghost.modules.phishing import PhishingIntelligenceModule
from ghost.modules.plugins import PluginManagerModule
from ghost.modules.ports import AuthorizedPortScannerModule
from ghost.modules.reports import ReportGeneratorModule
from ghost.modules.settings_mod import SettingsModule
from ghost.modules.subdomains import SubdomainIntelligenceModule
from ghost.modules.updates import UpdateCheckerModule
from ghost.modules.website import WebsiteSecurityModule
from ghost.modules.wifi import WiFiDiagnosticsModule
from ghost.modules.osint_mod import OSINTIntelligenceModule


class AppContext:
    def __init__(self, root_dir: Path | None = None) -> None:
        self.config = ConfigManager(root_dir=root_dir)
        self.db = DatabaseManager(self.config.db_path)
        self.registry = ModuleRegistry(self.config, self.db)
        self._register_builtin_modules()
        self._load_approved_plugins()

    def _register_builtin_modules(self) -> None:
        modules = [
            NetworkIntelligenceModule(self.config, self.db),
            SubdomainIntelligenceModule(self.config, self.db),
            IPLookupModule(self.config, self.db),
            FileToolkitModule(self.config, self.db),
            AuthorizedPortScannerModule(self.config, self.db),
            DNSIntelligenceModule(self.config, self.db),
            WebsiteSecurityModule(self.config, self.db),
            PhishingIntelligenceModule(self.config, self.db),
            MalwareAnalysisModule(self.config, self.db),
            CryptographyLabModule(self.config, self.db),
            WiFiDiagnosticsModule(self.config, self.db),
            DigitalForensicsModule(self.config, self.db),
            APISecurityModule(self.config, self.db),
            SystemMonitorModule(self.config, self.db),
            ReportGeneratorModule(self.config, self.db),
            ScanHistoryModule(self.config, self.db),
            PluginManagerModule(self.config, self.db),
            HelpModule(self.config, self.db),
            SettingsModule(self.config, self.db),
            UpdateCheckerModule(self.config, self.db),
            OSINTIntelligenceModule(self.config, self.db),
        ]
        for mod in modules:
            if isinstance(mod, PluginManagerModule):
                mod.registry_ref = self.registry
            self.registry.register(mod)

    def _load_approved_plugins(self) -> None:
        pm = self.registry.get("plugins")
        if isinstance(pm, PluginManagerModule):
            for meta in pm.discover_plugins():
                if meta.approved and meta.enabled and meta.compatible:
                    try:
                        pm.load_approved_plugin(meta.plugin_id)
                    except Exception:
                        pass
