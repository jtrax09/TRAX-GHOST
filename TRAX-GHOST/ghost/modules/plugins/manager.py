"""Module 17: Plugin Manager — discover, validate, approve & register third-party plugins."""

from __future__ import annotations

import importlib.util
import json
import time
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from ghost.core.constants import APP_VERSION
from ghost.core.logger import record_event
from ghost.core.models import ModuleResult, PluginMetadata
from ghost.core.validators import ValidationError
from ghost.integrations.update_service import parse_semver
from ghost.modules.base import BaseModule


REQUIRED_PLUGIN_FIELDS = {
    "plugin_id",
    "name",
    "version",
    "description",
    "author",
    "min_app_version",
    "entry_point",
    "permissions",
}


class PluginManagerModule(BaseModule):
    module_id = "plugins"
    menu_number = 17
    name = "PLUGIN MANAGER"
    description = "Discover, validate metadata, approve & manage third-party plugins"
    registry_ref: Any = None  # Set during bootstrap to allow dynamic module registration

    def validate_manifest(self, manifest_path: Path) -> PluginMetadata:
        errors: list[str] = []
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return PluginMetadata(
                plugin_id=manifest_path.parent.name,
                name="Invalid Plugin",
                version="0.0.0",
                description="Failed to parse plugin.json",
                author="Unknown",
                min_app_version="1.0.0",
                entry_point="",
                path=str(manifest_path.parent),
                compatible=False,
                validation_errors=[str(exc)],
            )

        missing = [k for k in REQUIRED_PLUGIN_FIELDS if k not in raw]
        if missing:
            errors.append(f"Missing required manifest fields: {', '.join(sorted(missing))}")

        min_ver = str(raw.get("min_app_version", "1.0.0"))
        compatible = parse_semver(APP_VERSION) >= parse_semver(min_ver)
        if not compatible:
            errors.append(f"Requires TRAX GHOST >= {min_ver} (current {APP_VERSION})")

        entry_point = str(raw.get("entry_point", ""))
        if ":" not in entry_point:
            errors.append("entry_point must follow 'module_file.py:ClassName' format")
        else:
            file_part = entry_point.split(":", 1)[0]
            if not (manifest_path.parent / file_part).is_file():
                errors.append(f"Entry point file not found: {file_part}")

        perms = raw.get("permissions", [])
        if not isinstance(perms, list):
            errors.append("permissions must be a list of strings")
            perms = []

        db_rec = self.db.get_plugin(str(raw.get("plugin_id", "")))
        approved = bool(db_rec["approved"]) if db_rec else False
        enabled = bool(db_rec["enabled"]) if db_rec else False

        return PluginMetadata(
            plugin_id=str(raw.get("plugin_id", manifest_path.parent.name)),
            name=str(raw.get("name", "Unnamed")),
            version=str(raw.get("version", "0.0.0")),
            description=str(raw.get("description", "")),
            author=str(raw.get("author", "Unknown")),
            min_app_version=min_ver,
            entry_point=entry_point,
            permissions=[str(p) for p in perms],
            approved=approved,
            enabled=enabled,
            path=str(manifest_path.parent),
            compatible=compatible and len(errors) == 0,
            validation_errors=errors,
        )

    def discover_plugins(self) -> list[PluginMetadata]:
        plugins_dir = self.config.plugins_dir
        discovered: list[PluginMetadata] = []
        if not plugins_dir.exists():
            return discovered
        for sub in sorted(plugins_dir.iterdir()):
            if not sub.is_dir():
                continue
            manifest = sub / "plugin.json"
            if not manifest.exists():
                continue
            meta = self.validate_manifest(manifest)
            if not meta.validation_errors:
                self.db.upsert_plugin(meta.to_dict())
            discovered.append(meta)
        return discovered

    def load_approved_plugin(self, plugin_id: str) -> str:
        meta = next((p for p in self.discover_plugins() if p.plugin_id == plugin_id), None)
        if not meta:
            raise ValidationError(f"Plugin {plugin_id!r} not found.")
        if not meta.compatible or meta.validation_errors:
            raise ValidationError(f"Plugin {plugin_id!r} failed validation: {meta.validation_errors}")
        if not meta.approved or not meta.enabled:
            raise ValidationError("Plugin must be explicitly approved and enabled before loading.")

        file_part, cls_name = meta.entry_point.split(":", 1)
        entry_file = Path(meta.path) / file_part
        spec = importlib.util.spec_from_file_location(f"trax_plugin_{plugin_id}", str(entry_file))
        if spec is None or spec.loader is None:
            raise ValidationError(f"Unable to load plugin spec from {entry_file}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls = getattr(mod, cls_name, None)
        if cls is None or not issubclass(cls, BaseModule):
            raise ValidationError(f"Plugin class {cls_name!r} must subclass BaseModule")
        instance = cls(self.config, self.db)
        if self.registry_ref is not None:
            self.registry_ref.register(instance)
        return instance.module_id

    def run(
        self,
        action: str = "list",
        plugin_id: str = "",
        approve: bool = False,
        save: bool = False,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        plugins = self.discover_plugins()

        if action == "list":
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=str(self.config.plugins_dir),
                summary=f"Discovered {len(plugins)} plugin(s)",
                data={"plugins": [p.to_dict() for p in plugins]},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "approve":
            if not plugin_id:
                raise ValidationError("plugin_id is required.")
            if not approve:
                raise ValidationError("Explicit approval confirmation (approve=True) is required.")
            ok = self.db.set_plugin_state(plugin_id, approved=True)
            if not ok:
                raise ValidationError(f"Plugin {plugin_id!r} not found.")
            record_event(self.db, "WARNING", self.module_id, f"Approved third-party plugin {plugin_id}")
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=plugin_id,
                summary=f"Approved plugin '{plugin_id}'",
                data={"plugin_id": plugin_id, "approved": True},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "enable":
            if not plugin_id:
                raise ValidationError("plugin_id is required.")
            self.db.set_plugin_state(plugin_id, enabled=True)
            loaded_id = self.load_approved_plugin(plugin_id)
            record_event(self.db, "INFO", self.module_id, f"Enabled & registered plugin {plugin_id}")
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=plugin_id,
                summary=f"Enabled and registered plugin '{plugin_id}' (module_id={loaded_id})",
                data={"plugin_id": plugin_id, "enabled": True, "registered_module_id": loaded_id},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if action == "disable":
            if not plugin_id:
                raise ValidationError("plugin_id is required.")
            self.db.set_plugin_state(plugin_id, enabled=False)
            if self.registry_ref is not None:
                self.registry_ref.unregister(plugin_id)
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.name,
                target=plugin_id,
                summary=f"Disabled plugin '{plugin_id}'",
                data={"plugin_id": plugin_id, "enabled": False},
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        raise ValidationError(f"Unsupported plugin action: {action}")

    def run_interactive(self, console: Console) -> ModuleResult | None:
        console.print(
            Panel(
                "[yellow]SECURITY WARNING:[/yellow] Third-party Python plugins execute with full local "
                "user privileges. Review source code and declared permissions before approving.",
                title="Plugin Security Notice",
                border_style="yellow",
            )
        )
        res = self.run(action="list")
        tbl = Table(title="Discovered Plugins", border_style="green")
        tbl.add_column("ID", style="cyan")
        tbl.add_column("Version", style="white")
        tbl.add_column("Author", style="magenta")
        tbl.add_column("Permissions", style="yellow")
        tbl.add_column("Approved/Enabled", style="green")
        for p in res.data["plugins"]:
            tbl.add_row(
                p["plugin_id"],
                p["version"],
                p["author"],
                ", ".join(p["permissions"]) or "none",
                f"{p['approved']}/{p['enabled']}",
            )
        console.print(tbl)
        action = Prompt.ask("Action", choices=["done", "approve", "enable", "disable"], default="done")
        if action == "done":
            return res
        pid = Prompt.ask("Enter plugin_id")
        if action == "approve":
            if Confirm.ask(f"Have you audited {pid!r} and approve its execution?", default=False):
                return self.run(action="approve", plugin_id=pid, approve=True)
            return None
        return self.run(action=action, plugin_id=pid)
