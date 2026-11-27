# Plugin Architecture & Security Policy

## Security Risks of Third-Party Plugins

Third-party Python plugins execute inside the TRAX GHOST Python process with the same OS permissions as the invoking user. **Never approve or enable plugins from untrusted sources.** Always audit `plugin.json` permissions and Python source files before approving.

TRAX GHOST enforces:
- Plugins are **disabled and unapproved by default** upon discovery.
- `enable` fails unless the user has explicitly run `approve`.
- Manifest metadata and `min_app_version` compatibility are validated before registration.

## Required `plugin.json` Schema

```json
{
  "plugin_id": "my_custom_audit",
  "name": "My Custom Audit",
  "version": "1.0.0",
  "description": "Short description of defensive capability",
  "author": "Author Name",
  "min_app_version": "1.0.0",
  "entry_point": "main.py:MyCustomAuditPlugin",
  "permissions": ["read_config"]
}
```

## Entry Point Contract

Your class must subclass `ghost.modules.base.BaseModule` and implement `run(**kwargs) -> ModuleResult` and `run_interactive(console) -> ModuleResult | None`. See `plugins/example_header_audit/` for a complete working reference.
