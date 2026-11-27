# TRAX GHOST Architecture

## Layers

1. **Core (`ghost/core/`)**
   - `constants.py`: Brand identity, menu table (`[1]–[20]`, `[0]`).
   - `config.py`: JSON + environment override configuration (`ConfigManager`).
   - `models.py`: Typed `Finding`, `Severity`, `ModuleResult`, `PluginMetadata`.
   - `validators.py`: Input sanitization for IPs, CIDRs, domains, URLs, port ranges, file paths, and hashes.
   - `registry.py` & `bootstrap.py`: Central `ModuleRegistry` wiring all 20 built-in modules and approved plugins.

2. **Database (`ghost/database/`)**
   - SQLite persistence with versioned migrations (`schema_migrations`), foreign keys, atomic hot backup (`sqlite3.Connection.backup`), integrity-verified restore, and 8 domain tables: `scan_history`, `scan_results`, `targets`, `settings`, `activity_logs`, `plugins`, `reports`, `integrations`.

3. **Integrations (`ghost/integrations/`)**
   - Optional external enrichment (`ipwho.is`, `api.ipify.org`, `urlhaus-api.abuse.ch`, release manifest) gated behind `offline_mode` and explicit timeouts.

4. **Modules (`ghost/modules/`)**
   - 20 self-contained modules sharing `BaseModule.run()` and `BaseModule.run_interactive()`.

5. **CLI & Rich UI (`ghost/cli/`)**
   - Responsive `Layout` switching between two-column desktop view and vertical Termux stack, paired with an `argparse` direct CLI command engine.
