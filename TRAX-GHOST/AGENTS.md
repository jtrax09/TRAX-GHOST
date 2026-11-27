# AGENTS.md — Engineering Guidelines for TRAX GHOST

## Scope & Ethics
- TRAX GHOST is strictly a **defensive, authorized-use** cybersecurity framework.
- Do not add exploit payloads, credential harvesters, evasion techniques, or automated binary execution.
- Preserve evidence files strictly read-only in forensics and static malware analysis modules.

## Code Standards
- Python 3.10+ with full type hints.
- Every module subclasses `ghost.modules.base.BaseModule` and implements both `run()` and `run_interactive()`.
- All user inputs must pass validation in `ghost/core/validators.py` before network or filesystem operations.
- External network requests must route through `ghost/integrations/http_client.py`, honor `offline_mode`, enforce timeouts, and label externally sourced findings clearly.
- SQLite changes must be added as numbered migrations in `ghost/database/migrations.py`.

## Verification
Run the full automated test suite:
```bash
pytest -v
```
