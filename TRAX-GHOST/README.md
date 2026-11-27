# TRAX GHOST v1.0.0

**Developer:** TRAX TECHNOLOGIES  
**Mission:** ADVANCED CYBERSECURITY FRAMEWORK  
**Interface:** Python 3 Terminal CLI (Rich)  
**Database:** SQLite (`data/trax_ghost.db`)  
**Supported Platforms:** Windows 11, Linux, Android Termux

---

## Overview

TRAX GHOST is a modular, offline-first defensive cybersecurity CLI framework. It operates seamlessly in both an adaptive Rich interactive terminal dashboard and direct CLI subcommand mode, backed by a versioned SQLite persistence layer.

## Operating Modes

### Interactive Mode
```bash
python main.py
```
On wide terminals (`>= 96` columns), TRAX GHOST renders a two-column dashboard with numbered modules `[1]–[21]` on the left and live assessment results on the right. On narrow Termux screens, it automatically switches to a stacked vertical layout.

### Direct CLI Mode
```bash
trax-ghost system info
trax-ghost network info
trax-ghost dns lookup example.com
trax-ghost website check https://example.com
trax-ghost crypto hash path/to/file.txt
trax-ghost phishing analyze https://suspicious.example
trax-ghost malware analyze path/to/file.bin
trax-ghost osint dashboard
trax-ghost osint engines
trax-ghost osint run domain example.org --engines crtsh,icann_lookup
trax-ghost osint history
trax-ghost osint report --format html
trax-ghost osint serve --host 127.0.0.1 --port 8000
trax-ghost history list
trax-ghost reports list
trax-ghost plugins list
trax-ghost monitor
```
Add `--offline` to force strict offline mode or `--json` for machine-readable output.

## Documentation

- [Installation & Uninstallation Guide](docs/INSTALL.md)
- [Architecture Overview](docs/ARCHITECTURE.md)
- [Module Reference](docs/MODULES.md)
- [Plugin Developer & Security Guide](docs/PLUGINS.md)
- [Third-Party OSINT Notices & Licenses](THIRD_PARTY_NOTICES.md)

