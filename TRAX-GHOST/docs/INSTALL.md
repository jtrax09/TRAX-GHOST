# Installation, Launch & Uninstallation Guide

## 1. Windows 11 (PowerShell)

```powershell
# Navigate to project directory
cd TRAX-GHOST

# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Upgrade pip and install dependencies + CLI entry point
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

# Launch Interactive UI or Direct CLI
python main.py
trax-ghost system info
trax-ghost osint dashboard
trax-ghost osint engines

# Start OSINT FastAPI Backend (from TRAX-GHOST\)
python -m uvicorn ghost.osint.api.app:app --host 127.0.0.1 --port 8000

# Or start Unified Web Dashboard + FastAPI Bridge (from parent project root)
cd ..
npm install
npm run dev
```

### Optional Third-Party OSINT CLI Tools (PowerShell / Linux)

Install official PyPI OSINT engines with `requirements-osint.txt` (any omitted external tools cleanly report `missing_dependency`):

```powershell
pip install -r requirements-osint.txt
# Go tools (if Go SDK >= 1.21 is installed):
# go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
# go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
# go install -v github.com/owasp-amass/amass/v4/...@master
```

## 2. Linux (Debian / Ubuntu / Kali / Arch)

```bash
cd TRAX-GHOST

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies and editable package
pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

# Launch
python3 main.py
trax-ghost monitor
```

## 3. Android Termux

```bash
# Update packages and install Python + build dependencies for cryptography/psutil
pkg update && pkg upgrade -y
pkg install -y python python-cryptography rust clang libffi openssl git

cd TRAX-GHOST
python -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

# Optional: Install Termux:API app & package for Wi-Fi diagnostics
pkg install -y termux-api

# Launch (auto-adapts to narrow Termux screen width)
python main.py
trax-ghost system info
```

## 4. Clean Uninstallation

```bash
# Uninstall the CLI entry point
pip uninstall -y trax-ghost

# Deactivate and remove virtual environment
deactivate
rm -rf .venv   # On PowerShell: Remove-Item -Recurse -Force .venv

# Optionally remove local SQLite database and generated reports
rm -rf data/trax_ghost.db data/backups reports/
```
