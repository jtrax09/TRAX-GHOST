"""Core constants and menu specifications for TRAX GHOST."""

from __future__ import annotations

APP_NAME = "TRAX GHOST"
APP_VERSION = "1.0.0"
DEVELOPER = "TRAX TECHNOLOGIES"
TAGLINE = "ADVANCED CYBERSECURITY FRAMEWORK"

MENU_ITEMS: list[tuple[int, str, str, str]] = [
    (1, "NETWORK INTELLIGENCE", "network", "Local interfaces, gateways, connectivity & LAN discovery"),
    (2, "SUBDOMAIN INTELLIGENCE", "subdomains", "Authorized DNS subdomain discovery & verification"),
    (3, "IP LOOKUP", "iplookup", "IP validation, classification & optional geo/reputation"),
    (4, "FILE TOOLKIT", "files", "File metadata, type detection, hashing & integrity"),
    (5, "AUTHORIZED PORT SCANNER", "ports", "Rate-limited TCP port state verification"),
    (6, "DNS INTELLIGENCE", "dns", "A, AAAA, MX, NS, TXT, CNAME, SOA records & diagnostics"),
    (7, "WEBSITE SECURITY", "website", "HTTP status, redirects, SSL/TLS & security headers"),
    (8, "PHISHING INTELLIGENCE", "phishing", "Defensive URL, homograph & email header analysis"),
    (9, "MALWARE ANALYSIS", "malware", "Static file hashes, signatures, metadata & YARA"),
    (10, "CRYPTOGRAPHY LAB", "crypto", "Hashing, comparison, entropy, encoding & Fernet"),
    (11, "WIFI DIAGNOSTICS", "wifi", "OS wireless interface, signal & config diagnostics"),
    (12, "DIGITAL FORENSICS", "forensics", "Read-only evidence hashes, timestamps & integrity"),
    (13, "API SECURITY", "api", "Endpoint headers, TLS, auth & error exposure audit"),
    (14, "SYSTEM MONITOR", "monitor", "Live CPU, RAM, disk, network & process telemetry"),
    (15, "REPORT GENERATOR", "reports", "Export HTML, JSON & TXT security reports"),
    (16, "SCAN HISTORY", "history", "Search, inspect, export & delete SQLite records"),
    (17, "PLUGIN MANAGER", "plugins", "Discover, validate & approve third-party plugins"),
    (18, "HELP", "help", "Command reference, usage guides & legal notice"),
    (19, "SETTINGS", "settings", "Configuration, offline mode, timeouts & DB backup"),
    (20, "UPDATE CHECKER", "updates", "Check release compatibility & local build status"),
    (21, "OSINT INTELLIGENCE", "osint", "Advanced OSINT Engine (33 tools, API & reporting)"),
    (0, "EXIT", "exit", "Exit TRAX GHOST cleanly"),
]

ASCII_LOGO = r"""
 ████████╗██████╗  █████╗ ██╗  ██╗     ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗
 ╚══██╔══╝██╔══██╗██╔══██╗╚██╗██╔╝    ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝
    ██║   ██████╔╝███████║ ╚███╔╝     ██║  ███╗███████║██║   ██║███████╗   ██║   
    ██║   ██╔══██╗██╔══██║ ██╔██╗     ██║   ██║██╔══██║██║   ██║╚════██║   ██║   
    ██║   ██║  ██║██║  ██║██╔╝ ██╗    ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║   
    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝     ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝   
""".strip("\n")

COMPACT_LOGO = (
    "TRAX GHOST v1.0.0 | TRAX TECHNOLOGIES\n"
    "ADVANCED CYBERSECURITY FRAMEWORK"
)
