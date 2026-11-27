# Module Reference (`[1]`–`[20]`)

| # | ID | Module | Purpose |
|---|----|--------|---------|
| 1 | `network` | NETWORK INTELLIGENCE | Local IP, interfaces, gateway, connectivity, RFC1918 LAN discovery |
| 2 | `subdomains` | SUBDOMAIN INTELLIGENCE | Authorized DNS subdomain discovery, crt.sh passive option, export |
| 3 | `iplookup` | IP LOOKUP | IPv4/IPv6 validation, RFC classification, rDNS, optional geo |
| 4 | `files` | FILE TOOLKIT | Magic-byte signatures, size, metadata, hashing, file comparison |
| 5 | `ports` | AUTHORIZED PORT SCANNER | Rate-limited TCP connect port status check (capped at 1024 ports) |
| 6 | `dns` | DNS INTELLIGENCE | A, AAAA, MX, NS, TXT, CNAME, SOA, SPF/DMARC diagnostics |
| 7 | `website` | WEBSITE SECURITY | HTTP status, redirects, SSL/TLS certificate check, security headers |
| 8 | `phishing` | PHISHING INTELLIGENCE | Defensive URL risk, IDN/homograph check, email header auth audit |
| 9 | `malware` | MALWARE ANALYSIS | Static SHA-256/512, magic bytes, entropy, strings, YARA (no execution) |
| 10 | `crypto` | CRYPTOGRAPHY LAB | Hashing, constant-time compare, password entropy, Fernet AES-CBC+HMAC |
| 11 | `wifi` | WIFI DIAGNOSTICS | OS adapter, signal, and wireless security status (`nmcli`/`netsh`/Termux) |
| 12 | `forensics` | DIGITAL FORENSICS | Read-only evidence custody hashes, timestamps, integrity check |
| 13 | `api` | API SECURITY | API TLS, CORS, security headers, auth indicators, stack-trace leak check |
| 14 | `monitor` | SYSTEM MONITOR | CPU, RAM, disk, network I/O, uptime, top processes & live view |
| 15 | `reports` | REPORT GENERATOR | HTML (XSS-escaped), JSON, and TXT assessment export |
| 16 | `history` | SCAN HISTORY | Search, filter, inspect, export & delete SQLite scan history |
| 17 | `plugins` | PLUGIN MANAGER | Discover, validate, explicitly approve & register plugins |
| 18 | `help` | HELP | CLI reference and authorization policy |
| 19 | `settings` | SETTINGS | Offline mode, timeouts, SQLite integrity, backup & restore |
| 20 | `updates` | UPDATE CHECKER | Installed version, schema version & optional release check |
