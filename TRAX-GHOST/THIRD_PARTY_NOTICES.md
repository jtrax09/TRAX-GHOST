# THIRD-PARTY NOTICES — TRAX GHOST OSINT INTELLIGENCE ENGINE

TRAX GHOST integrates **genuine external third-party OSINT tools and official APIs** via clean subprocess wrappers and authenticated REST adapters. TRAX TECHNOLOGIES does **not** bundle modified binaries silently, does **not** auto-download external repositories without operator action, and does **not** fabricate scan results when tools or API keys are missing.

Every adapter preserves upstream attribution, repository links, license terms, and official installation instructions.

---

## 1. Username Intelligence Tools

| Engine | Official Repository | License | Installation Method |
| :--- | :--- | :--- | :--- |
| **Sherlock** | `https://github.com/sherlock-project/sherlock` | MIT | `pip install sherlock-project` |
| **Maigret** | `https://github.com/soxoj/maigret` | MIT | `pip install maigret` |
| **WhatsMyName** | `https://github.com/WebBreacher/WhatsMyName` | CC-BY-SA-4.0 / Public Dataset | Uses official `wmn-data.json` feed (`httpx`) |
| **Blackbird** | `https://github.com/p1ngul1n0/blackbird` | MIT | `git clone https://github.com/p1ngul1n0/blackbird && pip install -r requirements.txt` |
| **Social Analyzer** | `https://github.com/qeeqbox/social-analyzer` | AGPL-3.0 | `pip install social-analyzer` or `npm install -g social-analyzer` |

---

## 2. Domain & DNS Intelligence Tools

| Engine | Official Repository / Endpoint | License | Installation / Access Method |
| :--- | :--- | :--- | :--- |
| **theHarvester** | `https://github.com/laramies/theHarvester` | GPL-2.0 | `pip install theHarvester` or OS package |
| **OWASP Amass** | `https://github.com/owasp-amass/amass` | Apache-2.0 | `go install -v github.com/owasp-amass/amass/v4/...@master` |
| **Subfinder** | `https://github.com/projectdiscovery/subfinder` | MIT | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| **DNSx** | `https://github.com/projectdiscovery/dnsx` | MIT | `go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| **crt.sh** | `https://crt.sh/` | Public CT Log Service | Official JSON HTTPS query (`?q=%.domain&output=json`) |
| **ICANN Lookup (RDAP)** | `https://lookup.icann.org/` / `https://rdap.org/` | IETF RDAP Standard | Official RDAP REST API |
| **WHOIS** | Local `whois` / `python-whois` | MIT / BSD | `pip install python-whois` + system `whois` binary |

---

## 3. Email Security Intelligence Tools

| Engine | Official Repository / Service | License | Installation / API Requirements |
| :--- | :--- | :--- | :--- |
| **Have I Been Pwned** | `https://haveibeenpwned.com/API/v3` | Commercial API Terms (HIBP) | Requires `HIBP_API_KEY` (rate-limited; no passwords queried) |
| **Holehe** | `https://github.com/megadose/holehe` | GPL-3.0 | `pip install holehe` (authorized audits only) |
| **Epieos** | `https://epieos.com/` | Commercial API Terms | Requires `EPIEOS_API_KEY` |
| **GHunt** | `https://github.com/mxrch/GHunt` | AGPL-3.0 | `pip install ghunt` + `ghunt login` (operator session) |

---

## 4. Website & URL Intelligence Tools

| Engine | Official Service | License / Terms | API Requirements |
| :--- | :--- | :--- | :--- |
| **VirusTotal** | `https://www.virustotal.com/` | VirusTotal API v3 Terms | Requires `VT_API_KEY` |
| **urlscan.io** | `https://urlscan.io/` | urlscan.io Terms | Public Search API; `URLSCAN_API_KEY` unlocks submissions |
| **Wayback Machine** | `https://archive.org/` | Internet Archive Terms | Public CDX & Availability APIs |
| **DNSDumpster** | `https://dnsdumpster.com/` | DNSDumpster Terms | Requires `DNSDUMPSTER_API_KEY` |
| **SecurityTrails** | `https://securitytrails.com/` | SecurityTrails API Terms | Requires `SECURITYTRAILS_API_KEY` |
| **URLhaus** | `https://urlhaus.abuse.ch/` | CC0 / abuse.ch Public Feed | Official public API (`urlhaus-api.abuse.ch`) |

---

## 5. Image & Digital Forensics Tools

| Engine | Official Repository / Service | License | Requirements |
| :--- | :--- | :--- | :--- |
| **ExifTool** | `https://exiftool.org/` | Perl Artistic / GPL-1+ | Install `exiftool` CLI; includes built-in Pillow EXIF fallback |
| **Google Lens (SerpApi)** | `https://serpapi.com/google-lens-api` | Commercial API Terms | Requires `SERPAPI_API_KEY` |
| **TinEye** | `https://services.tineye.com/TinEyeAPI` | Commercial API Terms | Requires `TINEYE_API_KEY` |
| **InVID-WeVerify** | `https://www.invid-project.eu/` | Verification Workflow Standard | Local SHA-256/512 verification + InVID-WeVerify checklist |
| **ArchiveWeb.page** | `https://archiveweb.page/` | Apache-2.0 (Webrecorder) | Evidence preservation & WACZ workflow helper |

---

## 6. IP & Network Intelligence Tools

| Engine | Official Service | License / Terms | Requirements |
| :--- | :--- | :--- | :--- |
| **Shodan** | `https://www.shodan.io/` | Shodan API Terms | Public InternetDB fallback + `SHODAN_API_KEY` for full host intel |
| **Censys** | `https://search.censys.io/` | Censys API v2 Terms | Requires `CENSYS_API_ID` and `CENSYS_API_SECRET` |
| **GreyNoise** | `https://www.greynoise.io/` | GreyNoise Community/Enterprise Terms | Public Community API + optional `GREYNOISE_API_KEY` |
| **RIPEstat** | `https://stat.ripe.net/` | RIPE NCC Public Data Terms | Official RIPEstat Data API |
| **IPinfo** | `https://ipinfo.io/` | IPinfo Terms | Public endpoint + optional `IPINFO_TOKEN` |
| **DNSViz** | `https://dnsviz.net/` | GPL-3.0 / Public DNSViz | `dnsviz` CLI or official DNSViz verification reference |

---

## 7. Link Analysis & Visualization

| Engine | Official Project | License | Format |
| :--- | :--- | :--- | :--- |
| **Gephi** | `https://gephi.org/` | GPL-3.0 / CDDL | Standard GEXF 1.3 XML export |
| **Maltego** | `https://www.maltego.com/` | Maltego Graph Import Standard | Standard Entity-Edge CSV export |

---

## 8. Responsible Use & Privacy Notice

All OSINT modules in TRAX GHOST operate under strict defensive boundaries:
- Only investigate usernames, emails, domains, websites, or IP assets you own or hold explicit written authorization to audit.
- Automated correlation never asserts identity attribution across separate public records without manual analyst verification.
- Sensitive GPS coordinates in image EXIF metadata are redacted in standard reports unless explicitly authorized.
