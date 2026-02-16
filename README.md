<![CDATA[<div align="center">

# 🜁 Rubedo

**Forensic Linux Malware Scanner**

*"It doesn't hack. It remembers."*

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL%203.0-red.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python 3.6+](https://img.shields.io/badge/Python-3.6+-blue.svg)](https://www.python.org)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](#)
[![Single File](https://img.shields.io/badge/Files-1-orange.svg)](#)

**One file. Zero dependencies. Finds what rkhunter misses.**

</div>

---

## What is Rubedo?

Rubedo is a forensic malware scanner for Linux that runs as a single Python file with zero external dependencies. It cross-references multiple system data sources to detect rootkits, C2 infrastructure, persistence mechanisms, and anti-forensics traces.

Built in response to the [VoidLink malware framework](https://thehackernews.com/2026/02/uat-9921-deploys-voidlink-malware-to.html) — an LLM-generated Linux implant targeting cloud environments.

## Quick Start

```bash
# Clone and scan (recommended)
git clone https://github.com/6east-666/rubedo.git
cd rubedo
sudo python3 rubedo-scan.py

# Or one-liner
curl -sL https://raw.githubusercontent.com/6east-666/rubedo/main/rubedo-scan.py | sudo python3
```

That's it. No install. No pip. No venv. Just Python 3.6+ and a Linux box.

## Demo Output

```
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🜁  RUBEDO SCANNER v0.1.0                                  ║
║       Forensic Linux Malware Detection                       ║
║                                                              ║
║   Copyleft GPL-3.0                                           ║
║   "It doesn't hack. It remembers."                           ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝

  Starting scan...

  [1/12] Scanning for hidden processes...
  [2/12] Scanning kernel modules...
  [3/12] Scanning network connections...
  [4/12] Scanning for unusual binaries...
  [5/12] Scanning SSH authorized keys...
  [6/12] Scanning cron jobs and timers...
  [7/12] Scanning SUID/SGID binaries...
  [8/12] Checking cloud metadata access...
  [9/12] Checking for anti-forensics traces...
  [10/12] Checking DNS configuration...
  [11/12] Checking file integrity...
  [12/12] Checking environment hijacking...

══════════════════════════════════════════════════════════════
  SCAN RESULTS
══════════════════════════════════════════════════════════════

  Total findings: 5
  🔴 CRITICAL: 1  🟠 HIGH: 1  🟡 MEDIUM: 2  🟢 LOW: 1  ℹ️  INFO: 0

  ⚠️  1 CRITICAL finding(s) require IMMEDIATE attention!

──────────────────────────────────────────────────────────────
  🔴 CRITICAL
──────────────────────────────────────────────────────────────

  [Malware] Zig-compiled binaries found in suspicious locations: 1
    VoidLink is written in Zig. Files:
      - /tmp/.cache/update
    → Quarantine these files. Hash and compare against VoidLink IOCs.
```

## Scan Modules

| # | Module | What It Finds | Threat |
|---|--------|---------------|--------|
| 1 | 🔍 Hidden Processes | PIDs in /proc missing from ps | Rootkits |
| 2 | 🧬 Kernel Modules | Unsigned/unknown loaded modules | Kernel rootkits |
| 3 | 🌐 Network Connections | Suspicious listeners, SOCKS proxies, C2 | VoidLink, RATs, tunnels |
| 4 | 📦 Binary Analysis | Zig/Go executables in temp dirs | VoidLink, modern malware |
| 5 | 🔑 SSH Keys | Recently modified authorized_keys | Persistence |
| 6 | ⏰ Cron Jobs | curl\|bash, reverse shells, encoded payloads | Persistence |
| 7 | 👑 SUID Binaries | Non-standard setuid files | Privilege escalation |
| 8 | ☁️ Cloud Metadata | Access to 169.254.169.254 | Cloud credential theft |
| 9 | 🧹 Anti-Forensics | Cleared logs, empty histories, shred usage | Cover-up |
| 10 | 🌍 DNS Config | Hijacked resolvers | C2 redirection |
| 11 | 📄 File Integrity | World-writable system files, extra UID 0 | Tampering |
| 12 | 🏗️ Environment | LD_PRELOAD hijacking | Library injection |

### Optional Add-ons

| Module | File | Requires |
|--------|------|----------|
| 🗺️ C2 Mapper | `rubedo-c2map.py` | `ss`, `openssl` (optional) |
| 🧪 YARA Scanner | `rubedo-yara.py` + `rules/` | `yara-python` (optional) |

## How It Compares

| Feature | Rubedo | rkhunter | chkrootkit | Lynis |
|---------|--------|----------|------------|-------|
| Zero dependencies | ✅ | ❌ (perl, wget) | ❌ (C compiler) | ❌ (many) |
| Single file | ✅ | ❌ | ❌ | ❌ |
| Hidden process detection | ✅ Cross-refs /proc vs ps | ✅ | ✅ | ❌ |
| Zig/Go binary detection | ✅ | ❌ | ❌ | ❌ |
| C2 connection flagging | ✅ | ❌ | ❌ | Partial |
| Cloud metadata checks | ✅ | ❌ | ❌ | ❌ |
| Anti-forensics detection | ✅ | ❌ | ❌ | Partial |
| LD_PRELOAD detection | ✅ | ❌ | Partial | ✅ |
| JSON output | ✅ | ❌ | ❌ | ✅ |
| VoidLink-specific IOCs | ✅ | ❌ | ❌ | ❌ |
| YARA integration | ✅ (add-on) | ❌ | ❌ | ❌ |
| Runs without install | ✅ | ❌ | ❌ | ❌ |

**rkhunter** and **chkrootkit** detect known rootkit signatures but miss modern compiled-language malware (Zig, Go) and cloud-specific attacks. **Lynis** is a hardening auditor, not a malware scanner. Rubedo fills the gap.

## Usage

```bash
# Standard scan (needs root for full coverage)
sudo python3 rubedo-scan.py

# JSON output for automation
sudo python3 rubedo-scan.py --json

# Quiet mode — exit codes only (for CI/CD)
sudo python3 rubedo-scan.py --quiet
echo $?  # 0=clean, 1=high, 2=critical

# C2 connection mapper (separate tool)
sudo python3 rubedo-c2map.py

# YARA scanning (requires yara-python)
sudo python3 rubedo-yara.py /path/to/scan
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean — no high or critical findings |
| 1 | High severity findings detected |
| 2 | Critical findings — investigate immediately |

## Whitelist

Copy the example and customize:

```bash
cp rubedo-whitelist.yaml.example rubedo-whitelist.yaml
```

```yaml
# Services you run intentionally
known_ports:
  - 8080  # Your web server

# Your DNS servers
known_dns:
  - 10.0.0.1  # Your gateway

# Expected SUID binary paths
known_suid_paths:
  - /run/wrappers/  # NixOS security wrappers
```

## Continuous Monitoring

```bash
# Cron — scan daily at 3 AM, alert on findings
0 3 * * * python3 /opt/rubedo/rubedo-scan.py --json --quiet || \
  echo "Rubedo alert on $(hostname)" | mail -s "Security Alert" admin@example.com
```

## VoidLink Detection

Rubedo was purpose-built to detect [VoidLink](https://thehackernews.com/2026/02/uat-9921-deploys-voidlink-malware-to.html) and similar modern Linux malware:

- **Zig-compiled binaries** in temp directories (VoidLink implant language)
- **Go binaries** in unexpected locations (VoidLink C2 backend)
- **SOCKS proxy deployment** (lateral movement)
- **Cloud metadata theft** (credential harvesting)
- **Known VoidLink IOCs** from Cisco Talos + Check Point advisories

## Philosophy

- **Zero dependencies** — runs on any Linux box with Python
- **No network access** — scans locally, never phones home
- **Non-destructive** — read-only, never modifies the system
- **Readable output** — humans understand every finding
- **Actionable** — every finding includes remediation
- **Exit codes** — integrate into any pipeline

## Roadmap

- [x] Core scanner — 12 detection modules
- [x] JSON export for automation
- [x] Whitelist support
- [x] C2 mapper module
- [x] YARA rule integration
- [ ] NixOS-specific module (declarative scheduled scans)
- [ ] IOC auto-update from threat intel feeds
- [ ] File hash database for integrity monitoring
- [ ] Container escape detection
- [ ] Supply chain attack indicators

## License

**GPL-3.0** — Copyleft. Free forever. Fork it. Run it. Improve it.

---

*🜁 — "It doesn't hack. It remembers."*

*🜁 Rubedo — because the base metal must be tested before it becomes gold.*
]]>