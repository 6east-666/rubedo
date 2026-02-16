#!/usr/bin/env python3
"""
Rubedo Scanner 🜁 — Forensic Linux Malware Detection
Forensic Linux Malware Detection

Detects:
- Hidden processes (rootkit detection)
- Suspicious kernel modules
- Unusual binary signatures (Zig, Go backdoors)
- SOCKS proxy / C2 tunnels
- Cloud metadata access attempts
- Anti-forensics traces
- Known VoidLink IOCs
- Suspicious cron jobs
- Rogue SSH keys
- Tampered system files

Usage: python3 rubedo-scan.py [--full] [--json] [--quiet]
"""

import os
import sys
import json
import hashlib
import subprocess
import re
import stat
import socket
import struct
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict

# ═══════════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════════

VERSION = "0.1.0"
CODENAME = "Rubedo"

# ═══════════════════════════════════════════════════════════════
# Whitelist (loaded from rubedo-whitelist.yaml if present)
# ═══════════════════════════════════════════════════════════════

WHITELIST = {
    'known_ports': [],
    'known_dns': [],
    'known_suid_paths': [],
}

def load_whitelist():
    """Load whitelist from YAML file if present."""
    wl_path = Path(__file__).parent / 'rubedo-whitelist.yaml'
    if not wl_path.exists():
        return
    try:
        # Parse simple YAML without PyYAML dependency
        content = wl_path.read_text()
        current_key = None
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.endswith(':') and not line.startswith('-'):
                current_key = line[:-1].strip()
            elif line.startswith('- ') and current_key:
                val = line[2:].split('#')[0].strip()
                if current_key in WHITELIST:
                    try:
                        WHITELIST[current_key].append(int(val))
                    except ValueError:
                        WHITELIST[current_key].append(val)
    except Exception:
        pass

# Known VoidLink IOCs (from Cisco Talos + Check Point reports)
VOIDLINK_HASHES = {
    # SHA256 hashes of known VoidLink components
    # Placeholder — update with real IOCs as they're published
    "example_placeholder": "description",
}

VOIDLINK_C2_DOMAINS = [
    # Known C2 domains from published research
    # Populated from Talos/Check Point advisories
]

VOIDLINK_C2_IPS = [
    # Known C2 IPs
]

# Suspicious ports commonly used by malware
SUSPICIOUS_PORTS = {
    4444: "Metasploit default",
    5555: "Common RAT",
    6666: "IRC botnet",
    6667: "IRC botnet",
    8443: "C2 common alt-HTTPS",
    9090: "Common C2",
    9091: "Common C2",
    1080: "SOCKS proxy",
    1081: "SOCKS proxy alt",
    3128: "Proxy",
    8080: "Proxy/C2",
    31337: "Elite/backdoor",
    12345: "NetBus",
    54321: "Common backdoor",
}

# Known good kernel modules (NixOS common)
KNOWN_GOOD_MODULES = {
    'ext4', 'xfs', 'btrfs', 'vfat', 'nfs', 'nfsd', 'overlay',
    'iptable_filter', 'iptable_nat', 'ip_tables', 'nf_conntrack',
    'nf_nat', 'nf_tables', 'x_tables', 'br_netfilter',
    'wireguard', 'tun', 'tap', 'bridge', 'veth',
    'virtio_net', 'virtio_blk', 'virtio_pci', 'virtio_scsi',
    'kvm', 'kvm_intel', 'kvm_amd',
    'aes_x86_64', 'aesni_intel', 'sha256_generic', 'sha512_generic',
    'dm_crypt', 'dm_mod', 'loop', 'fuse',
    'snd_hda_intel', 'snd_hda_codec', 'snd_pcm', 'snd_timer',
    'usbcore', 'usb_common', 'xhci_hcd', 'ehci_hcd',
    'nvme', 'nvme_core', 'ahci', 'sd_mod', 'sr_mod',
    'i2c_core', 'drm', 'drm_kms_helper', 'fb', 'fbcon',
    'nls_utf8', 'nls_cp437', 'nls_ascii',
    'crc32c_intel', 'crc32_pclmul', 'ghash_clmulni_intel',
    'tcp_cubic', 'tcp_bbr',
}

# ═══════════════════════════════════════════════════════════════
# Severity levels
# ═══════════════════════════════════════════════════════════════

class Severity:
    CRITICAL = "🔴 CRITICAL"
    HIGH = "🟠 HIGH"
    MEDIUM = "🟡 MEDIUM"
    LOW = "🟢 LOW"
    INFO = "ℹ️  INFO"

# ═══════════════════════════════════════════════════════════════
# Findings collection
# ═══════════════════════════════════════════════════════════════

findings = []

def finding(severity, category, title, detail="", remediation=""):
    findings.append({
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
        "remediation": remediation,
        "timestamp": datetime.utcnow().isoformat(),
    })

def run(cmd, timeout=10):
    """Run a shell command safely."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except subprocess.TimeoutExpired:
        return "", "timeout", -1
    except Exception as e:
        return "", str(e), -1

# ═══════════════════════════════════════════════════════════════
# Scanner modules
# ═══════════════════════════════════════════════════════════════

def scan_hidden_processes():
    """Compare /proc entries against ps output to detect rootkit-hidden processes."""
    print("  [1/12] Scanning for hidden processes...")
    
    # Get PIDs from /proc
    proc_pids = set()
    for entry in os.listdir('/proc'):
        if entry.isdigit():
            proc_pids.add(int(entry))
    
    # Get PIDs from ps
    ps_out, _, _ = run("ps -eo pid --no-headers")
    ps_pids = set()
    for line in ps_out.splitlines():
        line = line.strip()
        if line.isdigit():
            ps_pids.add(int(line))
    
    # Hidden in /proc but not in ps = rootkit hiding from ps
    hidden = proc_pids - ps_pids
    # Hidden in ps but not in /proc = unusual (race condition or manipulation)
    phantom = ps_pids - proc_pids
    
    if hidden:
        finding(
            Severity.CRITICAL, "Rootkit",
            f"Hidden processes detected: {len(hidden)} PIDs in /proc but not in ps",
            f"PIDs: {sorted(hidden)[:20]}",
            "Investigate immediately. These processes are hiding from standard tools. Boot from live media for forensic analysis."
        )
    
    if phantom and len(phantom) > 5:
        finding(
            Severity.MEDIUM, "Process Integrity",
            f"Phantom processes: {len(phantom)} PIDs in ps but not in /proc",
            f"May indicate race condition or process table manipulation.",
        )
    
    if not hidden and not phantom:
        finding(Severity.INFO, "Rootkit", "No hidden processes detected", "Process table is consistent.")


def scan_kernel_modules():
    """Check for suspicious loaded kernel modules."""
    print("  [2/12] Scanning kernel modules...")
    
    modules_out, _, _ = run("lsmod")
    if not modules_out:
        finding(Severity.INFO, "Kernel", "Could not read loaded modules (lsmod failed)")
        return
    
    loaded = set()
    for line in modules_out.splitlines()[1:]:  # Skip header
        parts = line.split()
        if parts:
            loaded.add(parts[0])
    
    unknown = loaded - KNOWN_GOOD_MODULES
    
    if unknown:
        # Check each unknown module for suspicious characteristics
        suspicious = []
        for mod in unknown:
            modinfo_out, _, rc = run(f"modinfo {mod} 2>/dev/null")
            if rc != 0:
                suspicious.append((mod, "No modinfo available — unsigned or custom"))
            elif 'signed' not in modinfo_out.lower() and 'sig_key' not in modinfo_out.lower():
                # Not necessarily bad, but worth noting
                pass
        
        if suspicious:
            finding(
                Severity.HIGH, "Kernel",
                f"Suspicious kernel modules: {len(suspicious)}",
                "\n".join([f"  - {m}: {r}" for m, r in suspicious]),
                "Verify these modules are expected. Unknown kernel modules may indicate rootkits."
            )
        
        if len(unknown) > 0:
            finding(
                Severity.LOW, "Kernel",
                f"Non-standard kernel modules loaded: {len(unknown)}",
                f"Modules: {', '.join(sorted(unknown)[:15])}",
            )


def scan_network_connections():
    """Check for suspicious network listeners and connections."""
    print("  [3/12] Scanning network connections...")
    
    ss_out, _, _ = run("ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null")
    if not ss_out:
        finding(Severity.INFO, "Network", "Could not enumerate network connections")
        return
    
    suspicious_listeners = []
    socks_proxies = []
    
    for line in ss_out.splitlines():
        for port, desc in SUSPICIOUS_PORTS.items():
            if f":{port}" in line and port not in WHITELIST['known_ports']:
                suspicious_listeners.append((port, desc, line.strip()))
        
        # Check for SOCKS proxy signatures
        if ":1080" in line or ":1081" in line or "SOCKS" in line.upper():
            socks_proxies.append(line.strip())
    
    if suspicious_listeners:
        finding(
            Severity.HIGH, "Network",
            f"Suspicious ports listening: {len(suspicious_listeners)}",
            "\n".join([f"  - Port {p} ({d}): {l[:100]}" for p, d, l in suspicious_listeners]),
            "Investigate each listener. Kill unauthorized services."
        )
    
    if socks_proxies:
        finding(
            Severity.CRITICAL, "Network",
            "SOCKS proxy detected — possible C2 tunnel (VoidLink indicator)",
            "\n".join(socks_proxies),
            "SOCKS proxies are used by VoidLink for lateral movement. Investigate immediately."
        )
    
    # Check for connections to known bad IPs
    ss_all, _, _ = run("ss -tnp 2>/dev/null")
    if ss_all and VOIDLINK_C2_IPS:
        for ip in VOIDLINK_C2_IPS:
            if ip in ss_all:
                finding(
                    Severity.CRITICAL, "C2",
                    f"Active connection to known VoidLink C2: {ip}",
                    "Isolate this machine immediately.",
                    "Disconnect from network. Preserve memory dump. Begin IR."
                )


def scan_unusual_binaries():
    """Scan for Zig and Go compiled binaries in unusual locations."""
    print("  [4/12] Scanning for unusual binaries...")
    
    suspicious_paths = ['/tmp', '/var/tmp', '/dev/shm', '/run', '/home']
    zig_signatures = []
    go_signatures = []
    
    for search_path in suspicious_paths:
        if not os.path.exists(search_path):
            continue
        
        try:
            for root, dirs, files in os.walk(search_path):
                # Don't recurse too deep
                depth = root.replace(search_path, '').count(os.sep)
                if depth > 4:
                    dirs.clear()
                    continue
                
                for f in files:
                    fpath = os.path.join(root, f)
                    try:
                        # Check if executable
                        if not os.access(fpath, os.X_OK):
                            continue
                        
                        fstat = os.stat(fpath)
                        if fstat.st_size < 1000:  # Skip tiny files
                            continue
                        
                        # Read first bytes for magic
                        with open(fpath, 'rb') as fh:
                            header = fh.read(512)
                        
                        # ELF check
                        if header[:4] != b'\x7fELF':
                            continue
                        
                        # Zig binaries often contain these strings
                        with open(fpath, 'rb') as fh:
                            # Read a chunk for string matching
                            chunk = fh.read(min(fstat.st_size, 1024 * 100))
                        
                        if b'zig' in chunk.lower() or b'ziglang' in chunk.lower():
                            zig_signatures.append(fpath)
                        
                        if b'Go build' in chunk or b'runtime.main' in chunk:
                            if search_path in ['/tmp', '/var/tmp', '/dev/shm']:
                                go_signatures.append(fpath)
                    
                    except (PermissionError, OSError):
                        continue
        except PermissionError:
            continue
    
    if zig_signatures:
        finding(
            Severity.CRITICAL, "Malware",
            f"Zig-compiled binaries found in suspicious locations: {len(zig_signatures)}",
            f"VoidLink is written in Zig. Files:\n" + "\n".join(f"  - {f}" for f in zig_signatures),
            "Quarantine these files. Hash and compare against VoidLink IOCs."
        )
    
    if go_signatures:
        finding(
            Severity.HIGH, "Malware",
            f"Go binaries in temp locations: {len(go_signatures)}",
            f"VoidLink C2 backend uses Go. Files:\n" + "\n".join(f"  - {f}" for f in go_signatures),
            "Investigate origin. Go binaries in /tmp are unusual."
        )


def scan_ssh_keys():
    """Check for unauthorized SSH keys."""
    print("  [5/12] Scanning SSH authorized keys...")
    
    suspicious_keys = []
    
    for user_dir in Path('/home').iterdir():
        auth_keys = user_dir / '.ssh' / 'authorized_keys'
        if auth_keys.exists():
            try:
                content = auth_keys.read_text()
                keys = [l.strip() for l in content.splitlines() if l.strip() and not l.startswith('#')]
                
                mtime = datetime.fromtimestamp(auth_keys.stat().st_mtime)
                if (datetime.now() - mtime) < timedelta(days=7):
                    suspicious_keys.append((str(auth_keys), len(keys), "Recently modified"))
            except PermissionError:
                continue
    
    # Also check root
    root_auth = Path('/root/.ssh/authorized_keys')
    try:
        if root_auth.exists():
            try:
                content = root_auth.read_text()
                keys = [l.strip() for l in content.splitlines() if l.strip() and not l.startswith('#')]
                finding(
                    Severity.INFO, "SSH",
                    f"Root has {len(keys)} authorized SSH key(s)",
                    f"File: {root_auth}",
                )
            except PermissionError:
                pass
    except PermissionError:
        pass
    
    if suspicious_keys:
        finding(
            Severity.MEDIUM, "SSH",
            f"Recently modified authorized_keys files: {len(suspicious_keys)}",
            "\n".join([f"  - {f}: {n} keys ({r})" for f, n, r in suspicious_keys]),
            "Verify all SSH keys belong to authorized users."
        )


def scan_cron_jobs():
    """Check for suspicious cron jobs and scheduled tasks."""
    print("  [6/12] Scanning cron jobs and timers...")
    
    suspicious_crons = []
    
    # System crontabs
    cron_dirs = ['/etc/cron.d', '/etc/cron.daily', '/etc/cron.hourly', 
                 '/etc/cron.weekly', '/etc/cron.monthly', '/var/spool/cron']
    
    for cron_dir in cron_dirs:
        if not os.path.exists(cron_dir):
            continue
        try:
            for f in os.listdir(cron_dir):
                fpath = os.path.join(cron_dir, f)
                if os.path.isfile(fpath):
                    try:
                        content = open(fpath).read()
                        # Check for suspicious patterns
                        red_flags = []
                        if 'curl' in content and ('|' in content or 'bash' in content):
                            red_flags.append("curl piped to shell")
                        if 'wget' in content and ('|' in content or 'bash' in content):
                            red_flags.append("wget piped to shell")
                        if '/dev/tcp/' in content:
                            red_flags.append("reverse shell pattern")
                        if 'base64' in content and ('decode' in content or '-d' in content):
                            red_flags.append("base64 encoded payload")
                        if 'nc ' in content or 'ncat ' in content:
                            red_flags.append("netcat usage")
                        
                        if red_flags:
                            suspicious_crons.append((fpath, red_flags))
                    except PermissionError:
                        continue
        except PermissionError:
            continue
    
    # Systemd timers
    timers_out, _, _ = run("systemctl list-timers --all --no-pager 2>/dev/null")
    
    if suspicious_crons:
        finding(
            Severity.HIGH, "Persistence",
            f"Suspicious cron jobs: {len(suspicious_crons)}",
            "\n".join([f"  - {f}: {', '.join(flags)}" for f, flags in suspicious_crons]),
            "Review each cron job. Remove unauthorized entries."
        )


def scan_suid_binaries():
    """Find SUID/SGID binaries that could be backdoors."""
    print("  [7/12] Scanning SUID/SGID binaries...")
    
    # Common legitimate SUID binaries on NixOS
    known_suid = {'sudo', 'su', 'passwd', 'ping', 'mount', 'umount', 'chsh', 'chfn',
                  'newgrp', 'gpasswd', 'fusermount', 'fusermount3', 'pkexec',
                  'dbus-daemon-launch-helper', 'unix_chkpwd', 'polkit-agent-helper-1'}
    
    find_out, _, _ = run("find / -perm -4000 -type f -not -path '/nix/store/*' 2>/dev/null", timeout=15)
    
    if find_out:
        suid_files = find_out.splitlines()
        unknown_suid = []
        
        for f in suid_files:
            basename = os.path.basename(f)
            wl_paths = WHITELIST.get('known_suid_paths', [])
            if basename not in known_suid and '/nix/store/' not in f and not any(f.startswith(p) for p in wl_paths):
                unknown_suid.append(f)
        
        if unknown_suid:
            finding(
                Severity.MEDIUM, "Privilege Escalation",
                f"Non-standard SUID binaries: {len(unknown_suid)}",
                "\n".join([f"  - {f}" for f in unknown_suid[:20]]),
                "Verify each SUID binary is legitimate. Attackers often plant SUID shells."
            )


def scan_cloud_metadata():
    """Check for processes accessing cloud metadata endpoint."""
    print("  [8/12] Checking cloud metadata access...")
    
    # Check if we're in a cloud environment
    metadata_ip = "169.254.169.254"
    
    # Look for recent connections to metadata endpoint
    ss_out, _, _ = run(f"ss -tnp 2>/dev/null | grep {metadata_ip}")
    
    if ss_out:
        finding(
            Severity.HIGH, "Cloud",
            "Active connections to cloud metadata endpoint (169.254.169.254)",
            ss_out,
            "VoidLink targets cloud environments. Verify these are legitimate cloud SDK calls."
        )
    
    # Check iptables for metadata access rules
    ipt_out, _, _ = run(f"iptables -L -n 2>/dev/null | grep {metadata_ip}")
    if not ipt_out:
        finding(
            Severity.LOW, "Cloud",
            "Cloud metadata endpoint is not firewalled",
            "Consider blocking 169.254.169.254 if not needed.",
        )


def scan_anti_forensics():
    """Detect anti-forensics activity."""
    print("  [9/12] Checking for anti-forensics traces...")
    
    indicators = []
    
    # Check for recently cleared logs
    log_files = ['/var/log/auth.log', '/var/log/syslog', '/var/log/messages',
                 '/var/log/secure', '/var/log/wtmp', '/var/log/btmp']
    
    for log in log_files:
        if os.path.exists(log):
            try:
                fstat = os.stat(log)
                if fstat.st_size == 0:
                    indicators.append(f"Empty log file: {log}")
            except PermissionError:
                continue
    
    # Check for timestamp manipulation tools
    timestomp_tools = ['timestomp', 'touch -t', 'debugfs']
    history_files = []
    
    user_dirs = list(Path('/home').iterdir())
    try:
        if Path('/root').exists():
            user_dirs.append(Path('/root'))
    except PermissionError:
        pass
    
    for user_dir in user_dirs:
        for hist in ['.bash_history', '.zsh_history', '.sh_history']:
            hist_path = user_dir / hist
            try:
                if hist_path.exists():
                    fstat = hist_path.stat()
                    if fstat.st_size == 0:
                        indicators.append(f"Empty shell history: {hist_path}")
                    
                    mtime = datetime.fromtimestamp(fstat.st_mtime)
                    if fstat.st_size == 0 and (datetime.now() - mtime) < timedelta(days=1):
                        indicators.append(f"Recently cleared history: {hist_path}")
            except PermissionError:
                continue
    
    # Check for shred/secure-delete usage in recent history
    for user_dir in user_dirs:
        hist_path = user_dir / '.bash_history'
        try:
            if hist_path.exists():
                content = hist_path.read_text()
                if 'shred ' in content:
                    indicators.append(f"shred command in history: {hist_path}")
                if 'wipe ' in content:
                    indicators.append(f"wipe command in history: {hist_path}")
        except PermissionError:
            continue
    
    if indicators:
        finding(
            Severity.HIGH, "Anti-Forensics",
            f"Anti-forensics indicators: {len(indicators)}",
            "\n".join([f"  - {i}" for i in indicators]),
            "Evidence of log/history tampering. Preserve disk image for investigation."
        )


def scan_dns_config():
    """Check DNS configuration for hijacking."""
    print("  [10/12] Checking DNS configuration...")
    
    try:
        resolv = open('/etc/resolv.conf').read()
        nameservers = re.findall(r'nameserver\s+(\S+)', resolv)
        
        known_good_dns = {
            '127.0.0.1', '::1',  # Local
            '1.1.1.1', '1.0.0.1',  # Cloudflare
            '8.8.8.8', '8.8.4.4',  # Google
            '9.9.9.9', '149.112.112.112',  # Quad9
            '208.67.222.222', '208.67.220.220',  # OpenDNS
        }
        
        wl_dns = set(WHITELIST.get('known_dns', []))
        unknown_dns = [ns for ns in nameservers if ns not in known_good_dns and ns not in wl_dns]
        
        if unknown_dns:
            finding(
                Severity.MEDIUM, "DNS",
                f"Non-standard DNS servers configured: {unknown_dns}",
                f"Full resolv.conf nameservers: {nameservers}",
                "Verify these DNS servers are legitimate. Malware may redirect DNS for C2."
            )
    except PermissionError:
        pass


def scan_file_integrity():
    """Check critical system files for tampering."""
    print("  [11/12] Checking file integrity...")
    
    critical_files = {
        '/etc/passwd': None,
        '/etc/shadow': None,
        '/etc/sudoers': None,
        '/etc/ssh/sshd_config': None,
        '/etc/hosts': None,
        '/etc/resolv.conf': None,
    }
    
    # Check for world-writable critical files
    world_writable = []
    for f in critical_files:
        if os.path.exists(f):
            try:
                fstat = os.stat(f)
                if fstat.st_mode & stat.S_IWOTH:
                    world_writable.append(f)
            except PermissionError:
                continue
    
    if world_writable:
        finding(
            Severity.HIGH, "File Integrity",
            f"World-writable critical files: {len(world_writable)}",
            "\n".join([f"  - {f}" for f in world_writable]),
            "Fix permissions immediately: chmod o-w <file>"
        )
    
    # Check /etc/passwd for UID 0 accounts besides root
    try:
        passwd = open('/etc/passwd').read()
        uid0_accounts = []
        for line in passwd.splitlines():
            parts = line.split(':')
            if len(parts) >= 3 and parts[2] == '0' and parts[0] != 'root':
                uid0_accounts.append(parts[0])
        
        if uid0_accounts:
            finding(
                Severity.CRITICAL, "Privilege Escalation",
                f"Non-root accounts with UID 0: {uid0_accounts}",
                "These accounts have full root access.",
                "Remove unauthorized UID 0 accounts immediately."
            )
    except PermissionError:
        pass


def scan_environment():
    """Check for LD_PRELOAD and other environment hijacking."""
    print("  [12/12] Checking environment hijacking...")
    
    indicators = []
    
    # LD_PRELOAD in environment
    if os.environ.get('LD_PRELOAD'):
        indicators.append(f"LD_PRELOAD set: {os.environ['LD_PRELOAD']}")
    
    # Check /etc/ld.so.preload
    if os.path.exists('/etc/ld.so.preload'):
        try:
            content = open('/etc/ld.so.preload').read().strip()
            if content:
                indicators.append(f"/etc/ld.so.preload contains: {content}")
        except PermissionError:
            pass
    
    # Check for LD_PRELOAD in profile files
    profile_files = ['/etc/profile', '/etc/bash.bashrc', '/etc/environment']
    for pf in profile_files:
        if os.path.exists(pf):
            try:
                content = open(pf).read()
                if 'LD_PRELOAD' in content:
                    indicators.append(f"LD_PRELOAD found in {pf}")
            except PermissionError:
                continue
    
    if indicators:
        finding(
            Severity.CRITICAL, "Environment Hijack",
            f"Library preload hijacking detected: {len(indicators)}",
            "\n".join([f"  - {i}" for i in indicators]),
            "LD_PRELOAD is commonly used by rootkits to intercept system calls."
        )


# ═══════════════════════════════════════════════════════════════
# Report generation
# ═══════════════════════════════════════════════════════════════

def print_banner():
    print("""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🜁  RUBEDO SCANNER v{:<10s}                             ║
║       Forensic Linux Malware Detection                       ║
║                                                              ║
║   Copyleft GPL-3.0                                        ║
║   "It doesn't hack. It remembers."                           ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
""".format(VERSION))


def print_report():
    # Count by severity
    counts = defaultdict(int)
    for f in findings:
        counts[f['severity']] += 1
    
    print("\n" + "═" * 62)
    print("  SCAN RESULTS")
    print("═" * 62)
    
    # Summary
    total = len(findings)
    critical = counts.get(Severity.CRITICAL, 0)
    high = counts.get(Severity.HIGH, 0)
    medium = counts.get(Severity.MEDIUM, 0)
    low = counts.get(Severity.LOW, 0)
    info = counts.get(Severity.INFO, 0)
    
    print(f"\n  Total findings: {total}")
    print(f"  {Severity.CRITICAL}: {critical}  {Severity.HIGH}: {high}  {Severity.MEDIUM}: {medium}  {Severity.LOW}: {low}  {Severity.INFO}: {info}")
    
    if critical > 0:
        print(f"\n  ⚠️  {critical} CRITICAL finding(s) require IMMEDIATE attention!")
    
    # Print findings by severity
    severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    
    for sev in severity_order:
        sev_findings = [f for f in findings if f['severity'] == sev]
        if not sev_findings:
            continue
        
        print(f"\n{'─' * 62}")
        print(f"  {sev}")
        print(f"{'─' * 62}")
        
        for f in sev_findings:
            print(f"\n  [{f['category']}] {f['title']}")
            if f['detail']:
                for line in f['detail'].split('\n'):
                    print(f"    {line}")
            if f['remediation']:
                print(f"    → {f['remediation']}")
    
    print(f"\n{'═' * 62}")
    print(f"  Scan completed: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"  Hostname: {socket.gethostname()}")
    print(f"{'═' * 62}\n")
    
    return critical, high


def export_json(output_path):
    report = {
        "scanner": f"Rubedo v{VERSION}",
        "hostname": socket.gethostname(),
        "scan_time": datetime.utcnow().isoformat(),
        "findings": findings,
        "summary": {
            "total": len(findings),
            "critical": len([f for f in findings if f['severity'] == Severity.CRITICAL]),
            "high": len([f for f in findings if f['severity'] == Severity.HIGH]),
            "medium": len([f for f in findings if f['severity'] == Severity.MEDIUM]),
            "low": len([f for f in findings if f['severity'] == Severity.LOW]),
            "info": len([f for f in findings if f['severity'] == Severity.INFO]),
        }
    }
    
    with open(output_path, 'w') as f:
        json.dump(report, f, indent=2)
    print(f"  JSON report saved: {output_path}")


# ═══════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════

def main():
    args = sys.argv[1:]
    full_scan = '--full' in args
    json_output = '--json' in args
    quiet = '--quiet' in args
    
    if not quiet:
        print_banner()
    
    # Load whitelist
    load_whitelist()
    
    print("  Starting scan...\n")
    
    # Run all scanner modules
    scan_hidden_processes()
    scan_kernel_modules()
    scan_network_connections()
    scan_unusual_binaries()
    scan_ssh_keys()
    scan_cron_jobs()
    scan_suid_binaries()
    scan_cloud_metadata()
    scan_anti_forensics()
    scan_dns_config()
    scan_file_integrity()
    scan_environment()
    
    # Print report
    if not quiet:
        critical, high = print_report()
    
    # Export JSON if requested
    if json_output:
        export_json(f"rubedo-report-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json")
    
    # Exit code: 2 for critical, 1 for high, 0 for clean
    if any(f['severity'] == Severity.CRITICAL for f in findings):
        sys.exit(2)
    elif any(f['severity'] == Severity.HIGH for f in findings):
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == '__main__':
    main()
