#!/usr/bin/env python3
"""
Rubedo C2 Mapper 🗺️ — Network Connection Intelligence
Companion module for Rubedo Scanner

Maps active connections, detects C2 beacons, flags suspicious DNS,
and identifies processes bypassing system DNS.

Usage: sudo python3 rubedo-c2map.py [--json] [--watch N]

  --json     Output as JSON
  --watch N  Re-scan every N seconds (beacon detection mode)

Zero dependencies. Reads from /proc, ss, and openssl (optional).
"""

import os
import sys
import re
import json
import time
import subprocess
import socket
import struct
from datetime import datetime
from collections import defaultdict
from pathlib import Path

VERSION = "0.1.0"

# ═══════════════════════════════════════════════════════════════
# Known-bad indicators
# ═══════════════════════════════════════════════════════════════

# Suspicious DNS resolvers (known malware DNS or DoH providers used for evasion)
SUSPICIOUS_RESOLVERS = {
    '185.228.168.10': 'CleanBrowsing (sometimes abused)',
    '198.251.90.143': 'Known malware DNS',
}

# Ports that rarely have legitimate outbound connections
SUSPICIOUS_OUTBOUND_PORTS = {
    4444: 'Metasploit default',
    5555: 'Common RAT',
    6666: 'IRC botnet',
    6667: 'IRC botnet',
    6697: 'IRC (TLS)',
    9001: 'Tor default OR',
    9050: 'Tor SOCKS',
    9150: 'Tor Browser SOCKS',
    31337: 'Elite/backdoor',
    12345: 'NetBus',
    54321: 'Common backdoor',
    1080: 'SOCKS proxy',
    3128: 'Proxy',
    8443: 'Alt HTTPS (C2 common)',
}

# Known DoH endpoints (processes connecting here bypass system DNS)
DOH_ENDPOINTS = {
    '1.1.1.1': 'Cloudflare DoH',
    '1.0.0.1': 'Cloudflare DoH',
    '8.8.8.8': 'Google DoH',
    '8.8.4.4': 'Google DoH',
    '9.9.9.9': 'Quad9 DoH',
    '149.112.112.112': 'Quad9 DoH',
    '208.67.222.222': 'OpenDNS DoH',
    '104.16.248.249': 'Cloudflare DoH (anycast)',
    '104.16.249.249': 'Cloudflare DoH (anycast)',
}

# ═══════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════

def run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except subprocess.TimeoutExpired:
        return '', 'timeout', -1
    except Exception as e:
        return '', str(e), -1


def get_process_name(pid):
    """Get process name from /proc."""
    try:
        comm = Path(f'/proc/{pid}/comm').read_text().strip()
        return comm
    except Exception:
        return f'pid:{pid}'


def get_process_cmdline(pid):
    """Get full command line from /proc."""
    try:
        cmdline = Path(f'/proc/{pid}/cmdline').read_bytes().replace(b'\x00', b' ').decode('utf-8', errors='replace').strip()
        return cmdline[:200]
    except Exception:
        return ''


# ═══════════════════════════════════════════════════════════════
# Module 1: Passive DNS Analysis
# ═══════════════════════════════════════════════════════════════

def scan_dns():
    """Analyze DNS configuration for suspicious resolvers."""
    results = []

    # Check /etc/resolv.conf
    try:
        resolv = open('/etc/resolv.conf').read()
        nameservers = re.findall(r'nameserver\s+(\S+)', resolv)

        for ns in nameservers:
            risk = 0
            notes = []

            if ns in SUSPICIOUS_RESOLVERS:
                risk = 70
                notes.append(SUSPICIOUS_RESOLVERS[ns])

            # Private IP as DNS is normal; public non-well-known is suspicious
            if not ns.startswith(('10.', '172.', '192.168.', '127.', '::1', 'fd')):
                well_known = {'1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4',
                              '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220'}
                if ns not in well_known:
                    risk = max(risk, 40)
                    notes.append('Non-standard public resolver')

            results.append({
                'type': 'dns_resolver',
                'server': ns,
                'risk': risk,
                'notes': '; '.join(notes) if notes else 'OK',
            })
    except Exception:
        pass

    # Check for systemd-resolved cache if available
    cache_out, _, rc = run('resolvectl statistics 2>/dev/null')
    if rc == 0 and cache_out:
        results.append({
            'type': 'dns_cache_info',
            'detail': cache_out[:500],
            'risk': 0,
            'notes': 'systemd-resolved active',
        })

    return results


# ═══════════════════════════════════════════════════════════════
# Module 2: Active Connection Mapping
# ═══════════════════════════════════════════════════════════════

def parse_ss_connections():
    """Parse ss -tupn output into structured connection data."""
    connections = []

    ss_out, _, _ = run('ss -tupn -o state established 2>/dev/null')
    if not ss_out:
        ss_out, _, _ = run('ss -tupn 2>/dev/null')
    if not ss_out:
        return connections

    for line in ss_out.splitlines()[1:]:  # skip header
        parts = line.split()
        if len(parts) < 6:
            continue

        proto = parts[0]
        local = parts[4]
        remote = parts[5]

        # Extract PID
        pid = None
        proc_name = 'unknown'
        for p in parts:
            m = re.search(r'pid=(\d+)', p)
            if m:
                pid = int(m.group(1))
                proc_name = get_process_name(pid)
                break

        # Parse remote addr:port
        remote_ip, remote_port = '', 0
        if ']:' in remote:  # IPv6
            m = re.match(r'\[(.+)\]:(\d+)', remote)
            if m:
                remote_ip, remote_port = m.group(1), int(m.group(2))
        elif ':' in remote:
            parts2 = remote.rsplit(':', 1)
            remote_ip = parts2[0]
            try:
                remote_port = int(parts2[1])
            except ValueError:
                pass

        risk = 0
        notes = []

        # Flag suspicious outbound ports
        if remote_port in SUSPICIOUS_OUTBOUND_PORTS:
            risk = max(risk, 80)
            notes.append(f'Suspicious port: {SUSPICIOUS_OUTBOUND_PORTS[remote_port]}')

        # Flag connections to DoH endpoints on port 443 (DNS bypass)
        if remote_ip in DOH_ENDPOINTS and remote_port == 443:
            if proc_name not in ('systemd-resolve', 'resolved', 'dnscrypt-proxy', 'unbound'):
                risk = max(risk, 50)
                notes.append(f'Possible DoH bypass: {DOH_ENDPOINTS[remote_ip]}')

        connections.append({
            'proto': proto,
            'local': local,
            'remote_ip': remote_ip,
            'remote_port': remote_port,
            'pid': pid,
            'process': proc_name,
            'cmdline': get_process_cmdline(pid) if pid else '',
            'risk': risk,
            'notes': '; '.join(notes) if notes else '',
        })

    return connections


def scan_connections():
    """Map all active connections with risk scores."""
    connections = parse_ss_connections()

    # Flag high-port outbound connections from unexpected processes
    for conn in connections:
        if conn['remote_port'] > 0 and not conn['notes']:
            # Unusual high ports with non-browser processes
            if conn['remote_port'] > 10000 and conn['remote_port'] < 65000:
                if conn['process'] not in ('firefox', 'chrome', 'chromium', 'brave', 'curl', 'wget', 'ssh', 'node', 'python3', 'java'):
                    conn['risk'] = max(conn['risk'], 30)
                    conn['notes'] = 'Unusual high port from non-standard process'

    return connections


# ═══════════════════════════════════════════════════════════════
# Module 3: Beacon Detection
# ═══════════════════════════════════════════════════════════════

def detect_beacons(samples=5, interval=10):
    """
    Sample connections multiple times to detect periodic C2 heartbeats.
    A beacon is a process that maintains connections to the same remote
    endpoint across multiple samples at regular intervals.
    """
    print(f"  [Beacon Detection] Sampling {samples}x at {interval}s intervals...")

    snapshots = []
    for i in range(samples):
        if i > 0:
            time.sleep(interval)
        conns = parse_ss_connections()
        snapshot = {}
        for c in conns:
            key = (c['pid'], c['remote_ip'], c['remote_port'])
            if c['pid'] and c['remote_ip']:
                snapshot[key] = c
        snapshots.append(snapshot)
        print(f"    Sample {i+1}/{samples}: {len(snapshot)} connections")

    # Find connections present in all/most samples (persistent beacons)
    if not snapshots:
        return []

    all_keys = set()
    for snap in snapshots:
        all_keys.update(snap.keys())

    beacons = []
    for key in all_keys:
        count = sum(1 for snap in snapshots if key in snap)
        if count >= max(2, samples * 0.6):  # Present in >60% of samples
            pid, remote_ip, remote_port = key
            proc = get_process_name(pid) if pid else 'unknown'

            # Skip well-known persistent connections
            if proc in ('sshd', 'ssh', 'systemd', 'systemd-resolve', 'NetworkManager'):
                continue
            if remote_port in (443, 80) and proc in ('firefox', 'chrome', 'chromium', 'brave'):
                continue

            risk = 60
            notes = f'Persistent connection ({count}/{samples} samples)'

            if remote_port in SUSPICIOUS_OUTBOUND_PORTS:
                risk = 90
                notes += f'; {SUSPICIOUS_OUTBOUND_PORTS[remote_port]}'

            beacons.append({
                'pid': pid,
                'process': proc,
                'remote_ip': remote_ip,
                'remote_port': remote_port,
                'persistence': f'{count}/{samples}',
                'risk': risk,
                'notes': notes,
            })

    return beacons


# ═══════════════════════════════════════════════════════════════
# Module 4: TLS Certificate Analysis
# ═══════════════════════════════════════════════════════════════

def check_tls_cert(ip, port, timeout=5):
    """Check if a TLS cert is self-signed using openssl s_client."""
    cmd = f'echo | openssl s_client -connect {ip}:{port} -servername {ip} 2>/dev/null | openssl x509 -noout -issuer -subject -dates 2>/dev/null'
    out, _, rc = run(cmd, timeout=timeout)
    if rc != 0 or not out:
        return None

    info = {}
    for line in out.splitlines():
        if line.startswith('issuer='):
            info['issuer'] = line[7:].strip()
        elif line.startswith('subject='):
            info['subject'] = line[8:].strip()
        elif line.startswith('notAfter='):
            info['expires'] = line[9:].strip()

    # Self-signed: issuer == subject
    info['self_signed'] = info.get('issuer', '') == info.get('subject', '')
    return info


def scan_tls_certs(connections):
    """Check TLS certs on established HTTPS-like connections."""
    results = []
    checked = set()

    # Only check openssl availability once
    _, _, rc = run('which openssl')
    if rc != 0:
        return [{'type': 'tls_skip', 'notes': 'openssl not available', 'risk': 0}]

    for conn in connections:
        target = (conn['remote_ip'], conn['remote_port'])
        if target in checked:
            continue
        if conn['remote_port'] not in (443, 8443, 4443, 9443):
            continue
        if not conn['remote_ip'] or conn['remote_ip'].startswith(('10.', '172.', '192.168.', '127.')):
            continue

        checked.add(target)
        cert = check_tls_cert(conn['remote_ip'], conn['remote_port'])
        if cert and cert.get('self_signed'):
            results.append({
                'type': 'self_signed_cert',
                'remote': f"{conn['remote_ip']}:{conn['remote_port']}",
                'process': conn['process'],
                'issuer': cert.get('issuer', ''),
                'risk': 70,
                'notes': 'Self-signed TLS certificate on outbound connection',
            })

    return results


# ═══════════════════════════════════════════════════════════════
# Module 5: DNS over HTTPS Detection
# ═══════════════════════════════════════════════════════════════

def scan_doh_bypass(connections):
    """Detect processes that may be using DoH to bypass system DNS."""
    results = []
    doh_procs = defaultdict(list)

    for conn in connections:
        if conn['remote_ip'] in DOH_ENDPOINTS and conn['remote_port'] == 443:
            proc = conn['process']
            # System DNS resolvers using DoH is expected
            if proc in ('systemd-resolve', 'resolved', 'dnscrypt-proxy', 'unbound', 'stubby'):
                continue
            doh_procs[proc].append(conn['remote_ip'])

    for proc, ips in doh_procs.items():
        results.append({
            'type': 'doh_bypass',
            'process': proc,
            'endpoints': list(set(ips)),
            'risk': 50,
            'notes': f'Process {proc} connecting to DoH endpoints — may bypass system DNS logging',
        })

    return results


# ═══════════════════════════════════════════════════════════════
# Report
# ═══════════════════════════════════════════════════════════════

def print_banner():
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🗺️  RUBEDO C2 MAPPER v{VERSION:<10s}                        ║
║       Network Connection Intelligence                        ║
║                                                              ║
║   Copyleft GPL-3.0                                        ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
""")


def print_connection_map(dns, connections, tls, doh, beacons=None):
    """Print the full connection map with risk scores."""
    all_items = []

    for d in dns:
        all_items.append(('DNS', d.get('server', d.get('type', '')), d['risk'], d['notes']))

    for c in connections:
        if c['risk'] > 0 or c['remote_port'] in SUSPICIOUS_OUTBOUND_PORTS:
            label = f"{c['process']} → {c['remote_ip']}:{c['remote_port']}"
            all_items.append(('CONN', label, c['risk'], c['notes']))

    for t in tls:
        if t.get('type') == 'tls_skip':
            continue
        all_items.append(('TLS', t.get('remote', ''), t['risk'], t['notes']))

    for d in doh:
        all_items.append(('DoH', d['process'], d['risk'], d['notes']))

    if beacons:
        for b in beacons:
            label = f"{b['process']} → {b['remote_ip']}:{b['remote_port']} ({b['persistence']})"
            all_items.append(('BEACON', label, b['risk'], b['notes']))

    # Sort by risk descending
    all_items.sort(key=lambda x: x[2], reverse=True)

    print("═" * 62)
    print("  CONNECTION MAP")
    print("═" * 62)

    if not all_items:
        print("\n  No suspicious connections detected.\n")
        return

    # Risk legend
    def risk_icon(r):
        if r >= 80: return '🔴'
        if r >= 60: return '🟠'
        if r >= 40: return '🟡'
        if r >= 20: return '🟢'
        return 'ℹ️ '

    print(f"\n  {'Type':<8} {'Risk':>4}  {'Target'}")
    print(f"  {'─'*8} {'─'*4}  {'─'*44}")

    for typ, label, risk, notes in all_items:
        icon = risk_icon(risk)
        print(f"  {icon} {typ:<6} {risk:>3}   {label}")
        if notes:
            print(f"              └ {notes}")

    flagged = sum(1 for _, _, r, _ in all_items if r >= 60)
    print(f"\n  Total mapped: {len(all_items)} | Flagged (risk≥60): {flagged}")
    print(f"  Scan time: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print("═" * 62 + "\n")


def export_json(dns, connections, tls, doh, beacons=None):
    report = {
        'scanner': f'Rubedo C2 Mapper v{VERSION}',
        'hostname': socket.gethostname(),
        'scan_time': datetime.utcnow().isoformat(),
        'dns': dns,
        'connections': [c for c in connections if c['risk'] > 0],
        'tls': tls,
        'doh_bypass': doh,
        'beacons': beacons or [],
    }
    fname = f"rubedo-c2map-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json"
    with open(fname, 'w') as f:
        json.dump(report, f, indent=2)
    print(f"  JSON report saved: {fname}")


# ═══════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════

def main():
    args = sys.argv[1:]
    json_output = '--json' in args
    watch_mode = '--watch' in args
    watch_interval = 60

    if watch_mode:
        idx = args.index('--watch')
        if idx + 1 < len(args):
            try:
                watch_interval = int(args[idx + 1])
            except ValueError:
                pass

    print_banner()

    print("  [1/5] Analyzing DNS configuration...")
    dns = scan_dns()

    print("  [2/5] Mapping active connections...")
    connections = scan_connections()

    print("  [3/5] Checking TLS certificates...")
    tls = scan_tls_certs(connections)

    print("  [4/5] Detecting DNS-over-HTTPS bypass...")
    doh = scan_doh_bypass(connections)

    beacons = None
    if watch_mode:
        beacons = detect_beacons(samples=5, interval=watch_interval)
    else:
        print("  [5/5] Beacon detection (skipped — use --watch N for continuous)")

    print()
    print_connection_map(dns, connections, tls, doh, beacons)

    if json_output:
        export_json(dns, connections, tls, doh, beacons)

    # Exit code based on max risk
    max_risk = 0
    for items in [dns, connections, tls, doh, beacons or []]:
        for item in items:
            max_risk = max(max_risk, item.get('risk', 0))

    if max_risk >= 80:
        sys.exit(2)
    elif max_risk >= 60:
        sys.exit(1)
    sys.exit(0)


if __name__ == '__main__':
    main()
