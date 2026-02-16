#!/usr/bin/env python3
"""
Rubedo YARA Scanner 🧪 — Binary Signature Matching
Companion module for Rubedo Scanner

Scans files against YARA rules for malware signatures.
Gracefully skips if yara-python is not installed.

Usage: sudo python3 rubedo-yara.py [PATH...] [--json] [--rules DIR]

  PATH       Directories/files to scan (default: /tmp /var/tmp /dev/shm)
  --json     Output as JSON
  --rules    Path to YARA rules directory (default: ./rules/)
"""

import os
import sys
import json
import socket
from datetime import datetime
from pathlib import Path

VERSION = "0.1.0"

# ═══════════════════════════════════════════════════════════════
# YARA import with graceful fallback
# ═══════════════════════════════════════════════════════════════

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

# Default scan targets
DEFAULT_PATHS = ['/tmp', '/var/tmp', '/dev/shm', '/run', '/home']
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB
MAX_DEPTH = 5


def print_banner():
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🧪  RUBEDO YARA SCANNER v{VERSION:<10s}                     ║
║       Binary Signature Matching                              ║
║                                                              ║
║   Copyleft GPL-3.0                                        ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
""")


def load_rules(rules_dir):
    """Compile all .yar files from rules directory."""
    rules_path = Path(rules_dir)
    if not rules_path.exists():
        print(f"  ⚠️  Rules directory not found: {rules_dir}")
        return None

    yar_files = list(rules_path.glob('*.yar'))
    if not yar_files:
        print(f"  ⚠️  No .yar files found in {rules_dir}")
        return None

    filepaths = {f.stem: str(f) for f in yar_files}
    print(f"  Loading {len(filepaths)} rule file(s): {', '.join(filepaths.keys())}")

    try:
        rules = yara.compile(filepaths=filepaths)
        return rules
    except yara.SyntaxError as e:
        print(f"  ❌ YARA syntax error: {e}")
        return None
    except Exception as e:
        print(f"  ❌ Failed to compile rules: {e}")
        return None


def scan_file(rules, filepath):
    """Scan a single file against compiled YARA rules."""
    try:
        matches = rules.match(filepath, timeout=30)
        if matches:
            return [{
                'rule': m.rule,
                'tags': list(m.tags),
                'meta': dict(m.meta) if m.meta else {},
                'strings': [(hex(s[0]), s[1], s[2][:50].decode('utf-8', errors='replace')) for s in m.strings[:5]] if hasattr(m, 'strings') else [],
            } for m in matches]
    except yara.TimeoutError:
        pass
    except yara.Error:
        pass
    except Exception:
        pass
    return []


def scan_paths(rules, paths):
    """Walk paths and scan files."""
    results = []
    scanned = 0
    matched = 0

    for scan_path in paths:
        if not os.path.exists(scan_path):
            continue

        if os.path.isfile(scan_path):
            scanned += 1
            matches = scan_file(rules, scan_path)
            if matches:
                matched += 1
                results.append({'file': scan_path, 'matches': matches})
            continue

        for root, dirs, files in os.walk(scan_path):
            depth = root.replace(scan_path, '').count(os.sep)
            if depth > MAX_DEPTH:
                dirs.clear()
                continue

            for f in files:
                fpath = os.path.join(root, f)
                try:
                    fstat = os.stat(fpath)
                    if fstat.st_size > MAX_FILE_SIZE or fstat.st_size < 100:
                        continue
                    if not os.path.isfile(fpath):
                        continue
                except (OSError, PermissionError):
                    continue

                scanned += 1
                matches = scan_file(rules, fpath)
                if matches:
                    matched += 1
                    results.append({'file': fpath, 'matches': matches})

                if scanned % 500 == 0:
                    print(f"    Scanned {scanned} files ({matched} matches)...")

    return results, scanned, matched


def print_results(results, scanned, matched):
    print("\n" + "═" * 62)
    print("  YARA SCAN RESULTS")
    print("═" * 62)
    print(f"\n  Files scanned: {scanned}")
    print(f"  Files matched: {matched}")

    if not results:
        print("\n  ✅ No YARA matches found.\n")
        return

    for r in results:
        print(f"\n  {'─'*58}")
        print(f"  📄 {r['file']}")
        for m in r['matches']:
            severity = m.get('meta', {}).get('severity', 'unknown')
            print(f"    🔴 Rule: {m['rule']}  Severity: {severity}")
            if m['tags']:
                print(f"       Tags: {', '.join(m['tags'])}")
            desc = m.get('meta', {}).get('description', '')
            if desc:
                print(f"       {desc}")

    print(f"\n{'═'*62}")
    print(f"  Scan completed: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"{'═'*62}\n")


def main():
    args = sys.argv[1:]
    json_output = '--json' in args
    rules_dir = './rules/'

    # Parse --rules
    if '--rules' in args:
        idx = args.index('--rules')
        if idx + 1 < len(args):
            rules_dir = args[idx + 1]

    # Remaining args are paths
    paths = [a for a in args if not a.startswith('--') and a != rules_dir]
    if not paths:
        paths = DEFAULT_PATHS

    print_banner()

    if not YARA_AVAILABLE:
        print("  ⚠️  yara-python not installed. YARA scanning unavailable.")
        print("  Install with: pip install yara-python")
        print("  Skipping YARA scan.\n")
        sys.exit(0)

    rules = load_rules(rules_dir)
    if not rules:
        sys.exit(1)

    print(f"  Scanning: {', '.join(paths)}\n")
    results, scanned, matched = scan_paths(rules, paths)

    print_results(results, scanned, matched)

    if json_output:
        report = {
            'scanner': f'Rubedo YARA v{VERSION}',
            'hostname': socket.gethostname(),
            'scan_time': datetime.utcnow().isoformat(),
            'files_scanned': scanned,
            'files_matched': matched,
            'results': results,
        }
        fname = f"rubedo-yara-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json"
        with open(fname, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        print(f"  JSON report saved: {fname}")

    sys.exit(2 if matched > 0 else 0)


if __name__ == '__main__':
    main()
