"""
apihash - Windows API Hash Resolver

Resolve API hash constants found in shellcode and malware back to
their function names. Supports multiple hashing algorithms, builds
a local database from your system's DLLs, scans binaries for hash
constants, and exports results as JSON.

Usage:
    python apihash.py lookup 0x7C0DFCAA
    python apihash.py lookup 7c0dfcaa --algo ror13
    python apihash.py hash GetProcAddress
    python apihash.py hash kernel32.dll!GetProcAddress
    python apihash.py scan shellcode.bin
    python apihash.py scan malware.exe --section .text
    python apihash.py build
    python apihash.py build --dlls kernel32.dll ntdll.dll
    python apihash.py list-algorithms

Requirements:
    pip install pefile  (for database building and PE scanning)
"""

import math
import struct
import sys
import os
import json
import argparse
import zlib
from pathlib import Path
from collections import defaultdict

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


# ── hash algorithms ──────────────────────────────────────────
#
# Every function takes (func_name: str) or (module_name: str, func_name: str)
# and returns a 32-bit unsigned integer.

def _ror32(val, count):
    count = count % 32
    return ((val >> count) | (val << (32 - count))) & 0xFFFFFFFF


def _rol32(val, count):
    count = count % 32
    return ((val << count) | (val >> (32 - count))) & 0xFFFFFFFF


def ror13(func_name, **_):
    """ROR13 on ASCII function name. The simplest and most common variant."""
    h = 0
    for c in func_name.encode("ascii"):
        h = _ror32(h, 13)
        h = (h + c) & 0xFFFFFFFF
    return h


def ror13_msf(func_name, module_name="", **_):
    """Metasploit block_api style: ROR13 over Unicode module name bytes
    (uppercased) then ASCII function name bytes, as one continuous hash.
    This is the hash used by msfvenom payloads."""
    h = 0
    for b in module_name.upper().encode("utf-16-le"):
        h = _ror32(h, 13)
        h = (h + b) & 0xFFFFFFFF
    for b in func_name.encode("ascii"):
        h = _ror32(h, 13)
        h = (h + b) & 0xFFFFFFFF
    return h


def ror13_add(func_name, module_name="", **_):
    """ROR13 additive: hash module and function separately, then add.
    Used by some custom shellcode generators."""
    hm = 0
    for b in module_name.upper().encode("utf-16-le"):
        hm = _ror32(hm, 13)
        hm = (hm + b) & 0xFFFFFFFF
    hf = 0
    for b in func_name.encode("ascii"):
        hf = _ror32(hf, 13)
        hf = (hf + b) & 0xFFFFFFFF
    return (hm + hf) & 0xFFFFFFFF


def ror7(func_name, **_):
    """ROR7 on ASCII function name. Seen in some custom loaders."""
    h = 0
    for c in func_name.encode("ascii"):
        h = _ror32(h, 7)
        h = (h + c) & 0xFFFFFFFF
    return h


def djb2(func_name, **_):
    """Daniel J. Bernstein's hash. Initial value 5381, multiply by 33."""
    h = 5381
    for c in func_name.encode("ascii"):
        h = ((h * 33) + c) & 0xFFFFFFFF
    return h


def sdbm(func_name, **_):
    """SDBM hash. Used in the sdbm database library."""
    h = 0
    for c in func_name.encode("ascii"):
        h = (c + (h << 6) + (h << 16) - h) & 0xFFFFFFFF
    return h


def fnv1a_32(func_name, **_):
    """Fowler-Noll-Vo FNV-1a 32-bit."""
    h = 0x811C9DC5
    for c in func_name.encode("ascii"):
        h = h ^ c
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def jenkins_oaat(func_name, **_):
    """Jenkins one-at-a-time hash."""
    h = 0
    for c in func_name.encode("ascii"):
        h = (h + c) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h = h ^ (h >> 6)
    h = (h + (h << 3)) & 0xFFFFFFFF
    h = h ^ (h >> 11)
    h = (h + (h << 15)) & 0xFFFFFFFF
    return h


def crc32_hash(func_name, **_):
    """Standard CRC32."""
    return zlib.crc32(func_name.encode("ascii")) & 0xFFFFFFFF


def additive(func_name, **_):
    """Simple byte sum. Used in very basic shellcode."""
    h = 0
    for c in func_name.encode("ascii"):
        h = (h + c) & 0xFFFFFFFF
    return h


# algorithms that need module name to produce a meaningful hash
NEEDS_MODULE = {"ror13_msf", "ror13_add"}

# algorithms with high collision rates that produce noisy scan results;
# excluded from scan unless explicitly requested with --algo
NOISY_ALGOS = {"additive"}

ALGORITHMS = {
    "ror13":       ror13,
    "ror13_msf":   ror13_msf,
    "ror13_add":   ror13_add,
    "ror7":        ror7,
    "djb2":        djb2,
    "sdbm":        sdbm,
    "fnv1a":       fnv1a_32,
    "jenkins":     jenkins_oaat,
    "crc32":       crc32_hash,
    "additive":    additive,
}

ALGO_DESCRIPTIONS = {
    "ror13":       "Rotate right 13, ASCII (most common in shellcode)",
    "ror13_msf":   "Metasploit block_api: Unicode module + ASCII function",
    "ror13_add":   "Module hash + function hash added separately",
    "ror7":        "Rotate right 7, ASCII",
    "djb2":        "Daniel J. Bernstein's hash (seed 5381, mul 33)",
    "sdbm":        "SDBM database hash",
    "fnv1a":       "Fowler-Noll-Vo FNV-1a 32-bit",
    "jenkins":     "Jenkins one-at-a-time",
    "crc32":       "Standard CRC32",
    "additive":    "Simple byte sum",
}


# ── database ─────────────────────────────────────────────────

DEFAULT_DLLS = [
    "kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll",
    "ws2_32.dll", "wininet.dll", "winhttp.dll", "crypt32.dll",
    "bcrypt.dll", "ncrypt.dll", "shell32.dll", "ole32.dll",
    "oleaut32.dll", "gdi32.dll", "msvcrt.dll", "urlmon.dll",
    "dnsapi.dll", "netapi32.dll", "iphlpapi.dll", "shlwapi.dll",
    "psapi.dll", "dbghelp.dll", "cabinet.dll", "secur32.dll",
    "wtsapi32.dll", "mpr.dll", "version.dll", "setupapi.dll",
    "samlib.dll", "vaultcli.dll", "wlanapi.dll",
]

DB_VERSION = 2


def db_path():
    return Path(__file__).parent / "apihash_db.json"


def extract_exports(dll_path):
    """Extract named exports from a DLL using pefile."""
    try:
        pe = pefile.PE(str(dll_path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
        )
    except Exception:
        return []

    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                try:
                    name = exp.name.decode("ascii")
                    exports.append(name)
                except (UnicodeDecodeError, AttributeError):
                    pass
    pe.close()
    return exports


def build_database(dll_names=None, system_dir=None, verbose=True):
    """Build the hash database from DLLs on this system."""
    if not HAS_PEFILE:
        print("[!] pefile is required to build the database.")
        print("    pip install pefile")
        return None

    if dll_names is None:
        dll_names = DEFAULT_DLLS

    if system_dir is None:
        system_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"

    # {algo_name: {hex_hash: ["module!function", ...]}}
    db = {name: defaultdict(list) for name in ALGORITHMS}
    stats = {"dlls": 0, "functions": 0, "hashes": 0}

    for dll_name in dll_names:
        dll_path = system_dir / dll_name
        if not dll_path.exists():
            if verbose:
                print(f"  [-] {dll_name} not found, skipping")
            continue

        exports = extract_exports(dll_path)
        if not exports:
            if verbose:
                print(f"  [-] {dll_name}: no exports")
            continue

        stats["dlls"] += 1
        stats["functions"] += len(exports)

        if verbose:
            print(f"  [+] {dll_name}: {len(exports)} exports")

        for func_name in exports:
            for algo_name, algo_func in ALGORITHMS.items():
                try:
                    if algo_name in NEEDS_MODULE:
                        h = algo_func(func_name, module_name=dll_name)
                    else:
                        h = algo_func(func_name)
                    hex_h = format(h, "08x")
                    entry = f"{dll_name}!{func_name}"
                    if entry not in db[algo_name][hex_h]:
                        db[algo_name][hex_h].append(entry)
                        stats["hashes"] += 1
                except Exception:
                    pass

    result = {
        "version": DB_VERSION,
        "stats": stats,
        "hashes": {k: dict(v) for k, v in db.items()},
    }

    out = db_path()
    with open(out, "w") as f:
        json.dump(result, f, separators=(",", ":"))

    if verbose:
        print(f"\n[+] Database saved: {out}")
        print(f"    {stats['dlls']} DLLs, {stats['functions']} functions, "
              f"{stats['hashes']} hashes")

    return result


def load_database(auto_build=True):
    """Load the hash database, building it if it doesn't exist."""
    p = db_path()
    if p.exists():
        try:
            with open(p) as f:
                data = json.load(f)
            if data.get("version", 0) >= DB_VERSION:
                return data
            print("[*] Database version outdated, rebuilding...")
        except (json.JSONDecodeError, KeyError):
            print("[*] Database corrupted, rebuilding...")

    if not auto_build:
        return None

    print("[*] Building hash database (first run)...\n")
    return build_database()


# ── lookup ───────────────────────────────────────────────────

def lookup_hash(hash_val, db, algo_filter=None):
    """Look up a hash value in the database. Returns list of matches."""
    if isinstance(hash_val, str):
        hash_val = hash_val.lower().replace("0x", "").lstrip("0") or "0"
        hash_val = hash_val.zfill(8)
    else:
        hash_val = format(hash_val, "08x")

    matches = []
    hashes = db.get("hashes", {})

    algos = [algo_filter] if algo_filter else list(ALGORITHMS.keys())

    for algo in algos:
        algo_db = hashes.get(algo, {})
        if hash_val in algo_db:
            for entry in algo_db[hash_val]:
                matches.append({
                    "hash": f"0x{hash_val}",
                    "algorithm": algo,
                    "resolve": entry,
                })

    return matches


def compute_hashes(func_name, module_name=None):
    """Compute all hashes for a given function name."""
    results = {}
    for algo_name, algo_func in ALGORITHMS.items():
        try:
            if algo_name in NEEDS_MODULE:
                if module_name:
                    h = algo_func(func_name, module_name=module_name)
                    results[algo_name] = format(h, "08x")
            else:
                h = algo_func(func_name)
                results[algo_name] = format(h, "08x")
        except Exception:
            pass
    return results


# ── binary scanner ───────────────────────────────────────────

def extract_dwords(data):
    """Extract all unique 32-bit values from binary data."""
    dwords = set()
    for i in range(len(data) - 3):
        val = struct.unpack_from("<I", data, i)[0]
        if 0x1000 < val < 0xFFFFFF00:
            dwords.add(val)
    return dwords


def scan_pe_sections(filepath, section_filter=None):
    """Extract DWORDs from PE sections."""
    if not HAS_PEFILE:
        return scan_raw(filepath)

    try:
        pe = pefile.PE(filepath)
    except Exception:
        return scan_raw(filepath)

    results = []
    for section in pe.sections:
        name = section.Name.decode(errors="replace").rstrip("\x00")
        if section_filter and name != section_filter:
            continue

        data = section.get_data()
        dwords = extract_dwords(data)
        for dw in dwords:
            results.append({
                "value": dw,
                "section": name,
                "section_offset": None,
            })

    pe.close()
    return results


def scan_raw(filepath):
    """Extract DWORDs from a raw binary file."""
    with open(filepath, "rb") as f:
        data = f.read()
    dwords = extract_dwords(data)
    return [{"value": dw, "section": "raw", "section_offset": None} for dw in dwords]


def scan_binary(filepath, db, algo_filter=None, section_filter=None):
    """Scan a binary for API hash constants.

    High-collision algorithms (like additive) are excluded from scan
    results unless the user explicitly requests them with --algo.
    """
    candidates = scan_pe_sections(filepath, section_filter)

    matches = []
    seen = set()

    for candidate in candidates:
        hex_val = format(candidate["value"], "08x")
        if hex_val in seen:
            continue
        seen.add(hex_val)

        hits = lookup_hash(hex_val, db, algo_filter)
        if hits:
            for hit in hits:
                if not algo_filter and hit["algorithm"] in NOISY_ALGOS:
                    continue
                matches.append({
                    "hash": f"0x{hex_val}",
                    "section": candidate["section"],
                    "algorithm": hit["algorithm"],
                    "resolve": hit["resolve"],
                })

    matches.sort(key=lambda m: m["hash"])
    return matches


# ── CLI output ───────────────────────────────────────────────

def print_lookup(matches, hash_input):
    if not matches:
        print(f"[*] No matches for {hash_input}")
        print("    Try: apihash build --dlls <more dlls>")
        return

    print(f"[+] {len(matches)} match(es) for {hash_input}:\n")
    for m in matches:
        print(f"    {m['resolve']:<45} [{m['algorithm']}]")


def print_hashes(func_name, module_name, results):
    label = f"{module_name}!{func_name}" if module_name else func_name
    print(f"[+] Hashes for {label}:\n")
    for algo, h in results.items():
        desc = ALGO_DESCRIPTIONS.get(algo, "")
        print(f"    {algo:<12}  0x{h}    {desc}")

    if not module_name:
        print(f"\n[*] Module-dependent algorithms (ror13_msf, ror13_add) need")
        print(f"    the DLL name. Use: apihash hash kernel32.dll!{func_name}")


def print_scan(matches, filepath):
    if not matches:
        print(f"[*] No API hash constants found in {filepath}")
        return

    print(f"[+] {len(matches)} API hash(es) found in {filepath}:\n")
    print(f"    {'Hash':<14} {'Section':<10} {'Algorithm':<12} {'Resolved'}")
    print(f"    {'----':<14} {'-------':<10} {'---------':<12} {'--------'}")
    for m in matches:
        print(f"    {m['hash']:<14} {m['section']:<10} {m['algorithm']:<12} {m['resolve']}")


def print_algorithms():
    print("[*] Supported hashing algorithms:\n")
    for name, desc in ALGO_DESCRIPTIONS.items():
        needs = " (needs module name)" if name in NEEDS_MODULE else ""
        print(f"    {name:<12}  {desc}{needs}")


# ── CLI ──────────────────────────────────────────────────────

def cmd_lookup(args):
    db = load_database()
    if not db:
        return 1

    matches = lookup_hash(args.hash, db, args.algo)

    if args.json:
        print(json.dumps(matches, indent=2))
    else:
        print_lookup(matches, args.hash)
    return 0


SUBCOMMANDS = {"lookup", "hash", "scan", "build", "list-algorithms"}


def cmd_hash(args):
    target = args.function
    module_name = None

    if target in SUBCOMMANDS:
        print(f"[!] '{target}' is a command, not a function name.")
        print(f"    Did you mean: apihash {target}")
        return 1

    if "!" in target:
        module_name, func_name = target.split("!", 1)
    else:
        func_name = target

    results = compute_hashes(func_name, module_name)

    if args.json:
        out = {"function": func_name, "hashes": {k: f"0x{v}" for k, v in results.items()}}
        if module_name:
            out["module"] = module_name
        print(json.dumps(out, indent=2))
    else:
        print_hashes(func_name, module_name, results)
    return 0


def cmd_scan(args):
    if not os.path.isfile(args.file):
        print(f"[!] File not found: {args.file}")
        return 1

    db = load_database()
    if not db:
        return 1

    matches = scan_binary(args.file, db, args.algo, args.section)

    if args.json:
        print(json.dumps(matches, indent=2))
    else:
        print_scan(matches, args.file)
    return 0


def cmd_build(args):
    if not HAS_PEFILE:
        print("[!] pefile is required: pip install pefile")
        return 1

    dlls = args.dlls if args.dlls else None
    sysdir = Path(args.sysdir) if args.sysdir else None

    print("[*] Building hash database...\n")
    result = build_database(dll_names=dlls, system_dir=sysdir)

    if result and args.json:
        print(json.dumps(result["stats"], indent=2))
    return 0 if result else 1


def cmd_list_algorithms(args):
    if args.json:
        out = {name: {"description": desc, "needs_module": name in NEEDS_MODULE}
               for name, desc in ALGO_DESCRIPTIONS.items()}
        print(json.dumps(out, indent=2))
    else:
        print_algorithms()
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="apihash",
        description="Windows API Hash Resolver for shellcode and malware analysis",
    )
    parser.add_argument("--json", action="store_true", help="JSON output")
    sub = parser.add_subparsers(dest="command")

    # lookup
    p_lookup = sub.add_parser("lookup", help="resolve a hash to function name(s)")
    p_lookup.add_argument("hash", help="hash value (e.g. 0x7C0DFCAA or 7c0dfcaa)")
    p_lookup.add_argument("--algo", choices=ALGORITHMS.keys(), default=None,
                          help="filter by algorithm")

    # hash
    p_hash = sub.add_parser("hash", help="compute hashes for a function name")
    p_hash.add_argument("function",
                        help="function name, or module!function (e.g. kernel32.dll!GetProcAddress)")

    # scan
    p_scan = sub.add_parser("scan", help="scan a binary for API hash constants")
    p_scan.add_argument("file", help="PE or raw binary file to scan")
    p_scan.add_argument("--algo", choices=ALGORITHMS.keys(), default=None,
                        help="filter by algorithm")
    p_scan.add_argument("--section", default=None,
                        help="scan only this PE section (e.g. .text)")

    # build
    p_build = sub.add_parser("build", help="build the hash database from local DLLs")
    p_build.add_argument("--dlls", nargs="+", default=None,
                         help="specific DLLs to process (default: common malware-relevant DLLs)")
    p_build.add_argument("--sysdir", default=None,
                         help="system directory path (default: %%SystemRoot%%\\System32)")

    # list-algorithms
    sub.add_parser("list-algorithms", help="show supported hashing algorithms")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    commands = {
        "lookup": cmd_lookup,
        "hash": cmd_hash,
        "scan": cmd_scan,
        "build": cmd_build,
        "list-algorithms": cmd_list_algorithms,
    }

    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main() or 0)
