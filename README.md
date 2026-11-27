# apihash

Windows API Hash Resolver for Red Team and Blue Team.

Shellcode and malware hide their API calls behind hash constants. Red teamers need to generate these hashes. Blue teamers need to reverse them. This tool does both.

```
$ python apihash.py lookup 0x7C0DFCAA

    kernel32.dll!GetProcAddress                   [ror13]
```

## Why

Malware walks the PEB export table at runtime, hashing each function name and comparing it against a hardcoded constant. No plaintext strings, no imports, nothing for static analysis to catch.

If you're building shellcode, you need the hash. If you're analyzing it, you need the function name. Either way, you need this tool.

## Red Team

Generate hash constants for your shellcode:

```
$ python apihash.py hash kernel32.dll!VirtualAlloc
[+] Hashes for kernel32.dll!VirtualAlloc:

    ror13         0x91afca54
    ror13_msf     0xe553a458
    djb2          0xac861e29
    ...
```

Pick the algorithm, drop the constant into your loader.

## Blue Team

Found `cmp edx, 0x7C0DFCAA` in a malware sample? Resolve it:

```
$ python apihash.py lookup 0x7C0DFCAA

    kernel32.dll!GetProcAddress                   [ror13]
```

Scan an entire binary for API hash constants:

```
$ python apihash.py scan shellcode.bin

    Hash           Section    Algorithm    Resolved
    ----           -------    ---------    --------
    0x7c0dfcaa     .text      ror13        kernel32.dll!GetProcAddress
    0x0726774c     .text      ror13        kernel32.dll!LoadLibraryA
    0xe553a458     .text      ror13_msf    kernel32.dll!VirtualAlloc
    0x6174a599     .text      ror13_msf    ws2_32.dll!connect
```

Now you know exactly what APIs the shellcode resolves before you even run it.

## Setup

```
pip install pefile
python apihash.py build
```

No other dependencies. Python 3.8+. Single file, no installation.

The `build` command generates the hash database from the DLLs on your machine (31 DLLs, 13,000+ functions, 137,000+ hashes). Takes a few seconds.

## Commands

| Command | What it does |
|---------|-------------|
| `lookup <hash>` | Resolve a hash constant to function name + DLL + algorithm |
| `hash <function>` | Compute all hash values for a function name |
| `scan <file>` | Scan a PE or raw binary for API hash constants |
| `build` | Build the hash database from local system DLLs |
| `list-algorithms` | Show supported hashing algorithms |

All commands support `--json` for automation.

## Algorithms

| Algorithm | Description | Seen in |
|-----------|-------------|---------|
| `ror13` | Rotate right 13, ASCII function name | Most shellcode, CobaltStrike |
| `ror13_msf` | Unicode module + ASCII function, continuous | Metasploit `block_api` payloads |
| `ror13_add` | Module and function hashed separately, added | Custom loaders |
| `ror7` | Rotate right 7, ASCII | Custom shellcode |
| `djb2` | Bernstein hash (seed 5381, mul 33) | Various implants |
| `sdbm` | SDBM database hash | Various |
| `fnv1a` | Fowler-Noll-Vo FNV-1a 32-bit | Some packers |
| `jenkins` | Jenkins one-at-a-time | Some frameworks |
| `crc32` | Standard CRC32 | Some implants |
| `additive` | Simple byte sum | Basic shellcode |

## Usage examples

**Lookup with algorithm filter:**

```
$ python apihash.py lookup 0xa6ff6a53 --algo ror13_msf
```

**Compute hashes with module name** (required for ror13_msf and ror13_add):

```
$ python apihash.py hash kernel32.dll!GetProcAddress
```

**Compute function-only hashes:**

```
$ python apihash.py hash GetProcAddress
```

**Scan specific PE section:**

```
$ python apihash.py scan malware.exe --section .text
```

**JSON output:**

```
$ python apihash.py --json lookup 0x7C0DFCAA
$ python apihash.py --json scan shellcode.bin
```

**Build with specific DLLs:**

```
$ python apihash.py build --dlls kernel32.dll ntdll.dll ws2_32.dll
```

**Build from DLLs captured from another system:**

```
$ python apihash.py build --sysdir C:\captured_dlls\
```

## How API hashing works

Shellcode resolves functions at runtime through the PEB:

```
gs:[0x60] -> PEB -> Ldr -> InMemoryOrderModuleList -> kernel32.dll
  -> Export Directory -> walk each export name
  -> hash the name, compare with a hardcoded constant
  -> match -> that's the function address
```

No imports in the binary. No strings. Just a constant and a small hashing loop.

This tool precomputes hashes for every exported function across common Windows DLLs, so a lookup that takes minutes by hand takes milliseconds here.

## Covered DLLs

The default `build` processes 31 DLLs commonly used by malware and shellcode:

kernel32, ntdll, user32, advapi32, ws2_32, wininet, winhttp, crypt32, bcrypt, ncrypt, shell32, ole32, oleaut32, gdi32, msvcrt, urlmon, dnsapi, netapi32, iphlpapi, shlwapi, psapi, dbghelp, cabinet, secur32, wtsapi32, mpr, version, setupapi, samlib, vaultcli, wlanapi

Add more with `--dlls` or point to a different directory with `--sysdir`.

## License

MIT
