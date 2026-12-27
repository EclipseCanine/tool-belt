<div align="center">

# 🧰 Tool Belt

<img src="assets/icon.png" width="96" alt="Tool Belt icon">

**Version 2.0.1** · Windows binary, crash-dump and packet-capture analysis toolkit

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-0078D4?logo=windows&logoColor=white)](#requirements)
[![Tests](https://img.shields.io/badge/Tests-11%20passing-2ea44f)](#testing)
[![Version](https://img.shields.io/badge/Version-2.0.1-blue)](#)

A fast, self-contained host-side toolkit for Windows binary, crash-dump and packet-capture analysis.
Point it at any PE file, minidump or packet capture.

</div>

![Tool Belt banner](assets/banner.png)

<p align="center">
  <img src="assets/architecture.svg" alt="Tool Belt architecture" width="100%">
</p>

---

## ✨ Highlights

| Area | What you get |
|---|---|
| 🔍 **PE & static analysis** | PE inventory, signature and wildcard scanning, VA ↔ RVA ↔ file-offset conversion, x64 disassembly, ASCII/UTF-16 strings, byte search, entropy, hashing, profile generation |
| 💥 **Crash dump analysis** | Minidump exception classification, x64 stack unwinding via PE `.pdata`, address reference scan |
| 🚀 **Packet capture triage** | Fast standard-library classic-pcap parser, UDP flow statistics, IPv4/IPv6 support, scapy fallback |
| 🪟 **Windows utilities** | Guest-side ctypes debugger (`win_dbg.py`), kernel/driver/crash-dump frontend (`kernel_dbg.py`), Frida dynamic tracer wrapper (`frida_hook.py`) |
| 🧪 **Quality** | Automated regression tests and self-test |

---

## 📦 Requirements

- **Python 3.10+**
- Core tools: standard library only.
- Optional packages:
  - `pefile` — PE parsing (`scan-bin`, `rva`, `disasm`, `entropy`, `make-profile`)
  - `capstone` — disassembly (`disasm`)
  - `minidump` — dump analysis (`analyze-dump`, `dump-view`, dump `search-bytes`)
  - `scapy` — fallback pcap parser for non-classic formats (`pcap-stats`)
  - `frida` — dynamic tracing (`frida_hook.py`)

---

## 🚀 Quick Start

```bash
git clone <repository-url>
cd tool-belt

python3 toolbelt.py --version
python3 toolbelt.py selftest
python3 toolbelt.py list-tools

# Packet capture summary
python3 toolbelt.py pcap-stats capture.pcap

# Crash dump analysis
python3 toolbelt.py analyze-dump memory.hdmp --frames 30
```

Place extracted binaries you are authorized to analyze in `binaries/` and describe them in
`profiles.json` (or generate an entry with `make-profile`).

---

## 🛠️ Command Reference (`toolbelt.py`)

### Crash & dump analysis
| Command | Description |
|---|---|
| `analyze-dump <dump>` | Exception classification, PE `.pdata` stack unwind, optional `--addr` reference scan |
| `dump-view <dump> <va>` | Hexdump a virtual address from a minidump |

### Packet capture
| Command | Description |
|---|---|
| `pcap-stats <pcap>` | Fast flow summary: packet/UDP counts, payload bytes, top flows and port pairs |

### PE & static analysis
| Command | Description |
|---|---|
| `profiles` | List configured build profiles |
| `check-bin <pe>` | SHA-256 match against profiles and RVA map |
| `scan-bin <pe>` | PE inventory: sections, imports, exception functions, driver flags |
| `rva <pe> <value>` | Convert VA / RVA / file offset, show section and hexdump |
| `disasm <pe> <value>` | Capstone x64 disassembly (`--raw`, `--count`, `--length`) |
| `strings <file>` | Extract ASCII/UTF-16LE strings with PE RVA/VA/section annotation |
| `search-bytes <file> <pattern>` | Search hex / wildcard / `ascii:` / `utf16:` in PE, minidump or raw |
| `sigscan <pe> <pattern>` | Wildcard signature scan with RVA/VA context |
| `file-hash <files...>` | SHA-256 / SHA-1 / MD5 + magic file-type detection (`--json`) |
| `entropy <file>` | Overall and per-PE-section Shannon entropy (`--json`, `--fail-high`) |
| `make-profile <pe> --name <n>` | Generate/update a `profiles.json` entry (`--update`, `--copy`, `--module`) |
| `lfh [--slots N] [--alloc I[:LABEL]] [--free I] [--demo] [--test] [--json]` | LFH slot-state model: allocate/free slots, list/hex bitmap, validation and self-test |

### Utilities
| Command | Description |
|---|---|
| `selftest` | Verify profiles, binaries, hashes and toolkit files |
| `list-tools` | Full command/script catalog with descriptions |

Run `python3 toolbelt.py <command> --help` for every option.

---

## 🪟 Companion Tools

### `win_dbg.py` — Windows guest debugger (ctypes only)

Runs inside a Windows guest VM with embedded Python 3 x64 — no third-party packages.

```bat
python win_dbg.py --pid 1200 --profile profiles.json ^
  --profile-name example_generic --module target.exe ^
  --bp target.exe:0x1000:entry ^
  --watch-ptr 0x1000 --ptr-ctx-offset 0x10 ^
  --log <log-file>

python win_dbg.py --list-processes
python win_dbg.py --list-windows
python win_dbg.py --window-title "Notepad" --module notepad.exe
python win_dbg.py --launch notepad.exe --duration 30
```

Features: attach by PID / image name / window title, launch under debug, software breakpoints
(INT3 + single-step re-arm), hardware watchpoints (DR0–DR3 across threads), exception and
register logging.

### `kernel_dbg.py` — kernel / driver / crash-dump frontend

Drives Microsoft Debugging Tools (`cdb.exe` / `kd.exe` / `windbg.exe`) over KDNET, serial or dump.

```bat
python kernel_dbg.py --dump <dump-file> --script crash --out kdump.txt
python kernel_dbg.py --connect "net:port=50000,key=<YOUR_KDNET_KEY>" --script drivers
python kernel_dbg.py --list-debuggers
```

Built-in scripts: `basic`, `drivers`, `memory`, `crash`; add custom commands via
`--commands "!devobj <addr>"`.

### `frida_hook.py` — Frida dynamic tracer wrapper

Host-side wrapper for `frida-server`. Hooks profile RVAs, logs arguments and returns, traces
small `RtlAllocateHeap` / `RtlFreeHeap` allocations, watches pages and spawns GUI targets.

```bash
python frida_hook.py --host host:27042 --name target.exe \
  --profile profiles.json --profile-name example_generic \
  --module target.exe --rva 0x1000:EntryPoint \
  --heap-hook --size-max 0x40 --duration 30 --log frida.log
```

---

## 🧪 Testing

```bash
python3 test_toolkit.py -v
python3 toolbelt.py selftest
```

Tests needing optional sample binaries or captures skip cleanly when those files are absent.

---

## 📁 Repository Layout

```text
tool-belt/
├── toolbelt.py          # main toolkit (all subcommands)
├── win_dbg.py           # Windows guest debugger (ctypes)
├── kernel_dbg.py        # kernel / driver / dump frontend
├── frida_hook.py        # Frida dynamic tracer wrapper
├── profiles.json        # generic profile schema
├── binaries/            # place your own authorized PE files here (gitignored)
├── test_toolkit.py      # toolkit command regression tests
├── docs/
│   └── DETAILED-USAGE.md
├── assets/
└── README.md
```

> No vendor binaries are redistributed. Extract or provide only files you are authorized to analyze.

---

## 🛡️ Safety & Authorized Use

This toolkit is intended for **authorized security research, CTF/lab environments, incident
response and education only**. Use it only on systems you own or have explicit written
permission to test. Debuggers, Frida and analysis tools can alter timing and runtime state;
always validate findings without instrumentation before drawing conclusions.

---

<div align="center">
<sub>Built for fast, repeatable Windows binary analysis.</sub>
</div>
