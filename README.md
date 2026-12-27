<div align="center">

<img src="assets/icon.png?v=2.0.2" width="112" alt="Tool Belt icon">

# 🧰 Tool Belt

### Windows binary, crash-dump, packet-capture and memory analysis toolkit

**Version 2.0.2** · Python 3.10+ · **Windows 10/11** & Linux host · single-file CLI

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux-0078D4?logo=windows&logoColor=white)](#-requirements)
[![Tests](https://img.shields.io/badge/Tests-21%20passing-2ea44f)](#-testing)
[![Version](https://img.shields.io/badge/Version-2.0.2-blue)](https://github.com/EclipseCanine/tool-belt/releases/tag/v2.0.2)
[![License](https://img.shields.io/badge/Use-Authorized%20Labs-informational)](#-safety--authorized-use)

*Fast, self-contained host-side tooling for PE files, crash dumps, packet captures, memory logs and heap observation tracking.*

</div>

![Tool Belt banner](assets/banner.png?v=2.0.2)

---

## 🗺️ Overview

<p align="center">
  <img src="assets/architecture.svg?v=2.0.2" alt="Tool Belt architecture" width="100%">
</p>

Tool Belt is a single-file Python command-line toolkit for triaging Windows binaries,
crash dumps, packet captures and memory-event logs. Core flows run on the Python
standard library; optional packages add deeper PE, disassembly, minidump and Frida
support. Every command is deterministic, script-friendly and documented in
`toolbelt.py list-tools`.

### ✅ Works on Windows

Tool Belt **runs on Windows 10 and Windows 11** with Python 3.10+ (as well as Linux).
The core toolkit has no platform-specific dependencies; `win_dbg.py` and
`kernel_dbg.py` are Windows-native utilities and `frida_hook.py` can run on a Windows
host against `frida-server`.

---

## 🧭 Common Workflows

<p align="center">
  <img src="assets/workflows.png?v=2.0.2" alt="Tool Belt workflows" width="100%">
</p>

## ✨ Feature Highlights

| Module | What it gives you |
|---|---|
| 🧱 **PE & static analysis** | Profile checks, PE inventory, wildcard signature scanning, VA ↔ RVA ↔ file-offset conversion, x64 disassembly, ASCII/UTF-16 strings, byte search, entropy and hashing |
| 💥 **Crash dump analysis** | Minidump exception classification, x64 stack unwinding via PE `.pdata`, address reference scanning and optional heap subsegment bitmap decoding |
| 🚀 **Packet capture triage** | Fast standard-library classic-pcap parser, UDP flow statistics, IPv4/IPv6 support and a scapy fallback |
| 🧠 **Memory lifecycle diagnostics** | Universal Memory Diagnostics (`memdiag`) parses JSONL or regex rules and tracks allocations, slots, frees, references, leaks, markers and exceptions |
| 🧩 **LFH slot-state model** | Built-in fixed-slot allocator model (`lfh`) with validation, allocate/free, list and hex bitmaps, JSON export and self-test |
| 🪟 **Windows debug utilities** | Guest-side ctypes debugger (`win_dbg.py`), kernel/crash-dump frontend (`kernel_dbg.py`) and Frida tracer wrapper (`frida_hook.py`) |
| 🧪 **Quality** | 21 automated tests, built-in self-test and clean CLI exit codes |

---

## 📦 Requirements

**Core (standard library only):** Python 3.10+

| Optional package | Enables |
|---|---|
| `pefile` | PE parsing, sections and RVAs (`scan-bin`, `rva`, `entropy`, `make-profile`) |
| `capstone` | x64 disassembly (`disasm`) |
| `minidump` | Minidump loading and memory access (`analyze-dump`, `dump-view`) |
| `scapy` | Fallback parser for non-classic packet captures (`pcap-stats`) |
| `frida` | Dynamic tracing wrapper (`frida_hook.py`) |

---

## 🚀 Quick Start

```bash
git clone <repository-url>
cd tool-belt

# Confirm installation
python3 toolbelt.py --version        # Tool Belt 2.0.2
python3 toolbelt.py selftest         # SELFTEST PASS
python3 toolbelt.py list-tools       # full command catalog

# Crash dump triage
python3 toolbelt.py analyze-dump memory.hdmp --frames 30

# Packet capture summary
python3 toolbelt.py pcap-stats capture.pcap

# PE inspection
python3 toolbelt.py scan-bin sample.dll --max-functions 20
python3 toolbelt.py rva sample.dll 0x1000 --size 32
python3 toolbelt.py disasm sample.dll 0x1000 --count 8

# LFH slot model self-test
python3 toolbelt.py lfh --test
```

Put PE files you are authorized to analyze in `binaries/` and describe them in
`profiles.json`, or generate a profile with `make-profile`.

---

## 🛠️ Command Reference

### Crash dump analysis

```bash
python3 toolbelt.py analyze-dump <dump> [--addr ADDR] [--subsegment ADDR] [--frames N]
python3 toolbelt.py dump-view <dump> <va> [--size BYTES]
```

| Command | Description |
|---|---|
| `analyze-dump` | Exception classification, PE `.pdata` stack unwind, address reference scan and optional subsegment bitmap |
| `dump-view` | Hexdump a virtual-address range from a minidump with ASCII sidebar |

### Packet capture

```bash
python3 toolbelt.py pcap-stats <pcap>
```

Fast classic-pcap parser supporting Ethernet, raw IP, Linux cooked VLAN-tagged IPv4/IPv6
UDP captures, with scapy fallback for unusual formats.

### PE & static analysis

| Command | Description |
|---|---|
| `profiles` | List configured build profiles |
| `check-bin <pe>` | SHA-256 match against profiles plus known RVA map |
| `scan-bin <pe>` | PE inventory: sections, imports, exception functions, driver flags |
| `rva <pe> <value>` | Convert VA / RVA / file offset, show section and hexdump |
| `disasm <pe> <value>` | Capstone x64 disassembly (`--raw`, `--count`, `--length`, `--base`) |
| `strings <file>` | Extract ASCII/UTF-16LE strings with PE RVA/VA/section annotation |
| `search-bytes <file> <pattern>` | Search hex, wildcard, `ascii:` or `utf16:` patterns with context |
| `sigscan <pe> <pattern>` | Wildcard byte-signature scan with RVA/VA context |
| `find-marker <file>` | Search dumps, PE files, pcaps or raw files for marker values |
| `file-hash <files...>` | SHA-256 / SHA-1 / MD5 + magic file-type detection (`--json`) |
| `entropy <file>` | Overall and per-PE-section entropy (`--json`, `--fail-high`) |
| `make-profile <pe> --name <n>` | Generate or update a `profiles.json` build entry |

### Memory lifecycle diagnostics

```bash
python3 toolbelt.py memdiag <file|glob|dir>... \
  [--preset auto|jsonl|all|none] [--rules rules.json] \
  [--min-severity INFO|LOW|MEDIUM|HIGH|CRITICAL] \
  [--json report.json] [--csv findings.csv] [--fail-on HIGH] [--quiet]
```

`memdiag` (aliases `umd`, `lifecycle`, `hlife`) parses JSONL event logs or custom regex
rules and reports memory-lifecycle findings as console text, JSON or CSV. A standalone
front-end lives in `h_analyser.py`.

### LFH slot-state model

```bash
python3 toolbelt.py lfh --slots 32 --alloc 0:Object_A --alloc 3:Object_B --free 3
python3 toolbelt.py lfh --demo
python3 toolbelt.py lfh --test
python3 toolbelt.py lfh --slots 8 --alloc 2:X --json
```

| Option | Meaning |
|---|---|
| `--slots N` | Number of LFH slots (default 32) |
| `--alloc INDEX[:LABEL]` | Allocate a slot, repeatable |
| `--free INDEX` | Free a slot, repeatable |
| `--demo` | Run the built-in example sequence |
| `--test` | Run the LFH validation self-test |
| `--json` | Print full state as JSON |
| `--quiet` | Suppress self-test output |

Example output:

```text
LFH SLOT STATE
---------------------------------------------
Slot 000 | USED | Object A
Slot 001 | FREE | -
Slot 002 | FREE | -
Slot 003 | FREE | -
Slot 004 | FREE | -
Slot 005 | FREE | -
Slot 006 | FREE | -
Slot 007 | USED | Object C
...
Bitmap: [1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, ...]
Hex:    0x00001081
```

<p align="center">
  <img src="assets/lfh.png?v=2.0.2" alt="LFH slot-state model" width="100%">
</p>

### Utilities

| Command | Description |
|---|---|
| `selftest` | Verify profiles, binaries, hashes and toolkit files |
| `list-tools` | Print full command and companion catalog |

Run `python3 toolbelt.py <command> --help` for detailed option help.

---

## 🧾 HeapScope — Observation Tracker

`heapscope.py` is an interactive SQLite-backed tracker for recording heap observations
during experiments (snapshots, allocations, cleanup, crash events and notes). Runs are
free-form names, not limited to a fixed list.

```bash
python3 heapscope.py                      # record a new observation
python3 heapscope.py list --run "my test"
python3 heapscope.py summary --run "my test"
python3 heapscope.py export json --run "my test" --output out.json
python3 heapscope.py export csv --output observations.csv
```

Options:

| Option | Meaning |
|---|---|
| `--db PATH` | Database file (default: `heapscope.db` beside the script) |
| `--run NAME` | Case-insensitive run filter for `list`, `summary`, `export` |
| `--output FILE` | Export destination (default: `heapscope_export.<fmt>`) |

Fields `subsegment`, `observed_slot` and `reference` are free-text; `free_slots` and
`occupied_slots` are validated non-negative integers.

---

## 🪟 Companion Tools

### `win_dbg.py` — Windows guest debugger

ctypes-only user-mode debugger that runs inside Windows with embedded Python 3 x64.

```bat
python win_dbg.py --pid 1200 --profile profiles.json ^
  --profile-name example_generic --module target.exe ^
  --bp target.exe:0x1000:entry ^
  --watch-ptr 0x1000 --ptr-ctx-offset 0x10 ^
  --log <log-file>

python win_dbg.py --list-processes
python win_dbg.py --list-windows
python win_dbg.py --window-title "Notepad" --module notepad.exe
python win_dbg.py --pid 1200 --find-marker 0xdeadbeef --scan-only
```

Supports attach by PID, image name or window title; launching processes under debug;
software breakpoints with single-step re-arm; hardware watchpoints across threads;
exception and register logging; and marker memory scans.

### `kernel_dbg.py` — Kernel / driver / crash-dump frontend

Drives Microsoft Debugging Tools (`cdb.exe`, `kd.exe`, `windbg.exe`) over KDNET, serial
or offline dumps.

```bat
python kernel_dbg.py --dump <dump-file> --script crash --out analysis.txt
python kernel_dbg.py --connect "net:port=50000,key=<YOUR_KDNET_KEY>" --script drivers
python kernel_dbg.py --list-debuggers
```

Built-in scripts: `basic`, `drivers`, `memory`, `crash`. Add arbitrary commands with
`--commands "!devobj <addr>"`.

### `frida_hook.py` — Frida dynamic tracer wrapper

Host-side wrapper for `frida-server` that hooks profile RVAs, logs arguments and return
values, traces small heap allocations and frees, watches pages and spawns GUI targets.

```bash
python frida_hook.py --host host:27042 --name target.exe \
  --profile profiles.json --profile-name example_generic \
  --module target.exe --rva 0x1000:EntryPoint \
  --heap-hook --size-max 0x40 --duration 30 --log frida.log
```

### `h_analyser.py` — Standalone UMD front-end

Runs the integrated Universal Memory Diagnostics analyzer without the extra commands:

```bash
python3 h_analyser.py run.jsonl --json report.json --csv findings.csv
```

---

## 🧪 Testing

```bash
python3 test_umd.py -v        # 8 UMD lifecycle/rule/self-tests
python3 test_toolkit.py -v    # 13 toolkit command/regression tests
python3 toolbelt.py selftest  # profile/hash/file verification
python3 toolbelt.py lfh --test
```

- `test_umd.py`: 8 passed
- `test_toolkit.py`: 11 passed, 2 skipped (optional sample binaries absent)
- `selftest`: `SELFTEST PASS`
- `lfh --test`: `LFH self-test: PASS`

Tests that need optional sample PE files skip cleanly when none are present.

---

<p align="center">
  <img src="assets/quality.png?v=2.0.2" alt="Tool Belt quality checks" width="100%">
</p>

## 📁 Repository Layout

```text
tool-belt/
├── toolbelt.py          # main toolkit (all subcommands)
├── h_analyser.py        # standalone UMD analyzer front-end
├── heapscope.py         # SQLite heap observation tracker
├── win_dbg.py           # Windows guest debugger (ctypes)
├── kernel_dbg.py        # kernel / driver / crash-dump frontend
├── frida_hook.py        # Frida dynamic tracer wrapper
├── profiles.json        # generic build-profile schema
├── test_umd.py          # UMD regression tests
├── test_toolkit.py      # toolkit regression tests
├── binaries/            # your own authorized PE files (gitignored)
├── assets/              # banner, icon and architecture diagram
├── docs/                # detailed usage notes
└── README.md
```

---

## 🛡️ Safety & Authorized Use

Tool Belt is intended for **authorized security research, lab environments, incident
response and education only**. Use it only on systems you own or have explicit written
permission to test. Debuggers, tracing tools and memory analysis can alter timing and
runtime state; always validate findings without instrumentation before drawing
conclusions.

---

<div align="center">

**Tool Belt 2.0.2** · built for fast, repeatable Windows binary analysis

</div>
