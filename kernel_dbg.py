#!/usr/bin/env python3
"""
kernel_dbg.py - Windows kernel / driver / crash-dump debugger frontend (Python)

Uses Microsoft Debugging Tools (cdb.exe / kd.exe / windbg.exe) as the engine and
adds driver and kernel inspection scripts. Suitable for:
  * live kernel debugging over KDNET, serial COM, or named pipe (QEMU serial/TCP)
  * offline kernel crash dumps (-z)
  * driver module inspection (!drvobj, lm, !irp, !devobj, !devhandles, !pool)
  * generic kernel memory reads (!dq, db) and breakpoints via WinDbg commands

Driver files themselves (.sys) can also be statically inventoried with
toolbelt.py scan-bin <driver.sys>.

QEMU serial kernel-debug recipe (dev only):
  guest: bcdedit /debug on
         bcdedit /dbgsettings serial debugport:2 baudrate:115200
  qemu:  -serial pipe:<pipe-path>   (or -serial tcp:<host>:5555,server=on,wait=off)
  then:  kernel_dbg.py --connect com:pipe,port=<pipe-path>,resets=0
         (or --connect net:port=50000,key=<KDNET key> from bcdedit /dbgsettings)
  other host (Linux): use a Windows VM/box with Debugging Tools running kd,
         or forward QEMU serial to a pipe consumed by kd on Windows.

Offline dump example:
  kernel_dbg.py --dump <dump-file> --out kdump_analysis.txt
"""
import argparse, os, subprocess, sys, shutil, textwrap, tempfile
from pathlib import Path

TOOLKIT_VERSION = "2.0.2"

HERE = Path(__file__).resolve().parent
def default_debugger_dirs():
    dirs = []
    for env in ("ProgramFiles(x86)", "ProgramFiles"):
        root = os.environ.get(env)
        if root:
            dirs.append(os.path.join(root, "Windows Kits", "10", "Debuggers", "x64"))
    system_drive = os.environ.get("SystemDrive")
    if system_drive:
        dirs.append(os.path.join(system_drive + os.sep, "Debuggers"))
    return dirs

def find_debugger(names=("cdb.exe", "kd.exe", "windbg.exe")):
    env = os.environ.get("DEBUGGERS_DIR")
    dirs = ([env] if env else []) + default_debugger_dirs()
    for d in dirs:
        if not d: continue
        p = Path(d)
        if p.is_file() and p.name.lower() in names:
            return str(p)
        for n in names:
            cand = p / n
            if cand.exists():
                return str(cand)
    for n in names:
        w = shutil.which(n)
        if w:
            return w
    return None

# Useful scripts (one command per line) for driver and kernel research
SCRIPTS = {
    "basic": [
        "!analyze -v",
        "vertarget",
        "lm",
        "k 30",
    ],
    "drivers": [
        "lm t n",
        "!drvobj \\Driver\\ndis 2",
        "!drvobj \\Driver\\tcpip 2",
        "!drvobj \\Driver\\afd 2",
        "!drvobj \\Driver\\netio 2",
        "!drvobj \\Driver\\fwpkclnt 2",
        "!irp",
    ],
    "memory": [
        "!address",
        "!vm",
        "!poolused 4",
        "!poolfind * 0x100",
        "!stacks 2",
    ],
    "crash": [
        "!analyze -v",
        "!irp",
        "lm",
        "k 40",
    ],
}

def run_script(args, script_lines):
    dbg = args.debugger or find_debugger()
    if not dbg:
        sys.exit("Debugging Tools not found (cdb.exe/kd.exe/windbg.exe). "
                 "Install 'Debugging Tools for Windows' or set DEBUGGERS_DIR.")
    fd, script_path = tempfile.mkstemp(prefix="kdscript_", suffix=".txt")
    os.close(fd)
    Path(script_path).write_text("\n".join(script_lines + [".logclose", "q"]) + "\n", encoding="utf-8")
    out_path = args.out or (str(Path("kernel_dbg.out").resolve()))
    log_path = str(Path(out_path).with_suffix(".log"))
    if script_lines and script_lines[-1].startswith(".logopen"):
        pass
    # prepend logopen
    final_script = [f'.logopen "{log_path}"'] + [l for l in script_lines if not l.startswith(".logopen")] + [".logclose", "q"]
    Path(script_path).write_text("\n".join(final_script) + "\n", encoding="utf-8")
    cmd = [dbg]
    if args.kind == "dump":
        cmd += ["-z", args.dump]
    elif args.kind == "connect":
        cmd += ["-k", args.connect]
    elif args.kind == "local":
        cmd += ["-kl"]
    elif args.kind == "kd":
        cmd += ["-k", args.connect]
        if dbg.lower().endswith("cdb.exe"):
            sys.stderr.write("note: live kernel normally requires kd.exe/windbg.exe, cdb works for dumps\n")
    cmd += ["-cf", script_path]
    print("[*] running:", " ".join(cmd))
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    try:
        os.unlink(script_path)
    except OSError: pass
    # print tail and save stdout
    Path(out_path).write_text(p.stdout, encoding="utf-8")
    print(p.stdout[-4000:])
    if os.path.exists(log_path):
        print(f"[*] log: {log_path}")
    print(f"[*] stdout saved: {out_path} (rc={p.returncode})")
    return p.returncode

def main():
    ap = argparse.ArgumentParser(description="Windows kernel/driver debugger frontend")
    ap.add_argument('--version', action='version', version=f'kernel_dbg.py {TOOLKIT_VERSION}')
    g = ap.add_mutually_exclusive_group(required=False)
    g.add_argument('--dump', help='offline kernel dump file to analyze with cdb -z')
    g.add_argument('--connect', help='KD transport (e.g. com:pipe,port=<pipe-path> or net:port=...,key=...)')
    g.add_argument('--local', action='store_true', help='attach to local kernel (-kl, requires bcdedit debug + admin)')
    ap.add_argument('--kind', choices=['dump', 'connect', 'local', 'kd'], help='explicit mode (normally inferred)')
    ap.add_argument('--script', choices=sorted(SCRIPTS), default='basic', help='built-in command script')
    ap.add_argument('--commands', action='append', default=[], help='extra WinDbg command(s), repeatable')
    ap.add_argument('--out', help='output base path for stdout/log')
    ap.add_argument('--debugger', help='path to cdb.exe/kd.exe/windbg.exe')
    ap.add_argument('--list-debuggers', action='store_true')
    args = ap.parse_args()
    if args.list_debuggers:
        for n in ('cdb.exe','kd.exe','windbg.exe'):
            print(n, find_debugger((n,)))
        return
    if args.dump:
        args.kind = args.kind or 'dump'
    elif args.connect:
        args.kind = args.kind or 'connect'
    elif args.local:
        args.kind = args.kind or 'local'
    if not args.kind:
        sys.exit('specify --dump/--connect/--local (or --list-debuggers)')
    lines = list(SCRIPTS.get(args.script, [])) + list(args.commands or [])
    sys.exit(run_script(args, lines))

if __name__ == '__main__':
    main()
