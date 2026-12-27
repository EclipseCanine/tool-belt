#!/usr/bin/env python3
r"""
win_dbg.py - generic Windows user-mode Python debugger (services, GUI apps, any .exe/.dll)

Runs INSIDE a Windows guest (Python 3 x64, e.g. embeddable Python).
No external Python packages required: uses ctypes only.

Capabilities:
  - attach to any process by PID, image name or window title, or launch an app under debug
  - enumerate modules and compute base+RVA for profile breakpoints
  - software breakpoints (INT3) with single-step re-arm
  - hardware watchpoints (DR0..DR3) across all threads
  - exception/crash logging (code, address, module+offset) and register capture
  - JSON-lines event log and marker memory scan
  - generic profile JSON (see profiles.json)

Example:
  python win_dbg.py --pid 1200 --profile profiles.json --profile-name example_generic \
      --module target.exe --bp target.exe:0x1000:entry --log <log-file>

  python win_dbg.py --name notepad.exe ...
  python win_dbg.py --launch notepad.exe ...
  python win_dbg.py --watch-ptr 0x1000 --ptr-ctx-offset 0x10 ...

This is a debugging aid for local authorized VMs only. Validate findings without the debugger.
"""
import argparse, ctypes, json, os, struct, sys, time, threading
from ctypes import wintypes

TOOLKIT_VERSION = "2.0.1"

if os.name != 'nt':
    sys.stderr.write("win_dbg.py must be run on Windows (guest VM)\n")
    sys.exit(2)

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
try:
    user32 = ctypes.WinDLL('user32', use_last_error=True)
except Exception:
    user32 = None

# ---- constants -------------------------------------------------------------
DEBUG_ONLY_THIS_PROCESS = 0x00000002
DEBUG_PROCESS = 0x00000001
CREATE_NEW_CONSOLE = 0x00000010
TH32CS_SNAPPROCESS = 0x2
TH32CS_SNAPTHREAD = 0x4
TH32CS_SNAPMODULE = 0x8
TH32CS_SNAPMODULE32 = 0x10
PROCESS_ALL_ACCESS = 0x1F0FFF
THREAD_ALL_ACCESS = 0x1F03FF
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_DEBUG_EVENT = 1
CREATE_THREAD_DEBUG_EVENT = 2
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_THREAD_DEBUG_EVENT = 4
EXIT_PROCESS_DEBUG_EVENT = 5
LOAD_DLL_DEBUG_EVENT = 6
UNLOAD_DLL_DEBUG_EVENT = 7
OUTPUT_DEBUG_STRING_EVENT = 8
RIP_EVENT = 9
SINGLE_STEP_EXCEPTION = 0x80000004
BREAKPOINT_EXCEPTION = 0x80000003
STATUS_WX86_BREAKPOINT = 0x4000001F
STATUS_WX86_SINGLE_STEP = 0x4000001E

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                ('th32ProcessID', wintypes.DWORD), ('th32DefaultHeapID', ctypes.c_void_p),
                ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
                ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', wintypes.LONG),
                ('dwFlags', wintypes.DWORD), ('szExeFile', ctypes.c_char * 260)]

class THREADENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                ('th32ThreadID', wintypes.DWORD), ('th32OwnerProcessID', wintypes.DWORD),
                ('tpBasePri', wintypes.LONG), ('tpDeltaPri', wintypes.LONG),
                ('dwFlags', wintypes.DWORD)]

class MODULEENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD),
                ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD),
                ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.c_void_p),
                ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE),
                ('szModule', ctypes.c_char * 256), ('szExePath', ctypes.c_char * 260)]

class STARTUPINFOA(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('lpReserved', wintypes.LPSTR), ('lpDesktop', wintypes.LPSTR),
                ('lpTitle', wintypes.LPSTR), ('dwX', wintypes.DWORD), ('dwY', wintypes.DWORD),
                ('dwXSize', wintypes.DWORD), ('dwYSize', wintypes.DWORD), ('dwXCountChars', wintypes.DWORD),
                ('dwYCountChars', wintypes.DWORD), ('dwFillAttribute', wintypes.DWORD),
                ('dwFlags', wintypes.DWORD), ('wShowWindow', wintypes.WORD), ('cbReserved2', wintypes.WORD),
                ('lpReserved2', ctypes.c_void_p), ('hStdInput', wintypes.HANDLE), ('hStdOutput', wintypes.HANDLE),
                ('hStdError', wintypes.HANDLE)]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [('hProcess', wintypes.HANDLE), ('hThread', wintypes.HANDLE),
                ('dwProcessId', wintypes.DWORD), ('dwThreadId', wintypes.DWORD)]

class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_uint64), ('AllocationBase', ctypes.c_uint64),
                ('AllocationProtect', wintypes.DWORD), ('__alignment1', wintypes.DWORD),
                ('RegionSize', ctypes.c_uint64), ('State', wintypes.DWORD),
                ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD), ('__alignment2', wintypes.DWORD)]

# context offsets (x64 CONTEXT, 1232 bytes)
CX = dict(Rax=0x78, Rcx=0x80, Rdx=0x88, Rbx=0x90, Rsp=0x98, Rbp=0xa0, Rsi=0xa8, Rdi=0xb0,
          R8=0xb8, R9=0xc0, R10=0xc8, R11=0xd0, R12=0xd8, R13=0xe0, R14=0xe8, R15=0xf0,
          Rip=0xf8, EFlags=0x44, Dr0=0x48, Dr1=0x50, Dr2=0x58, Dr3=0x60, Dr6=0x68, Dr7=0x70)
CONTEXT_FULL = 0x10000B

# ---- API prototypes --------------------------------------------------------
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32)]
kernel32.Process32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32)]
kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
kernel32.Module32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32)]
kernel32.Module32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32)]
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.FlushInstructionCache.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t]
kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.SetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.DebugActiveProcess.argtypes = [wintypes.DWORD]
kernel32.DebugActiveProcessStop.argtypes = [wintypes.DWORD]
kernel32.WaitForDebugEvent.argtypes = [ctypes.c_void_p, wintypes.DWORD]
kernel32.ContinueDebugEvent.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CreateProcessA.argtypes = [wintypes.LPCSTR, wintypes.LPSTR, ctypes.c_void_p, ctypes.c_void_p,
                                    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCSTR,
                                    ctypes.POINTER(STARTUPINFOA), ctypes.POINTER(PROCESS_INFORMATION)]
kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION64), ctypes.c_size_t]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t

# ---- helpers ---------------------------------------------------------------
def enum_processes():
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    out=[]
    if snap == wintypes.HANDLE(-1).value: return out
    pe = PROCESSENTRY32(); pe.dwSize = ctypes.sizeof(pe)
    ok = kernel32.Process32First(snap, ctypes.byref(pe))
    while ok:
        out.append((pe.th32ProcessID, pe.szExeFile.decode(errors='ignore'), pe.th32ParentProcessID))
        ok = kernel32.Process32Next(snap, ctypes.byref(pe))
    kernel32.CloseHandle(snap)
    return out

def find_pids(name):
    lname = os.path.basename(name).lower()
    return [pid for pid, exe, _ in enum_processes() if exe.lower() == lname]

def enum_windows():
    """Return (hwnd, pid, title) for top-level windows (GUI targets)."""
    out = []
    if not user32:
        return out
    EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.GetWindowTextLengthA.argtypes = [wintypes.HWND]
    user32.GetWindowTextA.argtypes = [wintypes.HWND, wintypes.LPSTR, ctypes.c_int]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    def cb(hwnd, lparam):
        try:
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            n = user32.GetWindowTextLengthA(hwnd)
            buf = ctypes.create_string_buffer(n + 2)
            user32.GetWindowTextA(hwnd, buf, n + 1)
            title = buf.value.decode(errors='ignore')
            out.append((hwnd, pid.value, title))
        except Exception:
            pass
        return True
    try:
        user32.EnumWindows(EnumProc(cb), 0)
    except Exception:
        pass
    return out

def find_pids_by_window(title_substr):
    ls = title_substr.lower()
    pids = []
    for hwnd, pid, title in enum_windows():
        if ls in (title or '').lower():
            if pid not in pids:
                pids.append(pid)
    return pids

def enum_threads(pid):
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    out=[]
    if snap == wintypes.HANDLE(-1).value: return out
    te = THREADENTRY32(); te.dwSize = ctypes.sizeof(te)
    ok = kernel32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            out.append(te.th32ThreadID)
        ok = kernel32.Thread32Next(snap, ctypes.byref(te))
    kernel32.CloseHandle(snap)
    return out

def enum_modules(pid):
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    out=[]
    if snap == wintypes.HANDLE(-1).value: return out
    me = MODULEENTRY32(); me.dwSize = ctypes.sizeof(me)
    ok = kernel32.Module32First(snap, ctypes.byref(me))
    while ok:
        out.append({'name': me.szModule.decode(errors='ignore'),
                    'path': me.szExePath.decode(errors='ignore'),
                    'base': me.modBaseAddr or 0,
                    'size': me.modBaseSize})
        ok = kernel32.Module32Next(snap, ctypes.byref(me))
    kernel32.CloseHandle(snap)
    return out

class Debugger:
    def __init__(self, args, profile):
        self.args = args
        self.profile = profile
        self.pid = None
        self.hproc = None
        self.modules = {}
        self.sw_bps = {}   # addr -> {orig, name}
        self.next_bp_id = 0
        self.pending_single_step = None
        self.watch_addr = None
        self.logf = open(args.log, 'a', bufsize=1) if args.log else None
        self.lock = threading.Lock()
        self.hw_watch_regs = [0,0,0,0]
        self.watch_size = 8
        self.ctx_buf = kernel32.VirtualAlloc(None, 0x1000, 0x3000, 0x04)  # MEM_COMMIT|RESERVE, PAGE_RW
        if not self.ctx_buf:
            raise OSError('VirtualAlloc ctx failed')

    def log(self, s):
        line = f"{time.strftime('%H:%M:%S')}.{int(time.time()*1000)%1000:03d} {s}"
        print(line, flush=True)
        if self.logf:
            self.logf.write(line + "\n"); self.logf.flush()

    def read_mem(self, addr, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(self.hproc, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)) or got.value == 0:
            return None
        return buf.raw[:got.value]

    def write_mem(self, addr, data):
        got = ctypes.c_size_t(0)
        ok = kernel32.WriteProcessMemory(self.hproc, ctypes.c_void_p(addr), data, len(data), ctypes.byref(got))
        return bool(ok and got.value == len(data))

    def ctx_read(self, tid, field):
        h = kernel32.OpenThread(THREAD_ALL_ACCESS, False, tid)
        if not h: return None
        try:
            buf = (ctypes.c_byte * 0x500).from_address(self.ctx_buf)
            ctypes.memset(self.ctx_buf, 0, 0x500)
            struct.pack_into('<I', buf, 0x30, CONTEXT_FULL)
            if not kernel32.GetThreadContext(h, ctypes.c_void_p(self.ctx_buf)): return None
            off = CX[field]
            return struct.unpack_from('<Q', bytes(buf), off)[0]
        finally:
            kernel32.CloseHandle(h)

    def ctx_write(self, tid, field, val):
        h = kernel32.OpenThread(THREAD_ALL_ACCESS, False, tid)
        if not h: return False
        try:
            buf = (ctypes.c_byte * 0x500).from_address(self.ctx_buf)
            ctypes.memset(self.ctx_buf, 0, 0x500)
            struct.pack_into('<I', buf, 0x30, CONTEXT_FULL)
            if not kernel32.GetThreadContext(h, ctypes.c_void_p(self.ctx_buf)): return False
            off = CX[field]
            ctypes.memmove(self.ctx_buf + off, struct.pack('<Q', val), 8)
            return bool(kernel32.SetThreadContext(h, ctypes.c_void_p(self.ctx_buf)))
        finally:
            kernel32.CloseHandle(h)

    def resolve_module(self, modname):
        for m in enum_modules(self.pid):
            if m['name'].lower() == modname.lower():
                return m
        return None

    def arm_sw_bp(self, mod, rva, name):
        m = self.resolve_module(mod)
        if not m:
            self.log(f"WARN module not found for bp: {mod}")
            return
        addr = m['base'] + rva
        b = self.read_mem(addr, 1)
        if not b:
            self.log(f"WARN cannot read bp at {addr:#x}")
            return
        orig = b[0]
        if orig == 0xCC:
            self.sw_bps[addr] = {'orig': orig, 'name': name, 'mod': mod, 'rva': rva}
            return
        if self.write_mem(addr, b'\xCC'):
            kernel32.FlushInstructionCache(self.hproc, ctypes.c_void_p(addr), 1)
            self.sw_bps[addr] = {'orig': orig, 'name': name, 'mod': mod, 'rva': rva}
            self.log(f"SWBP {name} {mod}+{rva:#x} @ {addr:#x} (orig={orig:02x})")
        else:
            self.log(f"WARN write bp failed {addr:#x}")

    def rearm_all_sw_bps(self):
        for addr, info in self.sw_bps.items():
            self.write_mem(addr, b'\xCC')
            kernel32.FlushInstructionCache(self.hproc, ctypes.c_void_p(addr), 1)

    def arm_hw_watch_all_threads(self, addr, size=8):
        self.watch_addr = addr
        self.watch_size = size
        dr7 = 0x1 | (0x1 << 16) | (0x2 << 18)  # L0=1, RW0=write, LEN0=8 bytes
        self.hw_watch_regs[0] = addr
        threads = enum_threads(self.pid)
        for tid in threads:
            h = kernel32.OpenThread(THREAD_ALL_ACCESS, False, tid)
            if not h: continue
            try:
                buf = (ctypes.c_byte * 0x500).from_address(self.ctx_buf)
                ctypes.memset(self.ctx_buf, 0, 0x500)
                struct.pack_into('<I', buf, 0x30, CONTEXT_FULL)
                if not kernel32.GetThreadContext(h, ctypes.c_void_p(self.ctx_buf)):
                    continue
                ctypes.memmove(self.ctx_buf + CX['Dr0'], struct.pack('<Q', addr), 8)
                ctypes.memmove(self.ctx_buf + CX['Dr7'], struct.pack('<Q', dr7), 8)
                ctypes.memmove(self.ctx_buf + CX['Dr6'], struct.pack('<Q', 0), 8)
                kernel32.SetThreadContext(h, ctypes.c_void_p(self.ctx_buf))
            finally:
                kernel32.CloseHandle(h)
        self.log(f"HW watch armed DR0={addr:#x} size={size} on {len(threads)} threads")

    def disarm_hw_watch_all_threads(self):
        for tid in enum_threads(self.pid):
            h = kernel32.OpenThread(THREAD_ALL_ACCESS, False, tid)
            if not h: continue
            try:
                buf = (ctypes.c_byte * 0x500).from_address(self.ctx_buf)
                ctypes.memset(self.ctx_buf, 0, 0x500)
                struct.pack_into('<I', buf, 0x30, CONTEXT_FULL)
                if kernel32.GetThreadContext(h, ctypes.c_void_p(self.ctx_buf)):
                    ctypes.memmove(self.ctx_buf + CX['Dr0'], struct.pack('<Q', 0), 8)
                    ctypes.memmove(self.ctx_buf + CX['Dr7'], struct.pack('<Q', 0), 8)
                    ctypes.memmove(self.ctx_buf + CX['Dr6'], struct.pack('<Q', 0), 8)
                    kernel32.SetThreadContext(h, ctypes.c_void_p(self.ctx_buf))
            finally:
                kernel32.CloseHandle(h)

    def regs(self, tid):
        h = kernel32.OpenThread(THREAD_ALL_ACCESS, False, tid)
        if not h: return None
        try:
            buf = (ctypes.c_byte * 0x500).from_address(self.ctx_buf)
            ctypes.memset(self.ctx_buf, 0, 0x500)
            struct.pack_into('<I', buf, 0x30, CONTEXT_FULL)
            if not kernel32.GetThreadContext(h, ctypes.c_void_p(self.ctx_buf)): return None
            raw = bytes(buf)
            return {k: struct.unpack_from('<Q', raw, off)[0] for k, off in CX.items()}
        finally:
            kernel32.CloseHandle(h)

    def set_reg(self, tid, field, val):
        h = kernel32.OpenThread(THREAD_ALL_ACCESS, False, tid)
        if not h: return False
        try:
            buf = (ctypes.c_byte * 0x500).from_address(self.ctx_buf)
            ctypes.memset(self.ctx_buf, 0, 0x500)
            struct.pack_into('<I', buf, 0x30, CONTEXT_FULL)
            if not kernel32.GetThreadContext(h, ctypes.c_void_p(self.ctx_buf)): return False
            ctypes.memmove(self.ctx_buf + CX[field], struct.pack('<Q', val), 8)
            return bool(kernel32.SetThreadContext(h, ctypes.c_void_p(self.ctx_buf)))
        finally:
            kernel32.CloseHandle(h)

    def scan_marker(self, marker, limit=100):
        try:
            m = int(marker, 0)
        except Exception:
            m = 0xdeadbeef
        pats = []
        for w in (4, 8):
            if m < (1 << (8*w)):
                b = m.to_bytes(w, 'little')
                pats.append((f'LE{w*8}', b))
                b2 = m.to_bytes(w, 'big')
                if b2 != b: pats.append((f'BE{w*8}', b2))
        a = 0
        hits = 0
        mbi = MEMORY_BASIC_INFORMATION64()
        while kernel32.VirtualQueryEx(self.hproc, ctypes.c_void_p(a), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            base = mbi.BaseAddress; size = mbi.RegionSize
            if mbi.State == 0x1000 and size and size < 0x4000000 and (mbi.Protect & 0x100) == 0 and (mbi.Protect & 0x01) == 0:
                try:
                    d = self.read_mem(base, size)
                    if d:
                        for name, pat in pats:
                            off = 0
                            while True:
                                j = d.find(pat, off)
                                if j < 0: break
                                self.log(f"MARKER {marker} VA={base+j:#x} pat={name} ctx={d[max(0,j-8):j+len(pat)+8].hex()}")
                                hits += 1; off = j + 1
                                if hits >= limit: return
                except Exception:
                    pass
            nxt = base + size
            if nxt <= a or nxt > 0x7fffffffffff: break
            a = nxt
        self.log(f"marker scan done hits={hits}")

    def attach(self):
        if self.args.launch:
            si = STARTUPINFOA(); si.cb = ctypes.sizeof(si)
            pi = PROCESS_INFORMATION()
            cmd = self.args.launch
            if not kernel32.CreateProcessA(None, ctypes.create_string_buffer(cmd.encode()),
                                           None, None, False, DEBUG_ONLY_THIS_PROCESS,
                                           None, None, ctypes.byref(si), ctypes.byref(pi)):
                raise OSError(f"CreateProcessA failed: {ctypes.GetLastError()}")
            self.pid = pi.dwProcessId
            self.log(f"launched pid={self.pid} cmd={cmd}")
        else:
            pid = self.args.pid
            if not pid and self.args.name:
                pids = find_pids(self.args.name)
                if not pids:
                    raise SystemExit(f"process not found: {self.args.name}")
                pid = pids[0]
            if not pid and getattr(self.args, 'window_title', None):
                pids = find_pids_by_window(self.args.window_title)
                if not pids:
                    raise SystemExit(f"no window matching: {self.args.window_title}")
                pid = pids[0]
                self.log(f"window-title match pid={pid}")
            if not pid:
                raise SystemExit("need --pid or --name or --launch")
            self.pid = pid
            scan_only = bool(getattr(self.args, 'scan_only', False) and getattr(self.args, 'find_marker', None))
            if not scan_only:
                if not kernel32.DebugActiveProcess(pid):
                    raise OSError(f"DebugActiveProcess({pid}) failed err={ctypes.GetLastError()}")
                self.log(f"attached pid={self.pid}")
            else:
                self.log(f"scan-only pid={self.pid} (debugger not attached)")
        self.hproc = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, self.pid)
        if not self.hproc:
            raise OSError('OpenProcess failed')
        if getattr(self.args, 'find_marker', None):
            self.scan_marker(self.args.find_marker, getattr(self.args, 'marker_limit', 100))
            if getattr(self.args, 'scan_only', False):
                raise SystemExit(0)

    def setup_from_profile_and_args(self):
        # profile is dict for a module; args.bp can be mod:rva:name or rva with module
        mods = {}
        if self.args.profile_name and self.profile:
            prof = self.profile.get('profiles',{}).get(self.args.profile_name,{})
            for mod, rvamap in prof.get('rvas',{}).items():
                if self.args.module and mod.lower() != self.args.module.lower():
                    continue
                for name, rva in rvamap.items():
                    if isinstance(rva, int):
                        mods[(mod, rva)] = name
        for spec in self.args.bp or []:
            parts = spec.split(':')
            if len(parts) == 2:
                mod, rva = parts
                mods[(mod, int(rva,0))] = f"bp_{mod}_{rva}"
            elif len(parts) == 3:
                mod, rva, name = parts
                mods[(mod, int(rva,0))] = name
            else:
                print(f"bad --bp spec {spec}; use mod:rva[:name]", file=sys.stderr)
        for (mod, rva), name in mods.items():
            self.arm_sw_bp(mod, rva, name)
        for spec in self.args.watch or []:
            mod, rva, reg = (spec.split(':') + ['r8'])[:3]
            self.watch_specs = getattr(self, 'watch_specs', [])
            self.watch_specs.append((mod, int(rva,0), reg.lower()))
        if self.args.watch_ptr and self.args.ptr_ctx_offset:
            self.watch_specs = getattr(self, 'watch_specs', [])
            self.watch_specs.append((self.args.module or '', int(self.args.watch_ptr,0),
                                     f"ctx+{self.args.ptr_ctx_offset}"))

    def handle_breakpoint(self, pid, tid):
        rip = self.ctx_read(tid, 'Rip')
        addr = rip - 1
        info = self.sw_bps.get(addr)
        if not info:
            # unknown breakpoint
            return DBG_EXCEPTION_NOT_HANDLED
        # restore original byte and rewind RIP
        self.write_mem(addr, bytes([info['orig']]))
        kernel32.FlushInstructionCache(self.hproc, ctypes.c_void_p(addr), 1)
        self.set_reg(tid, 'Rip', addr)
        r = self.regs(tid) or {}
        self.log(f"BP {info['name']} {info['mod']}+{info['rva']:#x} tid={tid} "
                 f"rip={r.get('Rip',0):#x} rcx={r.get('Rcx',0):#x} rdx={r.get('Rdx',0):#x} "
                 f"r8={r.get('R8',0):#x} r9={r.get('R9',0):#x}")
        # watch specs: if this bp has ctx off, read H and arm watch
        for (mod, rva, reg) in getattr(self, 'watch_specs', []):
            if rva == info['rva'] and info['mod'].lower() == mod.lower():
                if reg.startswith('ctx+'):
                    off = int(reg.split('+')[1], 0)
                    base = r.get('Rcx',0)
                    h = self.read_mem(base+off, 8)
                    if h:
                        H = struct.unpack('<Q', h)[0]
                        self.log(f"PTR_FROM_CTX H={H:#x} (ctx={base:#x}+{off:#x})")
                        if H:
                            self.arm_hw_watch_all_threads(H, 8)
                else:
                    val = r.get(reg.upper(),0)
                    if val:
                        self.log(f"WATCH_FROM_REG {reg}={val:#x}")
                        self.arm_hw_watch_all_threads(val, 8)
        # single-step to reinsert
        self.pending_single_step = (addr, tid)
        ef = self.ctx_read(tid, 'EFlags') or 0
        self.set_reg(tid, 'EFlags', ef | 0x100)
        return DBG_CONTINUE

    def run(self):
        self.attach()
        self.setup_from_profile_and_args()
        self.log(f"debugger running pid={self.pid}")
        evbuf = ctypes.create_string_buffer(0x400)
        deadline = time.time() + (self.args.duration or 1e9)
        while time.time() < deadline:
            if not kernel32.WaitForDebugEvent(ctypes.byref(evbuf), 1000):
                continue
            raw = evbuf.raw
            code, pid, tid = struct.unpack_from('<III', raw, 0)
            ev = struct.unpack_from('<I', raw, 16)[0] if code == 1 else None
            # debug event union starts at offset 16 on x64
            if code == CREATE_THREAD_DEBUG_EVENT:
                # arm watch on new thread if armed
                if self.watch_addr:
                    h = kernel32.OpenThread(THREAD_ALL_ACCESS, False, tid)
                    if h:
                        try:
                            buf = (ctypes.c_byte * 0x500).from_address(self.ctx_buf)
                            ctypes.memset(self.ctx_buf, 0, 0x500)
                            struct.pack_into('<I', buf, 0x30, CONTEXT_FULL)
                            if kernel32.GetThreadContext(h, ctypes.c_void_p(self.ctx_buf)):
                                dr7 = 0x1 | (0x1 << 16) | (0x2 << 18)
                                ctypes.memmove(self.ctx_buf + CX['Dr0'], struct.pack('<Q', self.watch_addr), 8)
                                ctypes.memmove(self.ctx_buf + CX['Dr7'], struct.pack('<Q', dr7), 8)
                                kernel32.SetThreadContext(h, ctypes.c_void_p(self.ctx_buf))
                        finally: kernel32.CloseHandle(h)
                self.log(f"CREATE_THREAD tid={tid}")
                kernel32.ContinueDebugEvent(pid, tid, DBG_CONTINUE)
                continue
            if code == EXCEPTION_DEBUG_EVENT:
                exc_code = struct.unpack_from('<I', raw, 16)[0]
                exc_flags = struct.unpack_from('<I', raw, 20)[0]
                exc_addr = struct.unpack_from('<Q', raw, 32)[0]
                first_chance = struct.unpack_from('<I', raw, 16+0x98)[0] if len(raw) > 16+0x9c else 0
                if exc_code in (BREAKPOINT_EXCEPTION, STATUS_WX86_BREAKPOINT):
                    st = self.handle_breakpoint(pid, tid)
                    kernel32.ContinueDebugEvent(pid, tid, st)
                    continue
                if exc_code in (SINGLE_STEP_EXCEPTION, STATUS_WX86_SINGLE_STEP):
                    if self.pending_single_step and self.pending_single_step[1] == tid:
                        addr = self.pending_single_step[0]
                        self.pending_single_step = None
                        # restore int3 after stepping
                        self.write_mem(addr, b'\xCC')
                        kernel32.FlushInstructionCache(self.hproc, ctypes.c_void_p(addr), 1)
                        ef = self.ctx_read(tid, 'EFlags') or 0
                        self.set_reg(tid, 'EFlags', ef & ~0x100)
                    else:
                        r = self.regs(tid) or {}
                        if r.get('Dr6',0) & 0xf:
                            self.log(f"HW_WATCH_HIT tid={tid} rip={r.get('Rip',0):#x} "
                                     f"dr6={r.get('Dr6',0):#x} addr={self.watch_addr:#x}")
                            if self.watch_addr:
                                hm = self.read_mem(self.watch_addr, 16)
                                self.log(f"  Hmem={hm.hex() if hm else 'null'}")
                            ctypes.memmove(self.ctx_buf + CX['Dr6'], struct.pack('<Q',0), 8)
                            # clear dr6 in current thread context
                            self.set_reg(tid, 'Dr6', 0)
                    kernel32.ContinueDebugEvent(pid, tid, DBG_CONTINUE)
                    continue
                self.log(f"EXCEPTION code={exc_code:#x} addr={exc_addr:#x} tid={tid} first={first_chance}")
                kernel32.ContinueDebugEvent(pid, tid, DBG_EXCEPTION_NOT_HANDLED)
                continue
            if code == EXIT_PROCESS_DEBUG_EVENT:
                self.log(f"EXIT_PROCESS pid={pid}")
                kernel32.ContinueDebugEvent(pid, tid, DBG_CONTINUE)
                break
            kernel32.ContinueDebugEvent(pid, tid, DBG_CONTINUE)
        try:
            kernel32.DebugActiveProcessStop(self.pid)
        except Exception:
            pass
        self.log("debugger done")

def load_profile(path, name):
    if not path or not os.path.exists(path) or not name:
        return None
    try:
        return json.loads(open(path, 'r', encoding='utf-8').read())
    except Exception as e:
        print(f"profile load err: {e}", file=sys.stderr)
        return None

def main():
    ap = argparse.ArgumentParser(description="Generic Windows user-mode Python debugger")
    ap.add_argument('--version', action='version', version=f'win_dbg.py {TOOLKIT_VERSION}')
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--pid', type=int)
    g.add_argument('--name')
    g.add_argument('--window-title', help='attach to PID owning a top-level window whose title contains text')
    g.add_argument('--launch', help='launch an EXE or GUI app under debug (e.g. notepad.exe)')
    ap.add_argument('--profile')
    ap.add_argument('--profile-name')
    ap.add_argument('--module', default='')
    ap.add_argument('--bp', action='append', help='mod:rva[:name] software breakpoint (repeatable)')
    ap.add_argument('--watch', action='append', help='mod:rva[:reg] at bp, arm hw watch on reg value')
    ap.add_argument('--watch-ptr')
    ap.add_argument('--ptr-ctx-offset', type=lambda x:int(x,0), default=0,
                    help='offset in RCX containing a pointer to watch at --watch-ptr bp')
    ap.add_argument('--duration', type=float, default=0)
    ap.add_argument('--log')
    ap.add_argument('--find-marker', help='scan process readable memory for a marker value')
    ap.add_argument('--marker-limit', type=int, default=100)
    ap.add_argument('--scan-only', action='store_true', help='with --find-marker, scan and exit without debugging')
    ap.add_argument('--list-processes', action='store_true')
    ap.add_argument('--list-windows', action='store_true')
    args = ap.parse_args()
    if args.list_processes:
        for pid, exe, ppid in enum_processes():
            print(pid, ppid, exe)
        return
    if args.list_windows:
        for hwnd, pid, title in enum_windows():
            print(f"{pid:8d} {hwnd:#x} {title}")
        return
    prof = load_profile(args.profile, args.profile_name) if args.profile else None
    d = Debugger(args, prof)
    try:
        d.run()
    except KeyboardInterrupt:
        d.log('interrupted')

if __name__ == '__main__':
    main()
