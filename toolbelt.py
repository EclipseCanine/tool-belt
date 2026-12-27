#!/usr/bin/env python3
"""

toolbelt.py - Tool Belt v2.0.1 (Windows binary, capture and memory analysis)

Host-side toolkit for general Windows binary, crash-dump, packet-capture and
memory-lifecycle analysis. Works with arbitrary PE targets, minidumps, packet
captures and structured event logs.

Run with a Python environment that provides optional packages such as pefile,
capstone, minidump and scapy when those features are needed.

Subcommands:
  profiles                     list build profiles
  check-bin <pe>               verify profile/hash and list RVAs
  scan-bin <pe>                generic PE inventory: sections, imports,
                               exception functions and driver information
  analyze-dump <dump>          exception, stack, address references and heap bitmap
  dump-view <dump> <va>        hexdump virtual address from a dump
  pcap-stats <pcap>            fast UDP flow summary of a packet capture
  find-marker <file>           search a marker value in dump/PE/pcap/raw data
  memdiag/umd <logs...>        Universal Memory Diagnostics lifecycle analyzer
  rva <pe> <value>             convert PE VA / RVA / file offset, show section
  disasm <pe> <value>          capstone x64 disassembly at VA/RVA/offset
  strings <file>               extract ASCII and UTF-16LE strings
  search-bytes <file> <pat>    wildcard/hex/ascii search in PE, dump or raw file
  file-hash <files...>         SHA-256/SHA-1/MD5 + file type detection
  entropy <file>               overall and per-PE-section Shannon entropy
  make-profile <pe>            generate/update profiles.json from a PE
  lfh [options]                LFH slot-state model (allocate/free/bitmap)
  list-tools                   catalog of every tool

Profiles are in profiles.json next to this script.
"""
import argparse, json, os, re, struct, sys, csv, datetime
from pathlib import Path

TOOLKIT_VERSION = "2.0.1"
TOOLKIT_NAME = "Tool Belt"

HERE = Path(__file__).resolve().parent
DEFAULT_PROFILES = HERE / "profiles.json"

try:
    import pefile
except Exception:
    pefile = None

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def eprint(*a, **k):
    print(*a, file=sys.stderr, **k)

def as_int(v, default=0):
    if isinstance(v, int): return v
    if isinstance(v, bytes):
        try: return int.from_bytes(v, 'little')
        except Exception: return default
    if isinstance(v, str):
        try: return int(v, 0)
        except Exception:
            # minidump enum with unknown raw value; fall back to 0
            return default
    return default

def load_profiles(path=DEFAULT_PROFILES):
    if not Path(path).exists():
        return {"profiles": {}}
    return json.loads(Path(path).read_text())

def relpath_from_tools(p):
    p = Path(p)
    if p.is_absolute():
        return p
    # profile binary paths are relative to tools dir
    return HERE / p

def sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def find_profile_for_binary(path, profiles):
    h = sha256_file(path).lower()
    name = Path(path).name.lower()
    matches = []
    for pname, p in profiles.get("profiles", {}).items():
        for mod, ph in p.get("hashes", {}).items():
            if ph.lower() == h:
                matches.append((pname, mod, "sha256"))
    if matches:
        return matches[0]
    return (None, None, None)

# ---------------------------------------------------------------------------
# PE scan
# ---------------------------------------------------------------------------
def get_pe_functions(path):
    if pefile is None:
        return []
    pe = pefile.PE(str(path), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXCEPTION']])
    funcs = []
    if hasattr(pe, 'DIRECTORY_ENTRY_EXCEPTION'):
        for e in pe.DIRECTORY_ENTRY_EXCEPTION:
            st = e.struct
            funcs.append((st.BeginAddress, st.EndAddress))
    funcs.sort()
    return pe, funcs

def cmd_profiles(args):
    prof = load_profiles(args.profiles)
    print(f"profiles: {args.profiles}")
    for name, p in prof.get("profiles", {}).items():
        print(f"\n[{name}] {p.get('label','')}")
        for mod in p.get("rvas", {}):
            cnt = len(p["rvas"][mod])
            print(f"  {mod}: {cnt} RVAs, binaries={p.get('binaries',{}).get(mod)}")
        if p.get("notes"):
            print(f"  note: {p['notes']}")

def cmd_check_bin(args):
    prof = load_profiles(args.profiles)
    path = Path(args.pe)
    if not path.exists():
        sys.exit(f"not found: {path}")
    h = sha256_file(path)
    print(f"file: {path}\nsha256: {h}\nsize: {path.stat().st_size:,}")
    pname, mod, how = find_profile_for_binary(path, prof)
    if pname:
        print(f"profile match: {pname} / {mod} ({how})")
        rvas = prof["profiles"][pname].get("rvas", {}).get(mod, {})
        for k, v in rvas.items():
            if isinstance(v, int):
                print(f"  {k:28s} 0x{v:x}")
    else:
        print("no exact profile hash match; use scan-bin to inspect generically")

def scan_pe_binary(path, max_functions=80):
    if pefile is None:
        print("pefile not installed; cannot scan")
        return
    pe = pefile.PE(str(path), fast_load=True)
    print(f"== {path} ==")
    print(f"machine: {hex(pe.FILE_HEADER.Machine)} imagebase: {hex(pe.OPTIONAL_HEADER.ImageBase)} "
          f"entry: {hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)} size: {pe.OPTIONAL_HEADER.SizeOfImage:#x}")
    subsystem = pe.OPTIONAL_HEADER.Subsystem
    subsystem_names = {1:'Native',2:'Windows GUI',3:'Windows CUI',4:'Windows CUI?'}
    print(f"subsystem: {subsystem} ({subsystem_names.get(subsystem,'?')})")
    is_driver = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    print(f"driver (IMAGE_FILE_DLL+sys?) characteristics={hex(pe.FILE_HEADER.Characteristics)}")
    print("imports:")
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    except Exception:
        pass
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for ent in pe.DIRECTORY_ENTRY_IMPORT[:50]:
            names = [imp.name.decode(errors='ignore') if imp.name else f"ord{imp.ordinal}" for imp in ent.imports[:20]]
            print(f"  {ent.dll.decode(errors='ignore')}: {', '.join(names)}")
    pe2, funcs = get_pe_functions(path)
    print(f"exception functions: {len(funcs)} (showing first {min(len(funcs), max_functions)})")
    for i,(b,e) in enumerate(funcs[:max_functions]):
        print(f"  fcn {b:#x}-{e:#x} size={e-b:#x}")

def cmd_scan_bin(args):
    path = Path(args.pe)
    if not path.exists():
        sys.exit(f"not found: {path}")
    scan_pe_binary(path, args.max_functions)

# ---------------------------------------------------------------------------
# dump analysis
# ---------------------------------------------------------------------------
def unwind_dump(mf, raw, reader, mod_maps, max_frames=32):
    """Unwind x64 stack using PE .pdata for mapped modules."""
    import logging
    logging.disable(logging.CRITICAL)
    binaries = mod_maps.get('binaries', {}) if isinstance(mod_maps, dict) else {}
    peinfos = {}
    def load_pe_for_module(name, base):
        nm = name.rsplit('\\',1)[-1].lower()
        p = binaries.get(nm) or (mod_maps.get(nm) if nm not in ('modules', 'binaries') else None)
        if not p or not Path(p).exists() or pefile is None:
            return None
        try:
            pe = pefile.PE(str(p), fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXCEPTION']])
            sections = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
                         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
            data = Path(p).read_bytes()
            rf = []
            for e in getattr(pe, 'DIRECTORY_ENTRY_EXCEPTION', []):
                st = e.struct
                rf.append((st.BeginAddress, st.EndAddress, st.UnwindData))
            rf.sort()
            return {'sections': sections, 'data': data, 'rf': rf, 'begin': [x[0] for x in rf]}
        except Exception:
            return None
    for b,s,n in mod_maps['modules']:
        nm = n.rsplit('\\',1)[-1].lower()
        if nm not in peinfos:
            pi = load_pe_for_module(n, b)
            if pi:
                peinfos[nm] = pi
    mods = mod_maps['modules']
    def modof(addr):
        for b,s,n in mods:
            if b <= addr < b+s:
                return n.rsplit('\\',1)[-1], addr-b, b
        return None,None,None
    def memq(va):
        try:
            return struct.unpack('<Q', reader.read(va,8))[0]
        except Exception:
            return None
    def pi_read(pi, rva, size):
        for va,vs,rp,rs in pi['sections']:
            if va <= rva < va+vs and rva-va < rs:
                o = rp + rva-va
                return pi['data'][o:o+size]
        return None
    def pi_find(pi, rva):
        import bisect
        i = bisect.bisect_right(pi['begin'], rva)-1
        if i >= 0:
            b,e,u = pi['rf'][i]
            if b <= rva < e:
                return b,e,u
        return None
    regnames = ['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15']
    def unwind_one(regs):
        rip = regs['rip']; mod,rva,base = modof(rip)
        pi = peinfos.get(mod.lower()) if mod else None
        if not pi:
            ra = memq(regs['rsp'])
            if ra is None: return None
            r = regs.copy(); r['rsp'] += 8; r['rip'] = ra
            return (ra, r)
        rf = pi_find(pi, rva)
        if not rf:
            ra = memq(regs['rsp'])
            if ra is None: return None
            r = regs.copy(); r['rsp'] += 8; r['rip'] = ra
            return (ra, r)
        b,e,u = rf
        codes=[]; frame_reg=0; frame_off=0; cur=u
        for _ in range(5):
            d = pi_read(pi, cur, 4)
            if not d: break
            flags=d[0]>>3; cnt=d[2]; fr=d[3]&0xf; fo=(d[3]>>4)*16
            cp = pi_read(pi, cur+4, cnt*2)
            if cp:
                for i in range(cnt): codes.append(struct.unpack_from('<H', cp, i*2)[0])
            if flags & 4:
                off = cur + 4 + ((cnt+1)&~1)*2
                ch = pi_read(pi, off, 12)
                if not ch: break
                cb,ce,cu = struct.unpack('<III', ch)
                cur = cu; continue
            if fr: frame_reg=fr; frame_off=fo
            break
        r=regs.copy(); i=0
        while i < len(codes):
            c=codes[i]; i+=1; op=(c>>8)&0xf; info=(c>>12)&0xf
            if op==0:
                v=memq(r['rsp'])
                if v is None: return None
                r[regnames[info]]=v; r['rsp']+=8
            elif op==1:
                if info==0:
                    if i>=len(codes): break
                    sz=codes[i]*8; i+=1
                else:
                    if i+1>=len(codes): break
                    sz=codes[i]|(codes[i+1]<<16); i+=2
                r['rsp']+=sz
            elif op==2: r['rsp'] += info*8+8
            elif op==3:
                if frame_reg: r['rsp']=r[regnames[frame_reg]]-frame_off
            elif op==4:
                if i>=len(codes): break
                off=codes[i]*8; i+=1; v=memq(r['rsp']+off)
                if v is None: return None
                r[regnames[info]]=v
            elif op==5:
                if i+1>=len(codes): break
                off=codes[i]|(codes[i+1]<<16); i+=2; v=memq(r['rsp']+off)
                if v is None: return None
                r[regnames[info]]=v
            elif op==6: i+=1
            elif op==8: i+=1
            elif op==9: i+=2
            elif op==10: return None
        ra=memq(r['rsp'])
        if ra is None: return None
        r['rip']=ra; r['rsp']+=8
        return (ra, r)
    # get context
    try:
        exc = mf.exception.exception_records[0]
        ctxloc = exc.ThreadContext
        ctx = raw[ctxloc.Rva:ctxloc.Rva+ctxloc.DataSize]
        def cq(o): return struct.unpack_from('<Q', ctx, o)[0]
        regs={'rax':cq(0x78),'rcx':cq(0x80),'rdx':cq(0x88),'rbx':cq(0x90),'rsp':cq(0x98),
              'rbp':cq(0xa0),'rsi':cq(0xa8),'rdi':cq(0xb0),'r8':cq(0xb8),'r9':cq(0xc0),
              'r10':cq(0xc8),'r11':cq(0xd0),'r12':cq(0xd8),'r13':cq(0xe0),'r14':cq(0xe8),
              'r15':cq(0xf0),'rip':cq(0xf8)}
    except Exception:
        return []
    out=[]
    cur=regs
    for i in range(max_frames):
        m,x,b=modof(cur['rip'])
        out.append((i, cur['rip'], m, x, cur['rsp']))
        res=unwind_one(cur)
        if not res: break
        ra,r=res
        cur=r; cur['rip']=ra
    return out

def iter_memory_segments(mf):
    segs=[]
    if getattr(mf, 'memory_segments_64', None) and mf.memory_segments_64.memory_segments:
        segs = mf.memory_segments_64.memory_segments
    elif getattr(mf, 'memory_segments', None) and mf.memory_segments.memory_segments:
        segs = mf.memory_segments.memory_segments
    return segs

def cmd_analyze_dump(args):
    import logging
    logging.disable(logging.CRITICAL)
    from minidump.minidumpfile import MinidumpFile
    prof = load_profiles(args.profiles)
    p = Path(args.dump)
    if not p.exists(): sys.exit(f"not found: {p}")
    mf = MinidumpFile.parse(str(p))
    raw = p.read_bytes()
    print(f"dump: {p} ({p.stat().st_size:,} bytes)")
    try:
        sysinfo = mf.sysinfo
        if sysinfo:
            print(f"OS build: {sysinfo.MajorVersion}.{sysinfo.MinorVersion}.{sysinfo.BuildNumber} ({sysinfo.CSDBuildNumber or ''})")
    except Exception: pass
    mods = []
    if mf.modules:
        for m in mf.modules.modules:
            mods.append((m.baseaddress, m.size, m.name))
    print(f"modules: {len(mods)}, threads: {len(mf.threads.threads) if mf.threads else 0}")
    # show a compact sample of loaded modules
    for b,s,n in mods[:8]:
        nm = n.rsplit('\\',1)[-1]
        print(f"  {nm}: base={b:#x} size={s:#x}")
    if len(mods) > 8:
        print(f"  ... {len(mods) - 8} more modules")
    # exception
    excs = []
    try:
        excs = mf.exception.exception_records
    except Exception: pass
    if excs:
        for i,r in enumerate(excs):
            er = r.ExceptionRecord
            code = getattr(er.ExceptionCode, 'value', er.ExceptionCode)
            if not isinstance(code, int):
                code = as_int(code, 0)
            eaddr = as_int(er.ExceptionAddress)
            print(f"exception[{i}]: code={code:#x} addr={eaddr:#x} thread={r.ThreadId} nparams={er.NumberParameters}")
            if er.ExceptionInformation:
                print("  info:", [hex(x) for x in er.ExceptionInformation])
        # classify
        code = getattr(excs[0].ExceptionRecord.ExceptionCode, 'value', excs[0].ExceptionRecord.ExceptionCode)
        code = as_int(code, 0)
        classes = {
            0xc0000409: "STATUS_STACK_BUFFER_OVERRUN / fastfail",
            0xc0000374: "STATUS_HEAP_CORRUPTION",
            0xc0000005: "STATUS_ACCESS_VIOLATION",
            0xc0000420: "STATUS_ASSERTION_FAILURE",
            0xc0000006: "STATUS_IN_PAGE_ERROR",
        }
        cls = classes.get(code, "unknown")
        if excs:
            try:
                eaddr0 = as_int(excs[0].ExceptionRecord.ExceptionAddress)
                is_nt, off = addr_belongs_to_module(eaddr0, mods, 'ntdll.dll')
                if is_nt and off is not None and code == 0:
                    cls = f"fastfail path ntdll+0x{off:x} (look for original exception in saved context)"
            except Exception: pass
        print("classification:", cls)
    else:
        print("exception: none")
    # stack unwind
    prof_map = {}
    for pname, pp in prof.get('profiles',{}).items():
        for mod, bpath in pp.get('binaries',{}).items():
            prof_map[mod.lower()] = relpath_from_tools(bpath)
    stack = unwind_dump(mf, raw, mf.get_reader(), {'modules': mods, 'binaries': prof_map}, max_frames=args.frames)
    if stack:
        print("stack:")
        for i,rip,m,rva,rsp in stack:
            if m: print(f"  #{i:02d} {rip:#x} {m}+{rva:#x} rsp={rsp:#x}")
            else: print(f"  #{i:02d} {rip:#x} ? rsp={rsp:#x}")
    # scan references to an explicit address
    if args.addr:
        H = int(args.addr, 0)
        needle = struct.pack('<Q', H)
        reader = mf.get_reader()
        hits=[]
        for s in iter_memory_segments(mf):
            va = getattr(s,'start_virtual_address', getattr(s,'StartOfMemoryRange',0))
            sz = getattr(s,'size', getattr(s,'DataSize',getattr(s,'MemoryLocation',None) and s.MemoryLocation.DataSize if hasattr(s,'MemoryLocation') else 0))
            if sz > 0x4000000: sz = 0x4000000
            try: d = reader.read(va, sz)
            except Exception: continue
            off=0
            while True:
                j=d.find(needle, off)
                if j<0: break
                hits.append(va+j); off=j+1
        print(f"refs to address {H:#x}: {len(hits)}")
        for a in hits[:40]:
            print(f"  {a:#x}")
    if args.subsegment:
        sub = int(args.subsegment, 0)
        reader = mf.get_reader()
        try: bm = reader.read(sub+0x40, 16)
        except Exception: bm=None
        if bm:
            words = struct.unpack('<IIII', bm)
            print(f"subsegment {sub:#x} bitmap: {bm.hex()} words={[hex(w) for w in words]}")
            busy = sum(bin(w).count('1') for w in words[:3])
            print(f"busy bits(first 96)={busy}")

def cmd_dump_view(args):
    import logging
    logging.disable(logging.CRITICAL)
    from minidump.minidumpfile import MinidumpFile
    mf = MinidumpFile.parse(args.dump); reader = mf.get_reader()
    va = int(args.va,0); n = args.size
    try: d = reader.read(va,n)
    except Exception as e: sys.exit(f"read err: {e}")
    for o in range(0,len(d),16):
        b=d[o:o+16]
        print(f"{va+o:#x}: {b.hex():32s} " + ''.join(chr(c) if 32<=c<127 else '.' for c in b))

# ---------------------------------------------------------------------------
# generic packet capture statistics
# ---------------------------------------------------------------------------
class FastPcapUnsupported(Exception):
    pass


def parse_pcap_fast(path):
    """Fast stdlib parser for classic pcap (Ethernet/raw/SLL, IPv4/IPv6, UDP)."""
    import socket
    path = Path(path)
    with path.open('rb') as f:
        gh = f.read(24)
        if len(gh) < 24:
            raise FastPcapUnsupported('short pcap header')
        magic = gh[:4]
        if magic == b'\xd4\xc3\xb2\xa1':
            endian = '<'
        elif magic == b'\xa1\xb2\xc3\xd4':
            endian = '>'
        elif magic == b'\x4d\x3c\xb2\xa1':
            endian = '<'
        elif magic == b'\xa1\xb2\x3c\x4d':
            endian = '>'
        else:
            raise FastPcapUnsupported('not classic pcap (magic %s)' % magic.hex())
        linktype = struct.unpack(endian + 'I', gh[20:24])[0]
        if linktype not in (1, 101, 113, 276, 228, 229):
            raise FastPcapUnsupported('linktype %d' % linktype)
        udp = []
        packets = 0
        while True:
            rh = f.read(16)
            if not rh:
                break
            if len(rh) < 16:
                raise FastPcapUnsupported('truncated packet header')
            _ts, _frac, incl, _orig = struct.unpack(endian + 'IIII', rh)
            pkt = f.read(incl)
            if len(pkt) < incl:
                raise FastPcapUnsupported('truncated packet data')
            idx = packets
            packets += 1
            ver = 0
            ip = b''
            if linktype == 1:
                if len(pkt) < 14:
                    continue
                etype = struct.unpack('>H', pkt[12:14])[0]
                off = 14
                while etype in (0x8100, 0x88a8):
                    if len(pkt) < off + 4:
                        break
                    etype = struct.unpack('>H', pkt[off + 2:off + 4])[0]
                    off += 4
                if etype == 0x86dd:
                    ver = 6
                    ip = pkt[off:]
                elif etype == 0x0800:
                    ver = 4
                    ip = pkt[off:]
            elif linktype in (101, 228, 229):
                if not pkt:
                    continue
                v = pkt[0] >> 4
                ver = 6 if (v == 6 or linktype == 229) else 4
                ip = pkt
            elif linktype == 113:
                if len(pkt) < 16:
                    continue
                proto = struct.unpack('>H', pkt[14:16])[0]
                ver = 6 if proto == 0x86dd else (4 if proto == 0x0800 else 0)
                ip = pkt[16:]
            elif linktype == 276:
                if len(pkt) < 20:
                    continue
                proto = struct.unpack('>H', pkt[0:2])[0]
                ver = 6 if proto == 0x86dd else (4 if proto == 0x0800 else 0)
                ip = pkt[20:]
            if ver == 6:
                if len(ip) < 40:
                    continue
                plen = struct.unpack('>H', ip[4:6])[0]
                end = min(len(ip), 40 + plen) if plen else len(ip)
                nh = ip[6]
                src = socket.inet_ntop(socket.AF_INET6, ip[8:24])
                dst = socket.inet_ntop(socket.AF_INET6, ip[24:40])
                off = 40
                while nh in (0, 43, 60, 51):
                    if off + 2 > end:
                        break
                    hl = (ip[off + 1] + 2) * 4 if nh == 51 else (ip[off + 1] + 1) * 8
                    nh = ip[off]
                    off += hl
                    if off > end:
                        break
                if nh != 17 or off + 8 > end:
                    continue
                sport, dport, ulen, _ck = struct.unpack('>HHHH', ip[off:off + 8])
                uend = min(end, off + ulen) if ulen >= 8 else end
                udp.append((idx, 6, src, dst, sport, dport, ip[off + 8:uend]))
            elif ver == 4:
                if len(ip) < 20:
                    continue
                ihl = (ip[0] & 0x0f) * 4
                if ihl < 20 or len(ip) < ihl:
                    continue
                tot = struct.unpack('>H', ip[2:4])[0]
                end = min(len(ip), tot) if tot else len(ip)
                ff = struct.unpack('>H', ip[6:8])[0]
                if (ff & 0x1fff) or (ff & 0x2000):
                    continue
                if ip[9] != 17:
                    continue
                src = socket.inet_ntop(socket.AF_INET, ip[12:16])
                dst = socket.inet_ntop(socket.AF_INET, ip[16:20])
                off = ihl
                if off + 8 > end:
                    continue
                sport, dport, ulen, _ck = struct.unpack('>HHHH', ip[off:off + 8])
                uend = min(end, off + ulen) if ulen >= 8 else end
                udp.append((idx, 4, src, dst, sport, dport, ip[off + 8:uend]))
        return {'packets': packets, 'udp': udp, 'linktype': linktype}


def cmd_pcap_stats(args):
    """Fast flow summary of a classic pcap (scapy fallback for other formats)."""
    from collections import Counter
    try:
        parsed = parse_pcap_fast(args.pcap)
    except FastPcapUnsupported as e:
        try:
            from scapy.all import rdpcap, IPv6, UDP
            from scapy.layers.inet import IP as IPv4
        except Exception as e2:
            sys.exit(f"fast parser unsupported ({e}); scapy fallback failed: {e2}")
        pk = rdpcap(args.pcap)
        flows = Counter(); ports = Counter(); total_bytes = 0
        for p in pk:
            total_bytes += len(p)
            if IPv6 in p:
                src, dst = p[IPv6].src, p[IPv6].dst
            elif IPv4 in p:
                src, dst = p[IPv4].src, p[IPv4].dst
            else:
                continue
            if UDP in p:
                sp, dp = p[UDP].sport, p[UDP].dport
                flows[(src, dst, sp, dp)] += 1
                ports[(sp, dp)] += 1
        print(f"pcap-stats {args.pcap}: {len(pk)} packets, {total_bytes:,} bytes (scapy fallback)")
        print("Top UDP flows:")
        for (s, d, sp, dp), n in flows.most_common(10):
            print(f"  {n:5d}  {s} {sp}->{d} {dp}")
        return
    udp = parsed['udp']
    total_udp_payload = sum(len(x[6]) for x in udp)
    flows = Counter()
    dports = Counter()
    for idx, ver, src, dst, sport, dport, payload in udp:
        flows[(src, dst, sport, dport)] += 1
        dports[(sport, dport)] += 1
    print(f"pcap-stats {args.pcap}: {parsed['packets']} packets, linktype={parsed['linktype']}, "
          f"UDP datagrams={len(udp)} payload_bytes={total_udp_payload:,}")
    print("Top UDP flows (count src->dst):")
    for (src, dst, sport, dport), n in flows.most_common(10):
        print(f"  {n:5d}  {src} {sport}->{dst} {dport}")
    print("Top UDP port pairs:", ", ".join(f"{sp}->{dp}:{n}" for (sp, dp), n in dports.most_common(8)))


# ---------------------------------------------------------------------------
# signature scan
# ---------------------------------------------------------------------------
def _wildcard_to_regex(pat):
    # pat hex string with ?? wildcards; return bytes+mask for simple scanner
    pat = pat.replace(' ', '')
    if len(pat) % 2: pat += '?'
    out=[]
    for i in range(0,len(pat),2):
        t=pat[i:i+2]
        if '?' in t: out.append(None)
        else:
            try: out.append(int(t,16))
            except ValueError: raise ValueError(f'bad pattern byte {t}')
    return out

def sigscan_bytes(data, pattern, max_hits=50):
    pat=_wildcard_to_regex(pattern)
    n=len(pat)
    if n==0: return []
    # use first fixed byte for speed
    first = next((i for i,b in enumerate(pat) if b is not None), 0)
    if all(b is None for b in pat): return []
    anchor=bytes([pat[first]])
    hits=[]; start=0
    while True:
        j=data.find(anchor, start)
        if j<0: break
        off=j-first
        if off>=0 and off+n<=len(data):
            ok=True
            for k,b in enumerate(pat):
                if b is not None and data[off+k]!=b: ok=False; break
            if ok:
                hits.append(off)
                if len(hits)>=max_hits: break
        start=j+1
    return hits

def pe_rva_to_offset(path, rva):
    if pefile is None: return None
    pe=pefile.PE(str(path),fast_load=True)
    for s in pe.sections:
        delta = rva - s.VirtualAddress
        if 0 <= delta < s.SizeOfRawData:
            return s.PointerToRawData + delta
    return None

def cmd_sigscan(args):
    path=Path(args.pe)
    if not path.exists(): sys.exit(f"not found: {path}")
    data=path.read_bytes()
    hits=sigscan_bytes(data, args.pattern, args.limit)
    print(f"pattern: {args.pattern}\nfile: {path} ({len(data):,} bytes)\nhits: {len(hits)}")
    pe = None
    try:
        import pefile as _pe
        pe=_pe.PE(str(path),fast_load=True)
    except Exception: pass
    def off_to_rva(off):
        if not pe: return None
        for s in pe.sections:
            if s.PointerToRawData <= off < s.PointerToRawData+s.SizeOfRawData:
                return s.VirtualAddress + (off-s.PointerToRawData)
        return None
    plen = len(_wildcard_to_regex(args.pattern))
    for off in hits:
        rva=off_to_rva(off)
        if rva is not None:
            ib = pe.OPTIONAL_HEADER.ImageBase if pe else 0
            print(f"  file_off={off:#x} rva={rva:#x} va={ib+rva:#x} ctx={data[max(0,off-8):off+plen+8].hex()}")
        else:
            print(f"  file_off={off:#x} ctx={data[max(0,off-8):off+plen+8].hex()}")

def addr_belongs_to_module(addr, mods, wanted):
    for b,s,n in mods:
        if b <= addr < b+s:
            return n.rsplit('\\',1)[-1].lower() == wanted.lower(), addr-b
    return False, None

def cmd_selftest(args):
    ok=True
    prof=load_profiles(args.profiles)
    print(f"profiles file: {args.profiles}")
    for pname,pp in prof.get('profiles',{}).items():
        print(f"profile {pname}: {len(pp.get('rvas',{}))} modules")
        for mod,rvas in pp.get('rvas',{}).items():
            bpath=pp.get('binaries',{}).get(mod)
            if bpath:
                bp=relpath_from_tools(bpath)
                exists=bp.exists()
                print(f"  {mod}: binary {bp.name} exists={exists}")
                if not exists:
                    ok = False
                elif pp.get('hashes',{}).get(mod):
                    h=sha256_file(bp)
                    match=h.lower()==pp['hashes'][mod].lower()
                    print(f"    sha256 match={match}")
                    ok = ok and match
                else:
                    print("    hash not configured")
    required = ['toolbelt.py', 'win_dbg.py', 'kernel_dbg.py', 'frida_hook.py', 'profiles.json']
    for name in required:
        exists = (HERE / name).is_file()
        print(f"required file {name}: exists={exists}")
        ok = ok and exists
    binp=HERE/'binaries'
    print(f"binaries dir: {binp} exists={binp.is_dir()} files={len(list(binp.glob('*'))) if binp.is_dir() else 0}")
    print("SELFTEST", "PASS" if ok else "FAIL")
    return ok


# ---------------------------------------------------------------------------
# marker finder
# ---------------------------------------------------------------------------
def marker_patterns(marker):
    """Return list of (label, bytes) patterns for marker value."""
    m = int(marker, 0) if isinstance(marker, str) else int(marker)
    if m < 0: raise ValueError('marker must be >=0')
    pats = []
    for width in (4, 8):
        if m < (1 << (8*width)):
            b = m.to_bytes(width, 'little')
            pats.append((f'LE{width*8}:{b.hex()}', b))
            b2 = m.to_bytes(width, 'big')
            if b2 != b:
                pats.append((f'BE{width*8}:{b2.hex()}', b2))
    if m <= 0xFFFFFFFF:
        m4 = m.to_bytes(4, 'little', signed=False)
        for z in (1, 2, 4):
            zero = b'\x00' * z
            pats.append((f'LE4+{z}zero', m4 + zero))
            pats.append((f'{z}zero+LE4', zero + m4))
    seen=set(); out=[]
    for name,b in pats:
        if b not in seen:
            seen.add(b); out.append((name,b))
    return out

def scan_bytes_for_patterns(data, pats, limit=200):
    hits=[]
    for name, pat in pats:
        start=0
        while True:
            idx=data.find(pat, start)
            if idx < 0: break
            hits.append((idx, name, len(pat)))
            start = idx + 1
            if len(hits) >= limit: return hits
    hits.sort()
    return hits

def cmd_find_marker(args):
    import logging
    p=Path(args.file)
    if not p.exists(): sys.exit(f"not found: {p}")
    marker=args.marker
    pats=marker_patterns(marker)
    print(f"file: {p} ({p.stat().st_size:,} bytes) marker={marker} patterns={[n for n,_ in pats]}")
    mf=None
    if not args.raw:
        try:
            logging.disable(logging.CRITICAL)
            from minidump.minidumpfile import MinidumpFile
            mf=MinidumpFile.parse(str(p))
        except Exception:
            mf=None
    total=0
    if mf:
        reader=mf.get_reader()
        print("mode: minidump/full dump memory segments")
        for seg in iter_memory_segments(mf):
            va=getattr(seg,'start_virtual_address', getattr(seg,'StartOfMemoryRange',0))
            sz=getattr(seg,'size', 0)
            if not sz:
                ml=getattr(seg,'MemoryLocation',None)
                if ml is not None: sz=ml.DataSize
            if sz<=0: continue
            if sz>0x8000000: sz=0x8000000
            try: d=reader.read(va,sz)
            except Exception: continue
            for idx,name,plen in scan_bytes_for_patterns(d,pats,limit=args.limit):
                total+=1
                a=va+idx
                ctx=d[max(0,idx-8):idx+plen+8]
                print(f"VA={a:#x} seg={va:#x} pat={name} ctx={ctx.hex()}")
                if total>=args.limit: break
            if total>=args.limit: break
        print(f"matches: {total}")
        return
    data=p.read_bytes()
    pe_secs=[]
    try:
        import pefile as _pe
        pe=_pe.PE(str(p), fast_load=True)
        for sec in pe.sections:
            pe_secs.append((sec.PointerToRawData, sec.PointerToRawData+sec.SizeOfRawData, sec.VirtualAddress, sec.Name.rstrip(b"\x00").decode(errors="ignore")))
    except Exception:
        pe_secs=[]
    print("mode: raw file")
    for idx,name,plen in scan_bytes_for_patterns(data,pats,limit=args.limit):
        total+=1
        ctx=data[max(0,idx-8):idx+plen+8]
        extra=''
        for rp,rs,va,secn in pe_secs:
            if rp <= idx < rs:
                extra=f" pe_rva={va+(idx-rp):#x} sec={secn}"
        print(f"off={idx:#x}{extra} pat={name} ctx={ctx.hex()}")
        if total>=args.limit: break
    print(f"matches: {total}")

# ---------------------------------------------------------------------------
# Universal Memory Diagnostics (UMD) v2.2
# Refined lifecycle / pointer / leak analyzer (integrated from h_analyser.py)
# ---------------------------------------------------------------------------
from dataclasses import dataclass, asdict, field
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

UMD_VERSION = "2.2"
UMD_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "WARNING": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
UMD_CONFIRMED = {"confirmed", "allocator_confirmed", "debugger_confirmed", "strong"}


def _fmt_addr(value):
    if value is None:
        return "null"
    if isinstance(value, int):
        return f"0x{value:x}"
    return str(value)


def normalize_address(value):
    """Normalize an address/pointer. Numbers stay int; address-like strings become int."""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    s = str(value).strip().strip('"\'')
    if not s or s.lower() in ("null", "none", "nil", "-", "?", "unknown"):
        return None
    try:
        if s.lower().startswith(("0x", "+0x", "-0x")):
            return int(s, 16)
        if re.fullmatch(r"[0-9a-fA-F]+", s) and re.search(r"[a-fA-F]", s):
            return int(s, 16)
        if re.fullmatch(r"[+-]?\d+", s):
            return int(s, 10)
        return int(s, 0)
    except (ValueError, TypeError):
        return s


def _addr_int(value, force_hex=False):
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    s = str(value).strip().strip('"\'')
    if not s or s.lower() in ("null", "none", "nil", "-", "?", "unknown"):
        return None
    try:
        if s.lower().startswith(("0x", "+0x", "-0x")):
            return int(s, 16)
        if force_hex and re.fullmatch(r"[0-9a-fA-F]+", s):
            return int(s, 16)
        if re.fullmatch(r"[+-]?\d+", s):
            return int(s, 10)
        if re.fullmatch(r"[0-9a-fA-F]+", s) and re.search(r"[a-fA-F]", s):
            return int(s, 16)
        return int(s, 0)
    except (ValueError, TypeError):
        return None


def context_key(event):
    return (event.run, event.pid, event.object)


def timestamp_key(event):
    value = event.timestamp
    if value is None:
        return (1, float(event.sequence))
    try:
        return (0, float(value))
    except (ValueError, TypeError):
        pass
    try:
        s = str(value).strip()
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (0, dt.timestamp())
    except (ValueError, TypeError):
        pass
    m = re.match(r"^(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))?$", str(value).strip())
    if m:
        h, mi, se, frac = m.groups()
        return (0, int(h) * 3600 + int(mi) * 60 + int(se) + (float("0." + frac) if frac else 0.0))
    return (1, float(event.sequence))


def _fail_on_rank(name):
    if not name:
        return None
    name = str(name).strip().upper()
    if name == "NONE":
        return None
    return UMD_SEVERITY_RANK.get(name, 0)


# =========================================================
# SHARED DATA MODELS
# =========================================================

@dataclass
class Event:
    kind: str
    timestamp: object = None
    run: str = "default"
    pid: str = "unknown"
    thread: str = "unknown"
    object: str = "global"
    address: object = None
    slot: object = None
    value: object = None
    alloc_id: Optional[str] = None
    confidence: str = "reported"
    source: str = ""
    line: int = 0
    sequence: int = 0
    metadata: dict = field(default_factory=dict)


@dataclass
class Allocation:
    alloc_id: str
    address: str
    run: str
    pid: str
    object: str
    generation: int
    allocated_at: object = None
    freed_at: object = None
    status: str = "ACTIVE"
    free_confidence: str = "none"
    freed_count: int = 0
    reused_from: Optional[str] = None
    last_memory: dict = field(default_factory=dict)
    last_memory_line: int = 0
    metadata: dict = field(default_factory=dict)


@dataclass
class Finding:
    category: str
    severity: str
    confidence: str
    message: str
    timestamp: object = None
    line: int = 0
    evidence: list = field(default_factory=list)
    source: str = ""
    run: str = "default"
    metadata: dict = field(default_factory=dict)


# =========================================================
# MEMORY CONTENT HELPERS
# =========================================================

def _marker_byte_patterns(marker):
    try:
        m = int(marker, 0) if isinstance(marker, str) else int(marker)
    except Exception:
        m = 0xdeadbeef
    if m <= 0:
        return []
    out = []
    for width in (4, 8):
        if m < (1 << (8 * width)):
            b = m.to_bytes(width, "little")
            if b not in out:
                out.append(b)
            b2 = m.to_bytes(width, "big")
            if b2 not in out:
                out.append(b2)
    return out


def analyze_memory_hex(hexstr, marker=0xdeadbeef):
    """Decode a hex memory snapshot and classify pointers/markers inside it."""
    if hexstr is None:
        return None
    s = str(hexstr).strip().strip('"\'')
    if not s or s.lower() in ("null", "none", "-"):
        return None
    if s.lower().startswith("0x"):
        s = s[2:]
    if not s or len(s) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", s):
        return None
    try:
        data = bytes.fromhex(s)
    except ValueError:
        return None
    if not data:
        return None
    first = int.from_bytes(data[:8].ljust(8, b"\x00"), "little")
    pointer_qwords = []
    for off in range(0, len(data) - 7, 8):
        q = int.from_bytes(data[off:off + 8], "little")
        # Canonical x64 user-mode pointer, aligned. Avoid small LFH metadata.
        if 0x10000 <= q < 0x800000000000 and (q & 0x7) == 0:
            pointer_qwords.append({"offset": off, "value": f"0x{q:x}"})
    marker_offsets = []
    for pat in _marker_byte_patterns(marker):
        if len(pat) < 4:
            continue
        start = 0
        while True:
            i = data.find(pat, start)
            if i < 0:
                break
            if i not in marker_offsets:
                marker_offsets.append(i)
            start = i + 1
            if len(marker_offsets) > 32:
                break
        if len(marker_offsets) > 32:
            break
    return {
        "length": len(data),
        "bytes_hex": data.hex(),
        "first_qword": f"0x{first:x}",
        "all_zero": all(b == 0 for b in data),
        "pointer_qwords": pointer_qwords,
        "marker_offsets": sorted(marker_offsets),
    }


# =========================================================
# ENGINE 1: PARSER ENGINE
# =========================================================

def _compile_rule(rule):
    if not isinstance(rule, dict):
        raise ValueError("rule must be an object")
    pat = rule.get("pattern")
    if not pat:
        raise ValueError("rule missing pattern")
    kind = str(rule.get("kind", "")).upper()
    if not kind:
        raise ValueError("rule missing kind")
    return (rule, re.compile(pat, rule.get("flags", 0)))


def load_rules(filename):
    if not filename:
        return []
    with open(filename, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        if "rules" in data:
            return data["rules"]
        return [data]
    if not isinstance(data, list):
        raise ValueError("rules file must contain a JSON list or {'rules': [...]}")
    return data


class ParserEngine:
    VALID_EVENTS = {
        "ALLOC", "STORE", "FREE", "CLEANUP", "OBSERVE",
        "READ", "WRITE", "RENEW", "OWNER_CHANGE",
        # extensions used by the built-in debugger preset/refined engine
        "COMPARE", "SERIALIZE", "EXCEPTION", "UNKNOWN",
    }

    def __init__(self, rules=None, preset="auto"):
        self.preset = str(preset or "auto").lower()
        self.errors = []
        self.error_count = 0
        self.unrecognized = 0
        self.unrecognized_samples = []
        self.total_lines = 0
        self.matched = 0
        self.default_pid = "unknown"
        self.rule_hits = defaultdict(int)
        self._user_rules = []
        if rules:
            try:
                self._user_rules = [_compile_rule(r) for r in (rules["rules"] if isinstance(rules, dict) and "rules" in rules else rules)]
            except Exception as exc:
                self._record_error(0, f"rules: {exc}")

    def _record_error(self, line, msg):
        self.error_count += 1
        if len(self.errors) < 50:
            self.errors.append({"line": line, "message": msg})

    def parse_json(self, line):
        if not line.lstrip().startswith("{"):
            return None
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict):
            return None
        if "kind" not in data:
            return None
        return data

    def parse_regex(self, line, compiled_rules):
        for rule, cre in compiled_rules:
            try:
                match = cre.search(line)
            except Exception:
                continue
            if not match:
                continue
            result = {
                "kind": rule["kind"].upper(),
                "source": line.rstrip("\r\n"),
                "confidence": rule.get("confidence", "reported"),
            }
            metadata = dict(rule.get("static_metadata") or {})
            for field, group in (rule.get("fields") or {}).items():
                try:
                    val = match.group(group)
                except (IndexError, KeyError):
                    continue
                if val is None:
                    continue
                result[field] = val
            for mkey, group in (rule.get("metadata") or {}).items():
                try:
                    val = match.group(group)
                except (IndexError, KeyError):
                    continue
                if val is not None:
                    metadata[mkey] = val
            result["metadata"] = metadata
            result["_rule"] = rule.get("name") or rule.get("kind")
            return result
        return None

    def _normalize(self, data, line_number, sequence, run_name):
        raw_kind = str(data.get("kind", "UNKNOWN")).strip().upper()
        if raw_kind not in self.VALID_EVENTS:
            self._record_error(line_number, f"unknown event kind {raw_kind!r}")
            kind = "UNKNOWN"
        else:
            kind = raw_kind
        meta = data.get("metadata")
        if not isinstance(meta, dict):
            meta = {}
        else:
            meta = dict(meta)
        # Preserve extra JSONL keys in metadata rather than silently dropping them.
        standard = {"kind", "timestamp", "ts", "time", "run", "pid", "thread",
                    "object", "address", "addr", "ptr", "slot", "value", "alloc_id",
                    "confidence", "source", "line", "sequence", "metadata", "_rule"}
        for k, v in data.items():
            if k not in standard and k not in meta:
                meta[k] = v
        if data.get("_rule"):
            meta.setdefault("rule", data["_rule"])
        if "address" not in data:
            for k in ("addr", "ptr"):
                if k in data:
                    data = dict(data)
                    data["address"] = data[k]
                    break
        pid = data.get("pid", self.default_pid)
        default_confidence = data.get("confidence", "reported")
        return Event(
            kind=kind,
            timestamp=data.get("timestamp", data.get("ts", data.get("time"))),
            run=str(data.get("run") or run_name or "default"),
            pid=str(pid if pid not in (None, "") else "unknown"),
            thread=str(data.get("thread", meta.get("tid", "unknown"))),
            object=str(data.get("object", "global")),
            address=data.get("address"),
            slot=data.get("slot"),
            value=data.get("value"),
            alloc_id=(str(data["alloc_id"]) if data.get("alloc_id") is not None else None),
            confidence=str(default_confidence).lower(),
            source=str(data.get("source", "")),
            line=line_number,
            sequence=sequence,
            metadata=meta,
        )

    def load(self, filename, run_name=None):
        events = []
        run_name = run_name or Path(filename).stem
        try:
            with open(filename, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError as exc:
            self._record_error(0, str(exc))
            return events
        preset = self.preset
        compiled = list(self._user_rules)
        for line_number, raw in enumerate(lines, 1):
            self.total_lines += 1
            line = raw.strip()
            if not line:
                continue
            data = self.parse_json(line)
            if data is None:
                if compiled:
                    data = self.parse_regex(line, compiled)
                else:
                    data = None
            if data is None:
                self.unrecognized += 1
                if len(self.unrecognized_samples) < 10:
                    self.unrecognized_samples.append({"line": line_number, "text": line[:180]})
                continue
            try:
                ev = self._normalize(data, line_number, len(events), run_name)
                if ev.metadata.get("rule"):
                    self.rule_hits[ev.metadata["rule"]] += 1
                events.append(ev)
                self.matched += 1
            except Exception as exc:
                self._record_error(line_number, str(exc))
        return events


# =========================================================
# ENGINE 2: ALLOCATION ENGINE
# =========================================================

class AllocationEngine:
    def __init__(self):
        self.records = {}
        self.generations = defaultdict(int)
        self.address_history = defaultdict(list)   # (run, addr_int) -> [alloc_id]
        self._last_by_run_addr = {}

    def allocate(self, event):
        addr = normalize_address(event.address)
        if addr is None:
            return None
        run = event.run
        hist = self.address_history[(run, addr)]
        prev = self.records[hist[-1]] if hist else None
        pid = event.pid
        if pid in (None, "", "unknown") and prev is not None:
            pid = prev.pid
        key = (run, pid, addr)
        self.generations[key] += 1
        generation = self.generations[key]
        alloc_id = event.alloc_id or f"{run}:{pid}:{_fmt_addr(addr)}:g{generation}"
        alloc_id = str(alloc_id)
        if alloc_id in self.records:
            return self.records[alloc_id]
        reused_from = prev.alloc_id if (prev is not None and prev.status == "FREED") else None
        previous_active = prev.alloc_id if (prev is not None and prev.status == "ACTIVE" and prev.alloc_id != alloc_id) else None
        allocation = Allocation(
            alloc_id=alloc_id,
            address=_fmt_addr(addr),
            run=run,
            pid=str(pid),
            object=event.object,
            generation=generation,
            allocated_at=event.timestamp,
            reused_from=reused_from,
            metadata={"alloc_line": event.line, "alloc_source": event.source},
        )
        if previous_active:
            allocation.metadata["previous_active"] = previous_active
        self.records[alloc_id] = allocation
        hist.append(alloc_id)
        self._last_by_run_addr[(run, addr)] = allocation
        return allocation

    def ensure_known(self, run, pid, addr, event=None, reason="tracked address"):
        addr = normalize_address(addr)
        if addr is None:
            return None
        hist = self.address_history.get((run, addr), [])
        if hist:
            return self.records[hist[-1]]
        pid = pid if pid not in (None, "", "unknown") else (event.pid if event else "unknown")
        key = (run, pid, addr)
        # generation 0 marks an allocation inferred from a free/observation,
        # not directly reported by an ALLOC event.
        self.generations[key] = max(self.generations[key], 0)
        alloc_id = f"{run}:{pid}:{_fmt_addr(addr)}:g0"
        allocation = Allocation(
            alloc_id=alloc_id,
            address=_fmt_addr(addr),
            run=run,
            pid=str(pid),
            object=event.object if event else "global",
            generation=0,
            allocated_at=None,
            metadata={"inferred": True, "reason": reason,
                      "discovered_line": event.line if event else 0,
                      "discovered_source": event.source if event else ""},
        )
        self.records[alloc_id] = allocation
        hist.append(alloc_id)
        self._last_by_run_addr[(run, addr)] = allocation
        return allocation

    def find(self, event, addr=None, alloc_id=None):
        if alloc_id is not None:
            found = self.records.get(str(alloc_id))
            if found is not None:
                return found
        addr = normalize_address(addr if addr is not None else event.address)
        if addr is None:
            return None
        hist = self.address_history.get((event.run, addr), [])
        if not hist:
            # fallback across run labels only if exactly one run has this address
            candidates = [h for (r, a), h in self.address_history.items() if a == addr and h]
            if len(candidates) == 1:
                hist = candidates[0]
            else:
                return None
        if event.pid not in (None, "", "unknown"):
            for aid in reversed(hist):
                a = self.records[aid]
                if a.pid == event.pid:
                    return a
        return self.records[hist[-1]]

    def find_by_address(self, run, addr):
        addr = normalize_address(addr)
        if addr is None:
            return None
        hist = self.address_history.get((run, addr), [])
        return self.records[hist[-1]] if hist else None

    def all(self):
        return sorted(self.records.values(),
                      key=lambda a: (a.run, a.address, a.generation, a.alloc_id))


# =========================================================
# ENGINE 3: POINTER ENGINE
# =========================================================

class PointerEngine:
    def __init__(self, allocations):
        self.allocations = allocations
        self.slots = {}
        self.history = defaultdict(list)

    def _slot_key(self, event, slot):
        return (event.run, event.pid, event.object, slot)

    def store(self, event):
        slot = normalize_address(event.slot)
        value = normalize_address(event.value)
        if slot is None:
            return None
        allocation = self.allocations.find(event, value, event.alloc_id)
        record = {
            "slot": slot,
            "slot_str": _fmt_addr(slot),
            "value": value,
            "value_str": _fmt_addr(value),
            "target": allocation.alloc_id if allocation else None,
            "timestamp": event.timestamp,
            "line": event.line,
            "run": event.run,
            "pid": event.pid,
            "object": event.object,
        }
        key = self._slot_key(event, slot)
        self.slots[key] = record
        self.history[key].append(record)
        return record

    def observe(self, event):
        slot = normalize_address(event.slot)
        if slot is None:
            return None
        return self.slots.get(self._slot_key(event, slot))

    def slots_for_alloc(self, alloc_id):
        if not alloc_id:
            return []
        return [r for r in self.slots.values() if r.get("target") == alloc_id]

    def slots_for_address(self, run, addr):
        addr = normalize_address(addr)
        return [r for r in self.slots.values()
                if r.get("run") == run and r.get("value") == addr]

    def get_history(self):
        return dict(self.history)


# =========================================================
# ENGINE 4: LIFECYCLE ENGINE
# =========================================================

class LifecycleEngine:
    CONFIRMED = UMD_CONFIRMED

    def __init__(self, allocations):
        self.allocations = allocations
        self.ownership = {}
        self.cleanup_events = []
        self.known_addresses = set()     # (run, addr_int)

    def cleanup(self, event):
        self.cleanup_events.append({
            "line": event.line,
            "timestamp": event.timestamp,
            "object": event.object,
            "run": event.run,
            "metadata": event.metadata,
        })
        return "CLEANUP_RECORDED"

    def change_owner(self, event):
        if not event.alloc_id:
            return False
        allocation = self.allocations.find(event, alloc_id=event.alloc_id)
        if not allocation:
            return False
        owner = event.metadata.get("new_owner") or event.value
        if owner is not None:
            self.ownership[event.alloc_id] = owner
            return True
        return False

    def free(self, event):
        addr = normalize_address(event.address)
        if addr is None:
            addr = _addr_int(event.metadata.get("H"))
        if addr is None:
            return "NO_ADDRESS"
        allocation = self.allocations.find(event, addr, event.alloc_id)
        if allocation is None and (event.run, addr) in self.known_addresses:
            allocation = self.allocations.ensure_known(
                event.run, event.pid, addr, event,
                reason="tracked address without explicit ALLOC event")
        if allocation is None:
            return "UNKNOWN_ALLOCATION"
        confirmed = event.confidence in self.CONFIRMED
        if allocation.status == "FREED":
            if confirmed:
                allocation.freed_count += 1
                return "CONFIRMED_DOUBLE_FREE"
            return "SUSPECTED_DOUBLE_FREE"
        if not confirmed:
            allocation.metadata.setdefault("suspected_free_lines", []).append(event.line)
            return "SUSPECTED_FREE"
        allocation.status = "FREED"
        allocation.freed_at = event.timestamp
        allocation.free_confidence = event.confidence
        allocation.freed_count += 1
        allocation.metadata["free_line"] = event.line
        allocation.metadata["free_source"] = event.source
        return "CONFIRMED_FREE"


# =========================================================
# ENGINE 5: TIMELINE ENGINE
# =========================================================

class TimelineEngine:
    def __init__(self):
        self.events = []
        self.sessions = defaultdict(list)
        self.threads = defaultdict(list)
        self.event_counts = defaultdict(int)

    def ingest(self, event):
        self.events.append(event)
        self.sessions[event.run].append(event)
        self.threads[(event.run, event.pid, event.thread)].append(event)
        self.event_counts[event.kind] += 1

    def ordered(self, by_time=False):
        if not by_time:
            return list(self.events)
        return sorted(self.events, key=lambda event: (timestamp_key(event), event.sequence))

    def report_sessions(self):
        return {key: len(value) for key, value in self.sessions.items()}

    def report_threads(self):
        return {str(key): len(value) for key, value in self.threads.items()}


# =========================================================
# ENGINE 6: CONFIDENCE ENGINE
# =========================================================

class ConfidenceEngine:
    def classify(self, evidence):
        if evidence.get("allocator_confirmed"):
            return "CONFIRMED"
        if evidence.get("independent_corroboration"):
            return "STRONG"
        if evidence.get("reported_event"):
            return "SUSPECTED"
        return "INCONCLUSIVE"


# =========================================================
# ENGINE 7: DETECTION ENGINE
# =========================================================

class DetectionEngine:
    def __init__(self, allocations, pointers, confidence, marker=0xdeadbeef):
        self.allocations = allocations
        self.pointers = pointers
        self.confidence = confidence
        self.marker = marker
        self.findings = []
        self.tracked = set()                 # (run, addr_int)
        self.last_tracked_by_run = {}
        self.memory_observations = []
        self._seen_findings = set()
        self._seen_exceptions = set()
        self._suspected_free_recorded = set()

    # ---------- metadata helpers ----------
    def _meta_num(self, event, key, force_hex=None):
        val = event.metadata.get(key)
        if val is None:
            return None
        if force_hex is None:
            force_hex = False
        return _addr_int(val, force_hex=force_hex)

    def _event_h(self, event, use_latest=False):
        meta = event.metadata or {}
        is_h = str(meta.get("isH", "")).strip().lower() == "true"
        if is_h:
            for v in (meta.get("ptr"), event.address, event.value):
                p = _addr_int(v, force_hex=False)
                if p:
                    return p
        for key in ("H", "h", "h_addr", "ptr_addr"):
            p = self._meta_num(event, key)
            if p:
                return p
        if event.address is not None:
            a = normalize_address(event.address)
            if isinstance(a, int) and (event.run, a) in self.tracked:
                return a
        if use_latest:
            return self.last_tracked_by_run.get(event.run)
        return None

    def _track_h(self, event, h):
        if h is None:
            return
        h = normalize_address(h)
        if not isinstance(h, int) or h == 0:
            return
        key = (event.run, h)
        if key not in self.tracked:
            self.tracked.add(key)
        self.last_tracked_by_run[event.run] = h

    def _discover(self, event):
        h = self._event_h(event, use_latest=False)
        if h:
            self._track_h(event, h)
            # Register before FREE processing so a tracked H with no logged
            # ALLOC event can be inferred as an existing generation.
            self._lifecycle_known_cb(event, h)

    def _lifecycle_known_cb(self, event, h):
        # LifecycleEngine instance is attached by UniversalDiagnostics.
        lc = getattr(self, "_lifecycle", None)
        if lc is not None and isinstance(h, int):
            lc.known_addresses.add((event.run, h))

    def add(self, category, severity, confidence, event, message, evidence=None, metadata=None):
        severity = str(severity).upper()
        confidence = str(confidence).upper()
        line = event.line if event else 0
        run = event.run if event else "default"
        key = (category, run, line, message)
        if key in self._seen_findings:
            return
        self._seen_findings.add(key)
        self.findings.append(Finding(
            category=category,
            severity=severity,
            confidence=confidence,
            message=message,
            timestamp=event.timestamp if event else None,
            line=line,
            evidence=list(evidence or []),
            source=event.source if event else "",
            run=run,
            metadata=dict(metadata or {}),
        ))

    # ---------- memory ----------
    def _memory_from_event(self, event):
        for key in ("Hmem", "h_mem", "Hmem_before", "h_mem_before",
                    "mem", "mem_before", "memory", "memory_hex"):
            val = event.metadata.get(key)
            if val is None:
                continue
            if str(val).strip().lower() in ("null", "none", ""):
                continue
            info = analyze_memory_hex(val, self.marker)
            if info is not None:
                info["field"] = key
                return info
        return None

    def _analyze_event_memory(self, event):
        info = self._memory_from_event(event)
        if info is None:
            return None
        h = self._event_h(event, use_latest=True)
        if h:
            self._track_h(event, h)
            alloc = self.allocations.find(event, h)
            if alloc is not None:
                alloc.last_memory = info
                alloc.last_memory_line = event.line
            info["H"] = _fmt_addr(h)
        info["event_line"] = event.line
        info["event_kind"] = event.kind
        info["qtag"] = event.metadata.get("qtag")
        self.memory_observations.append(info)
        if info.get("marker_offsets"):
            state = ""
            if h:
                alloc = self.allocations.find(event, h)
                if alloc is not None:
                    state = f" allocation={alloc.alloc_id} status={alloc.status}"
            offs = ",".join(hex(o) for o in info["marker_offsets"][:8])
            self.add(
                "MARKER_IN_MEMORY", "HIGH", "STRONG", event,
                f"Marker bytes found in tracked memory H={_fmt_addr(h)}{state} "
                f"at offset(s) {offs} ({info['field']}={info['bytes_hex'][:64]}...).",
                evidence=[event.source, f"memory={info['bytes_hex'][:128]}"],
                metadata={"H": _fmt_addr(h), "marker_offsets": info["marker_offsets"]},
            )
        return info

    # ---------- handlers ----------
    def _handle_alloc(self, event):
        alloc = self.allocations.allocate(event)
        if alloc is None:
            self.add("ALLOC_NO_ADDRESS", "WARNING", "INCONCLUSIVE", event,
                     "Allocation event has no address.")
            return
        prev_active = alloc.metadata.get("previous_active")
        if prev_active:
            self.add("ALLOC_ON_ACTIVE", "MEDIUM", "SUSPECTED", event,
                     f"Allocation returned {alloc.address} while {prev_active} "
                     f"is still marked ACTIVE; verify whether this is a duplicate log "
                     f"or allocator double-allocation.",
                     evidence=[event.source])
        if alloc.reused_from:
            stale = self.pointers.slots_for_alloc(alloc.reused_from)
            if stale:
                slot_txt = ", ".join(f"{r['slot_str']}={r['value_str']} (line {r['line']})" for r in stale[:8])
                self.add(
                    "STALE_ALIAS_ON_REUSE", "HIGH", "STRONG", event,
                    f"Address {alloc.address} reused by {alloc.alloc_id}; stale slot(s) "
                    f"still reference freed generation {alloc.reused_from}: {slot_txt}.",
                    evidence=[event.source] + [r.get("slot_str", "") for r in stale[:8]],
                    metadata={"H": alloc.address, "reused_from": alloc.reused_from},
                )
            self.add("ADDRESS_REUSED", "INFO", "CONFIRMED", event,
                     f"Address {alloc.address} allocated as {alloc.alloc_id} after "
                     f"free of {alloc.reused_from}.",
                     metadata={"H": alloc.address})
        role = event.metadata.get("role") or "allocation"
        match_txt = str(event.metadata.get("match", "")).lower()
        if match_txt == "true":
            self.add("TRACKED_RECLAIM", "INFO", "CONFIRMED", event,
                     f"{role} matched tracked address {alloc.address} "
                     f"({alloc.alloc_id}).", metadata={"H": alloc.address})

    def _handle_store(self, event):
        if event.slot is None:
            return
        record = self.pointers.store(event)
        if not record:
            return
        target = record.get("target")
        if target:
            alloc = self.allocations.records.get(target)
            if alloc is not None and alloc.status == "FREED":
                self.add("STALE_REFERENCE", "HIGH", "SUSPECTED", event,
                         f"Pointer {record['value_str']} stored in slot "
                         f"{record['slot_str']} targets freed allocation {target}.",
                         evidence=[event.source])
        elif record.get("value") is not None:
            # Unknown target: keep observation but do not overstate.
            pass

    def _controlled_free(self, event, addr):
        meta = event.metadata or {}
        eq_marker = str(meta.get("eq_marker", "")).strip().lower() == "true"
        if eq_marker:
            return True, "eq_marker=True"
        if isinstance(addr, int):
            try:
                raw = addr.to_bytes(8, "little", signed=False)
                for pat in _marker_byte_patterns(self.marker):
                    if pat in raw:
                        return True, f"free pointer bytes contain marker 0x{self.marker:x}"
            except OverflowError:
                pass
        elif addr is not None:
            s = str(addr).lower().replace("0x", "")
            mhex = f"{int(self.marker):x}"
            if mhex and mhex in s:
                return True, f"free pointer text contains marker 0x{self.marker:x}"
        return False, ""

    def _handle_free(self, event, lifecycle):
        addr = normalize_address(event.address)
        controlled, why = self._controlled_free(event, addr)
        h = self._event_h(event, use_latest=False)
        invalid_pointer = False
        windows_context = event.confidence == "debugger_confirmed"
        if isinstance(addr, int) and not controlled and windows_context:
            if addr != 0 and (addr < 0x10000 or addr >= 0x800000000000):
                invalid_pointer = True
        if controlled:
            self.add(
                "CONTROLLED_FREE", "CRITICAL", "CONFIRMED", event,
                f"HeapFree called with attacker/marker-pattern pointer "
                f"r8={_fmt_addr(addr)} (H={_fmt_addr(h)}; {why}). "
                f"Controlled invalid-free primitive.",
                evidence=[event.source],
                metadata={"r8": _fmt_addr(addr), "H": _fmt_addr(h)},
            )
        elif invalid_pointer:
            self.add(
                "INVALID_FREE_POINTER", "HIGH", "STRONG", event,
                f"HeapFree called with non-pointer/low value r8={_fmt_addr(addr)} "
                f"(H={_fmt_addr(h)}); likely corrupted free metadata or pointer.",
                evidence=[event.source],
                metadata={"r8": _fmt_addr(addr), "H": _fmt_addr(h)},
            )
        result = lifecycle.free(event)
        alloc = self.allocations.find(event, addr, event.alloc_id)
        if result == "NO_ADDRESS":
            self.add("FREE_NO_ADDRESS", "WARNING", "INCONCLUSIVE", event,
                     "Free event has no address.")
        elif result == "UNKNOWN_ALLOCATION":
            if not controlled:
                self.add("FREE_UNKNOWN", "WARNING", "INCONCLUSIVE", event,
                         f"Free of {_fmt_addr(addr)} has no matching allocation record.",
                         evidence=[event.source])
        elif result == "SUSPECTED_FREE":
            key = (event.run, event.line)
            if key not in self._suspected_free_recorded:
                self._suspected_free_recorded.add(key)
                self.add("FREE_UNCONFIRMED", "LOW", "SUSPECTED", event,
                         f"Free of {_fmt_addr(addr)} reported without independent "
                         f"allocator/debugger confirmation; allocation remains ACTIVE.",
                         evidence=[event.source])
        elif result == "CONFIRMED_FREE":
            if alloc is not None:
                stale = self.pointers.slots_for_alloc(alloc.alloc_id)
                if stale:
                    txt = ", ".join(f"{r['slot_str']}={r['value_str']} (line {r['line']})"
                                    for r in stale[:8])
                    self.add(
                        "DANGLING_REFERENCE", "HIGH", "STRONG", event,
                        f"Allocation {alloc.alloc_id} at {alloc.address} was freed "
                        f"while pointer slot(s) still reference it: {txt}.",
                        evidence=[event.source] + [r.get("slot_str", "") for r in stale[:8]],
                        metadata={"allocation": alloc.alloc_id, "H": alloc.address},
                    )
        elif result in ("CONFIRMED_DOUBLE_FREE", "SUSPECTED_DOUBLE_FREE"):
            confirmed = result == "CONFIRMED_DOUBLE_FREE"
            aid = alloc.alloc_id if alloc else "?"
            self.add(
                "DOUBLE_FREE", "HIGH", "CONFIRMED" if confirmed else "SUSPECTED", event,
                f"Repeated free of allocation {aid} at {_fmt_addr(addr)} "
                f"({result}); freed_count={alloc.freed_count if alloc else '?'}.",
                evidence=[event.source],
                metadata={"allocation": aid, "H": alloc.address if alloc else None},
            )

    def _handle_observe(self, event):
        slot = normalize_address(event.slot)
        if slot is None:
            return
        rec = self.pointers.observe(event)
        if rec is None:
            return
        if event.value is not None:
            v = normalize_address(event.value)
            if isinstance(v, int) and rec.get("value") != v:
                self.add("SLOT_CHANGED", "LOW", "SUSPECTED", event,
                         f"Slot {rec['slot_str']} value changed from "
                         f"{rec['value_str']} to {_fmt_addr(v)}.")
        target = rec.get("target")
        if target:
            alloc = self.allocations.records.get(target)
            if alloc and alloc.status == "FREED":
                self.add("STALE_REFERENCE", "WARNING", "SUSPECTED", event,
                         f"Observed slot {rec['slot_str']} still references freed "
                         f"allocation {target}.",
                         evidence=[event.source])

    def _handle_compare(self, event, mem_info):
        eax = self._meta_num(event, "eax")
        match = (eax == 0)
        cat = "COMPARE_MATCH" if match else "COMPARE_MISMATCH"
        self.add(cat, "INFO", "CONFIRMED", event,
                 f"Compare result eax={_fmt_addr(eax)} "
                 f"({'match' if match else 'mismatch'}).",
                 metadata={"eax": _fmt_addr(eax)})
        h = self._event_h(event, use_latest=True)
        alloc = self.allocations.find(event, h) if h else None
        if alloc is not None and alloc.status == "FREED":
            self.add("USE_AFTER_FREE", "HIGH", "STRONG", event,
                     f"Compare accessed freed allocation {alloc.alloc_id} at "
                     f"{alloc.address} (H={_fmt_addr(h)}).",
                     evidence=[event.source])
        if mem_info and mem_info.get("pointer_qwords"):
            q = mem_info["pointer_qwords"][0]
            self.add(
                "POINTER_IN_TRACKED_MEMORY", "MEDIUM", "SUSPECTED", event,
                f"Compare snapshot of H={_fmt_addr(h)} contains pointer-like qword "
                f"{q['value']} at offset {q['offset']}; potential pointer leak if later "
                f"serialized (Hmem field collision).",
                evidence=[event.source],
                metadata={"H": _fmt_addr(h), "pointer": q["value"]},
            )

    def _handle_access(self, event, mem_info):
        addr = normalize_address(event.address)
        alloc = self.allocations.find(event, addr, event.alloc_id) if addr is not None else None
        qtag = event.metadata.get("qtag")
        if alloc is not None and alloc.status == "FREED":
            self.add("USE_AFTER_FREE", "HIGH", "STRONG", event,
                     f"{event.kind} accessed freed allocation {alloc.alloc_id} at "
                     f"{alloc.address} ({_fmt_addr(addr)}).",
                     evidence=[event.source], metadata={"allocation": alloc.alloc_id})
            if mem_info and mem_info.get("pointer_qwords"):
                q = mem_info["pointer_qwords"][0]
                self.add(
                    "POINTER_LEAK", "CRITICAL", "STRONG", event,
                    f"Serialized/read bytes from freed allocation {alloc.alloc_id} "
                    f"contain pointer-like qword {q['value']} at offset {q['offset']}.",
                    evidence=[event.source], metadata={"allocation": alloc.alloc_id,
                                                       "pointer": q["value"]},
                )
        elif mem_info and mem_info.get("pointer_qwords"):
            q = mem_info["pointer_qwords"][0]
            if event.kind in ("READ", "SERIALIZE"):
                self.add(
                    "POINTER_LEAK", "HIGH", "STRONG", event,
                    f"{event.kind} data from live memory {_fmt_addr(addr)} "
                    f"contains pointer-like qword {q['value']} at offset {q['offset']}.",
                    evidence=[event.source],
                    metadata={"allocation": alloc.alloc_id if alloc else None,
                              "pointer": q["value"]},
                )
        # Keep a per-event informational record like the original engine,
        # without hiding the stronger findings above.
        self.add(event.kind, "INFO", "INCONCLUSIVE", event,
                 f"{event.kind} event recorded for timeline analysis.")

    def _handle_exception(self, event):
        meta = event.metadata or {}
        code = meta.get("code")
        if code is None:
            code = (event.value or event.address or "unknown")
        code_s = str(code).strip().lower()
        if code_s.startswith("0x"):
            code_s = code_s[2:]
        addr_s = meta.get("addr", "")
        first = str(meta.get("first", "")).strip()
        thread = event.thread
        ekey = (event.run, code_s, thread)
        if first == "0" and ekey in self._seen_exceptions:
            return
        self._seen_exceptions.add(ekey)
        sev = "HIGH" if code_s in ("c0000374", "c0000409", "c0000005") else "MEDIUM"
        self.add(
            "EXCEPTION", sev, "CONFIRMED", event,
            f"Debugger reported exception 0x{code_s} at {addr_s} "
            f"(first={first or '?'}, tid={thread}).",
            evidence=[event.source],
            metadata={"code": code_s, "addr": str(addr_s)},
        )

    # ---------- main dispatch ----------
    def process(self, event, lifecycle):
        self._lifecycle = lifecycle
        self._discover(event)
        if event.kind == "ALLOC":
            self._handle_alloc(event)
        mem_info = self._analyze_event_memory(event)
        kind = event.kind
        if kind == "ALLOC":
            return
        if kind == "STORE":
            self._handle_store(event)
        elif kind == "FREE":
            self._handle_free(event, lifecycle)
        elif kind == "CLEANUP":
            if event.address is not None:
                a = normalize_address(event.address)
                if (event.run, a) in self.tracked:
                    self._track_h(event, a)
        elif kind == "OBSERVE":
            self._handle_observe(event)
        elif kind == "COMPARE":
            self._handle_compare(event, mem_info)
        elif kind == "OWNER_CHANGE":
            changed = lifecycle.change_owner(event)
            if changed:
                self.add("OWNER_CHANGE", "INFO", "CONFIRMED", event,
                         f"Ownership changed for {event.alloc_id} to "
                         f"{lifecycle.ownership.get(event.alloc_id)}.")
        elif kind in ("READ", "WRITE", "RENEW", "SERIALIZE"):
            self._handle_access(event, mem_info)
        elif kind == "EXCEPTION":
            self._handle_exception(event)
        elif kind == "UNKNOWN":
            pass
        else:
            self.add(kind, "INFO", "INCONCLUSIVE", event,
                     f"{kind} event recorded for analysis.")

    def results(self, min_severity="INFO"):
        min_rank = UMD_SEVERITY_RANK.get(str(min_severity).upper(), 0)
        return [f for f in self.findings
                if UMD_SEVERITY_RANK.get(f.severity, 0) >= min_rank]

    def severity_counts(self):
        counts = defaultdict(int)
        for f in self.findings:
            counts[f.severity] += 1
        return dict(counts)


# =========================================================
# ENGINE 8: REPORTING ENGINE
# =========================================================

def write_findings_csv(filename, findings):
    fields = ["category", "severity", "confidence", "run", "message",
              "timestamp", "line", "source"]
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for finding in findings:
            row = {k: getattr(finding, k) for k in fields}
            row["source"] = (row.get("source") or "")[:500]
            writer.writerow(row)


class ReportingEngine:
    def __init__(self, allocations, timeline, detections, parser=None, inputs=None):
        self.allocations = allocations
        self.timeline = timeline
        self.detections = detections
        self.parser = parser
        self.inputs = inputs or []

    def _parser_summary(self):
        if self.parser is None:
            return {}
        return {
            "total_lines": self.parser.total_lines,
            "matched": self.parser.matched,
            "unrecognized": self.parser.unrecognized,
            "errors": self.parser.error_count,
            "error_samples": self.parser.errors,
            "unrecognized_samples": self.parser.unrecognized_samples,
            "rule_hits": dict(self.parser.rule_hits),
        }

    def console(self, min_severity="INFO", max_allocs=200):
        print("\n" + "=" * 68)
        print(f" UNIVERSAL MEMORY DIAGNOSTICS v{UMD_VERSION}")
        print("=" * 68)
        if self.inputs:
            print("Inputs:", ", ".join(str(x) for x in self.inputs))
        if self.parser is not None:
            print(f"Parser: lines={self.parser.total_lines} matched={self.parser.matched} "
                  f"unrecognized={self.parser.unrecognized} errors={self.parser.error_count}")
            if self.parser.errors:
                for e in self.parser.errors[:10]:
                    print(f"  parser error line {e.get('line')}: {e.get('message')}")

        print("\nTIMELINE")
        for run, count in self.timeline.report_sessions().items():
            print(f"Run {run}: {count} events")
        counts = self.timeline.event_counts
        if counts:
            print("Event kinds:", ", ".join(f"{k}={counts[k]}" for k in sorted(counts)))

        allocs = self.allocations.all()
        print(f"\nALLOCATIONS ({len(allocs)})")
        shown = 0
        for allocation in allocs:
            if shown >= max_allocs:
                print(f"  ... {len(allocs) - shown} more allocations (use --json for all)")
                break
            extra = ""
            if allocation.reused_from:
                extra += f" reused_from={allocation.reused_from}"
            if allocation.last_memory:
                mem = allocation.last_memory
                if mem.get("pointer_qwords") or mem.get("marker_offsets"):
                    extra += f" mem_ptrs={len(mem.get('pointer_qwords', []))} mem_markers={len(mem.get('marker_offsets', []))}"
            print(f"  {allocation.alloc_id} | {allocation.address} | {allocation.status}"
                  f" | gen={allocation.generation}{extra}")
            shown += 1

        if self.detections.tracked:
            print("\nTRACKED ADDRESSES")
            for run, addr in sorted(self.detections.tracked):
                print(f"  {run}: H={_fmt_addr(addr)}")

        findings = self.detections.results(min_severity)
        print(f"\nFINDINGS ({len(findings)} shown / {len(self.detections.findings)} total)")
        for finding in findings:
            print(f"[{finding.severity}] [{finding.confidence}] {finding.category}: {finding.message}")
            print(f" Line: {finding.line} Time: {finding.timestamp} Run: {finding.run}")
        print("\nSEVERITY COUNTS:", dict(sorted(self.detections.severity_counts().items())))
        print("TOTAL FINDINGS:", len(self.detections.findings))
        if self.parser is not None and self.parser.unrecognized:
            print(f"Unrecognized non-event log lines ignored: {self.parser.unrecognized}")

    def to_dict(self, min_severity="INFO"):
        findings = self.detections.results(min_severity)
        return {
            "version": UMD_VERSION,
            "inputs": list(self.inputs),
            "allocations": [asdict(a) for a in self.allocations.all()],
            "findings": [asdict(f) for f in findings],
            "findings_total": len(self.detections.findings),
            "severity_counts": self.detections.severity_counts(),
            "sessions": self.timeline.report_sessions(),
            "threads": self.timeline.report_threads(),
            "event_counts": dict(self.timeline.event_counts),
            "tracked_addresses": [f"{run}:{_fmt_addr(addr)}" for run, addr in sorted(self.detections.tracked)],
            "memory_observations": len(self.detections.memory_observations),
            "parser": self._parser_summary(),
            "confidence": "see findings",
        }

    def export_json(self, filename, min_severity="INFO"):
        data = self.to_dict(min_severity=min_severity)
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)

    def export_csv(self, filename, min_severity="INFO"):
        write_findings_csv(filename, self.detections.results(min_severity))


# =========================================================
# MAIN ORCHESTRATOR
# =========================================================

class UniversalDiagnostics:
    def __init__(self, rules=None, preset="auto", marker=0xdeadbeef, run_name=None):
        self.parser = ParserEngine(rules=rules, preset=preset)
        self.allocations = AllocationEngine()
        self.pointers = PointerEngine(self.allocations)
        self.lifecycle = LifecycleEngine(self.allocations)
        self.timeline = TimelineEngine()
        self.confidence = ConfidenceEngine()
        self.detector = DetectionEngine(self.allocations, self.pointers,
                                        self.confidence, marker=marker)
        self.detector._lifecycle = self.lifecycle
        self.run_name = run_name

    def analyse(self, filename, sort_timestamps=False):
        events = self.parser.load(filename, run_name=self.run_name)
        if sort_timestamps:
            events = sorted(events, key=lambda e: (timestamp_key(e), e.sequence))
        for event in events:
            self.timeline.ingest(event)
            if event.kind == "CLEANUP":
                self.lifecycle.cleanup(event)
                self.detector.process(event, self.lifecycle)
            elif event.kind == "OWNER_CHANGE":
                self.detector.process(event, self.lifecycle)
            else:
                self.detector.process(event, self.lifecycle)
        return events


# =========================================================
# COMMAND LINE INTERFACE
# =========================================================

def _expand_log_inputs(inputs):
    import glob as _glob
    files = []
    missing = []
    for item in inputs:
        p = Path(item)
        if p.is_dir():
            candidates = sorted([str(x) for x in p.glob("*_dbg.out")])
            if not candidates:
                candidates = sorted([str(x) for x in p.glob("*.log")] +
                                    [str(x) for x in p.glob("*.jsonl")])
            if not candidates:
                missing.append(item)
            files.extend(candidates)
        elif any(ch in item for ch in "*?["):
            matches = sorted(_glob.glob(item))
            if not matches:
                missing.append(item)
            files.extend(m for m in matches if Path(m).is_file())
        elif p.is_file():
            files.append(str(p))
        else:
            missing.append(item)
    # de-duplicate preserving order
    seen = set()
    out = []
    for f in files:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out, missing


def add_memdiag_args(parser):
    parser.add_argument("logs", nargs="+",
                        help="log file(s), glob(s), or directory")
    parser.add_argument("--rules", metavar="FILE",
                        help="optional JSON regex adapter rules")
    parser.add_argument("--preset", default="auto",
                        choices=["auto", "jsonl", "all", "none"],
                        help="log parser preset (default auto)")
    parser.add_argument("--marker", default="0xdeadbeef",
                        help="controlled / memory marker value (default 0xdeadbeef)")
    parser.add_argument("--json", "--json-report", dest="json_report", metavar="FILE",
                        help="write machine-readable JSON report")
    parser.add_argument("--csv", "--csv-report", dest="csv_report", metavar="FILE",
                        help="write findings CSV report")
    parser.add_argument("--min-severity", default="INFO", type=lambda s: s.upper(),
                        choices=list(UMD_SEVERITY_RANK.keys()),
                        help="minimum severity to display/export (default INFO)")
    parser.add_argument("--fail-on", default="NONE", type=lambda s: s.upper(),
                        choices=["NONE", "LOW", "WARNING", "MEDIUM", "HIGH", "CRITICAL"],
                        help="return exit code 1 if any finding meets this severity")
    parser.add_argument("--quiet", action="store_true", help="suppress console report")
    parser.add_argument("--sort-timestamps", action="store_true",
                        help="sort events by parsed timestamp (input order is default)")
    return parser


def _combine_report_dicts(reports, min_severity):
    allocations = []
    findings = []
    total_findings = 0
    sessions = defaultdict(int)
    threads = defaultdict(int)
    event_counts = defaultdict(int)
    severity_counts = defaultdict(int)
    tracked = []
    memory_obs = 0
    parser_totals = {"total_lines": 0, "matched": 0, "unrecognized": 0,
                     "errors": 0, "error_samples": [], "unrecognized_samples": []}
    inputs = []
    for rep in reports:
        d = rep.to_dict(min_severity=min_severity)
        inputs.extend(d.get("inputs", []))
        allocations.extend(d.get("allocations", []))
        findings.extend(d.get("findings", []))
        total_findings += d.get("findings_total", 0)
        for k, v in (d.get("sessions") or {}).items():
            sessions[k] += v
        for k, v in (d.get("threads") or {}).items():
            threads[k] += v
        for k, v in (d.get("event_counts") or {}).items():
            event_counts[k] += v
        for k, v in (d.get("severity_counts") or {}).items():
            severity_counts[k] += v
        tracked.extend(d.get("tracked_addresses", []))
        memory_obs += d.get("memory_observations", 0)
        p = d.get("parser") or {}
        for k in ("total_lines", "matched", "unrecognized", "errors"):
            parser_totals[k] += p.get(k, 0)
        parser_totals["error_samples"].extend(p.get("error_samples", [])[:5])
        parser_totals["unrecognized_samples"].extend(p.get("unrecognized_samples", [])[:2])
    return {
        "version": UMD_VERSION,
        "inputs": inputs,
        "allocations": allocations,
        "findings": findings,
        "findings_total": total_findings,
        "severity_counts": dict(severity_counts),
        "sessions": dict(sessions),
        "threads": dict(threads),
        "event_counts": dict(event_counts),
        "tracked_addresses": sorted(set(tracked)),
        "memory_observations": memory_obs,
        "parser": parser_totals,
    }


def cmd_memdiag(args):
    files, missing = _expand_log_inputs(args.logs)
    if missing:
        eprint(f"not found / no matching log(s): {', '.join(missing)}")
        return 2
    if not files:
        eprint("no input logs")
        return 2
    try:
        marker = int(args.marker, 0) if isinstance(args.marker, str) else int(args.marker)
        if marker < 0:
            raise ValueError("marker must be >= 0")
    except Exception as exc:
        eprint(f"invalid --marker {args.marker!r}: {exc}")
        return 2
    custom_rules = None
    if args.rules:
        try:
            custom_rules = load_rules(args.rules)
        except Exception as exc:
            eprint(f"failed to load rules {args.rules}: {exc}")
            return 2
    reports = []
    apps = []
    for filename in files:
        app = UniversalDiagnostics(rules=custom_rules, preset=args.preset,
                                   marker=marker, run_name=Path(filename).stem)
        try:
            app.analyse(filename, sort_timestamps=args.sort_timestamps)
        except Exception as exc:
            eprint(f"analysis failed for {filename}: {exc}")
            return 2
        rep = ReportingEngine(app.allocations, app.timeline, app.detector,
                              parser=app.parser, inputs=[filename])
        apps.append(app)
        reports.append(rep)
        if not args.quiet:
            rep.console(min_severity=args.min_severity)
    if len(reports) > 1 and not args.quiet:
        all_findings = [f for app in apps for f in app.detector.findings]
        sev = defaultdict(int)
        for f in all_findings:
            sev[f.severity] += 1
        print("\n" + "=" * 68)
        print(f" COMBINED SUMMARY ({len(files)} files)")
        print(f" TOTAL FINDINGS: {len(all_findings)} | SEVERITIES: {dict(sorted(sev.items()))}")
    if args.json_report:
        try:
            if len(reports) == 1:
                data = reports[0].to_dict(min_severity=args.min_severity)
            else:
                data = _combine_report_dicts(reports, args.min_severity)
            with open(args.json_report, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
        except Exception as exc:
            eprint(f"failed to write JSON report {args.json_report}: {exc}")
            return 2
        if not args.quiet:
            print("\nJSON report written:", args.json_report)
    if args.csv_report:
        try:
            findings = []
            for app in apps:
                findings.extend(app.detector.results(args.min_severity))
            write_findings_csv(args.csv_report, findings)
        except Exception as exc:
            eprint(f"failed to write CSV report {args.csv_report}: {exc}")
            return 2
        if not args.quiet:
            print("CSV report written:", args.csv_report)
    threshold = _fail_on_rank(args.fail_on)
    if threshold is not None:
        for app in apps:
            for f in app.detector.findings:
                if UMD_SEVERITY_RANK.get(f.severity, 0) >= threshold:
                    return 1
    return 0


def umd_main(argv=None):
    parser = argparse.ArgumentParser(
        prog="h_analyser.py",
        description="Universal Memory Diagnostics v2.2 (lifecycle / pointer / leak analyzer)",
    )
    add_memdiag_args(parser)
    args = parser.parse_args(argv)
    return cmd_memdiag(args)



# ---------------------------------------------------------------------------
# PE and binary analysis tools
# ---------------------------------------------------------------------------
def _pe_info(path):
    """Return (pe, imagebase, file_size, sections list) for a PE file."""
    if pefile is None:
        raise RuntimeError("pefile is not installed")
    pe = pefile.PE(str(path), fast_load=True)
    ib = int(pe.OPTIONAL_HEADER.ImageBase)
    secs = []
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode(errors="ignore")
        vsize = int(sec.Misc_VirtualSize)
        rsize = int(sec.SizeOfRawData)
        secs.append({
            "name": name,
            "va": int(sec.VirtualAddress),
            "vsize": vsize,
            "raw": int(sec.PointerToRawData),
            "rsize": rsize,
            "span": max(vsize, rsize),
        })
    return pe, ib, Path(path).stat().st_size, secs


def _sections_lookup_rva(secs, rva):
    for sec in secs:
        if sec["va"] <= rva < sec["va"] + sec["span"]:
            if rva - sec["va"] < sec["rsize"]:
                return sec, sec["raw"] + (rva - sec["va"])
            return sec, None
    return None, None


def _sections_lookup_off(secs, off):
    for sec in secs:
        if sec["raw"] <= off < sec["raw"] + sec["rsize"]:
            return sec, sec["va"] + (off - sec["raw"])
    return None, None


def _resolve_pe_value(pe, ib, file_size, secs, value, kind="auto"):
    """Resolve a VA/RVA/file offset to a dict with kind, va, rva, off, section."""
    size_image = int(pe.OPTIONAL_HEADER.SizeOfImage)
    if kind == "auto":
        if ib and ib <= value < ib + size_image:
            kind = "va"
        elif value < size_image:
            kind = "rva"
        elif value < file_size:
            kind = "off"
        else:
            return None
    if kind == "va":
        rva = value - ib
        off = None
        sec, off = _sections_lookup_rva(secs, rva) if rva >= 0 else (None, None)
        return {"kind": kind, "va": value, "rva": rva, "off": off,
                "section": sec["name"] if sec else None}
    if kind == "rva":
        sec, off = _sections_lookup_rva(secs, value)
        return {"kind": kind, "va": ib + value, "rva": value, "off": off,
                "section": sec["name"] if sec else None}
    if kind == "off":
        sec, rva = _sections_lookup_off(secs, value)
        return {"kind": kind, "va": (ib + rva) if rva is not None else None,
                "rva": rva, "off": value,
                "section": sec["name"] if sec else None}
    raise ValueError(f"unknown kind: {kind}")


def _hexdump_bytes(data, base=0, width=16):
    lines = []
    for o in range(0, len(data), width):
        chunk = data[o:o + width]
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        lines.append(f"  {base + o:#x}: {chunk.hex():<{width * 2}} {asc}")
    return lines


def cmd_rva(args):
    path = Path(args.pe)
    if not path.exists():
        sys.exit(f"not found: {path}")
    try:
        pe, ib, fsize, secs = _pe_info(path)
        val = int(args.value, 0)
        info = _resolve_pe_value(pe, ib, fsize, secs, val, args.kind)
    except Exception as e:
        sys.exit(f"rva failed: {e}")
    if info is None:
        sys.exit(f"value {val:#x} is outside the PE image/file")
    print(f"file: {path} imagebase={ib:#x} size_of_image={pe.OPTIONAL_HEADER.SizeOfImage:#x}")
    print(f"input: {val:#x} ({info['kind']})")
    print(f"  VA       = {info['va']:#x}" if info['va'] is not None else "  VA       = ?")
    print(f"  RVA      = {info['rva']:#x}" if info['rva'] is not None else "  RVA      = ?")
    print(f"  file_off = {info['off']:#x}" if info['off'] is not None else "  file_off = ? (not backed by file data)")
    print(f"  section  = {info['section']}")
    if info["off"] is not None:
        with path.open("rb") as f:
            f.seek(info["off"])
            chunk = f.read(args.size)
        print(f"bytes ({len(chunk)}):")
        for line in _hexdump_bytes(chunk, info["va"] if info["va"] is not None else info["off"]):
            print(line)
    return 0


def cmd_disasm(args):
    path = Path(args.pe)
    if not path.exists():
        sys.exit(f"not found: {path}")
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    except Exception as e:
        sys.exit(f"capstone required: {e}")
    if args.raw:
        off = int(args.value, 0)
        base = int(args.base, 0)
        addr = base + off
        start_off = off
        with path.open("rb") as f:
            f.seek(off)
            code = f.read(args.length)
    else:
        try:
            pe, ib, fsize, secs = _pe_info(path)
            info = _resolve_pe_value(pe, ib, fsize, secs, int(args.value, 0), args.kind)
        except Exception as e:
            sys.exit(f"disasm failed: {e}")
        if info is None or info["off"] is None:
            sys.exit("value has no file-backed mapping")
        off = info["off"]
        addr = info["va"] if info["va"] is not None else (int(args.base, 0) + off)
        start_off = off
        with path.open("rb") as f:
            f.seek(off)
            code = f.read(args.length)
        print(f"file: {path} {info['kind']}={int(args.value,0):#x} "
              f"VA={info['va']:#x} RVA={info['rva']:#x} off={off:#x} sec={info['section']}")
    if args.raw:
        print(f"raw: file={path} off={start_off:#x} VA={addr:#x}")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    n = 0
    for insn in md.disasm(code, addr):
        bs = insn.bytes.hex()
        print(f"  {insn.address:#x}: {bs:<24s} {insn.mnemonic:<8s} {insn.op_str}")
        n += 1
        if n >= args.count:
            break
    if n == 0:
        print("  (no instructions decoded)")
    return 0


def _ascii_utf16_strings(data, min_len, encodings, max_len, flt):
    import re as _re
    out = []
    if "ascii" in encodings:
        rx = _re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        for m in rx.finditer(data):
            s = m.group(0).decode("ascii", errors="ignore")[:max_len]
            if flt and not flt.search(s):
                continue
            out.append((m.start(), "ascii", s))
    if "utf16le" in encodings:
        rx = _re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
        for m in rx.finditer(data):
            try:
                s = m.group(0).decode("utf-16le", errors="ignore")[:max_len]
            except Exception:
                continue
            if not s or (flt and not flt.search(s)):
                continue
            out.append((m.start(), "utf16le", s))
    out.sort(key=lambda x: x[0])
    return out


def cmd_strings(args):
    path = Path(args.file)
    if not path.exists():
        sys.exit(f"not found: {path}")
    data = path.read_bytes()
    encs = {"both": {"ascii", "utf16le"}, "ascii": {"ascii"}, "utf16le": {"utf16le"},
            "utf16": {"utf16le"}}.get(args.encoding, {"ascii", "utf16le"})
    flt = re.compile(args.filter) if args.filter else None
    pe = None
    ib = 0
    secs = []
    if data[:2] == b"MZ" and not args.raw:
        try:
            pe, ib, _fs, secs = _pe_info(path)
        except Exception:
            pe = None
            secs = []
    hits = _ascii_utf16_strings(data, args.min, encs, args.max_len, flt)
    seen = set()
    shown = 0
    total = 0
    for off, enc, text in hits:
        if args.dedupe:
            if text in seen:
                continue
            seen.add(text)
        total += 1
        if args.limit and shown >= args.limit:
            continue
        extra = ""
        if pe is not None:
            sec, rva = _sections_lookup_off(secs, off)
            if rva is not None:
                extra = f" rva={rva:#x} va={ib + rva:#x} sec={sec['name'] if sec else '?'}"
        print(f"off={off:#x}{extra} {enc} len={len(text)} \"{text}\"")
        shown += 1
    print(f"strings: {total} matched, {shown} shown (min={args.min})")
    return 0


def _parse_search_pattern(spec):
    """Parse hex/wildcard, ascii:..., or utf16:... into (pattern list[int|None], label)."""
    low = spec.lower()
    if low.startswith("ascii:"):
        raw = spec[6:].encode("latin1", errors="strict")
        return list(raw), f"ascii:{spec[6:]}"
    if low.startswith("utf16:") or low.startswith("utf16le:"):
        txt = spec.split(":", 1)[1]
        raw = txt.encode("utf-16le")
        return list(raw), f"utf16le:{txt}"
    cleaned = re.sub(r"[\s,_-]+", "", spec)
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) % 2:
        cleaned += "?"
    pat = []
    for i in range(0, len(cleaned), 2):
        tok = cleaned[i:i + 2]
        if "?" in tok:
            pat.append(None)
        else:
            try:
                pat.append(int(tok, 16))
            except ValueError:
                raise ValueError(f"bad hex token {tok!r}")
    return pat, "hex:" + (spec if len(spec) <= 80 else spec[:77] + "...")


def _scan_pattern_bytes(data, pat, limit=100):
    n = len(pat)
    if n == 0 or all(b is None for b in pat):
        return []
    first = next(i for i, b in enumerate(pat) if b is not None)
    anchor = bytes([pat[first]])
    hits = []
    pos = 0
    while True:
        j = data.find(anchor, pos)
        if j < 0:
            break
        off = j - first
        if off >= 0 and off + n <= len(data):
            ok = True
            for k, b in enumerate(pat):
                if b is not None and data[off + k] != b:
                    ok = False
                    break
            if ok:
                hits.append(off)
                if len(hits) >= limit:
                    break
        pos = j + 1
    return hits


def cmd_search_bytes(args):
    import logging
    path = Path(args.file)
    if not path.exists():
        sys.exit(f"not found: {path}")
    try:
        pat, label = _parse_search_pattern(args.pattern)
    except Exception as e:
        sys.exit(f"bad pattern: {e}")
    if not pat or all(b is None for b in pat):
        sys.exit("pattern must contain at least one fixed byte")
    data = path.read_bytes()
    ctx = args.context
    hits = 0
    # Try minidump first unless --raw; otherwise raw/PE.
    mf = None
    if not args.raw and data[:4] == b"MDMP":
        try:
            logging.disable(logging.CRITICAL)
            from minidump.minidumpfile import MinidumpFile
            mf = MinidumpFile.parse(str(path))
        except Exception:
            mf = None
    print(f"file: {path} ({len(data):,} bytes) pattern={label} len={len(pat)}")
    if mf is not None:
        print("mode: minidump virtual memory segments")
        reader = mf.get_reader()
        for seg in iter_memory_segments(mf):
            va = getattr(seg, "start_virtual_address", getattr(seg, "StartOfMemoryRange", 0))
            sz = getattr(seg, "size", 0)
            if not sz:
                ml = getattr(seg, "MemoryLocation", None)
                if ml is not None:
                    sz = ml.DataSize
            if sz <= 0:
                continue
            if sz > 0x8000000:
                sz = 0x8000000
            try:
                d = reader.read(va, sz)
            except Exception:
                continue
            for off in _scan_pattern_bytes(d, pat, limit=max(1, args.limit - hits)):
                a = va + off
                hx = d[max(0, off - ctx):off + len(pat) + ctx].hex()
                print(f"VA={a:#x} seg={va:#x} off_in_seg={off:#x} ctx={hx}")
                hits += 1
                if hits >= args.limit:
                    break
            if hits >= args.limit:
                break
        print(f"matches: {hits}")
        return 0
    pe = None
    ib = 0
    secs = []
    if data[:2] == b"MZ":
        try:
            pe, ib, _fs, secs = _pe_info(path)
        except Exception:
            pe = None
    print("mode: raw/PE file")
    for off in _scan_pattern_bytes(data, pat, limit=args.limit):
        extra = ""
        if pe is not None:
            sec, rva = _sections_lookup_off(secs, off)
            if rva is not None:
                extra = f" rva={rva:#x} va={ib + rva:#x} sec={sec['name'] if sec else '?'}"
        hx = data[max(0, off - ctx):off + len(pat) + ctx].hex()
        print(f"off={off:#x}{extra} ctx={hx}")
        hits += 1
        if hits >= args.limit:
            break
    print(f"matches: {hits}")
    return 0


def _detect_file_type(head):
    if head.startswith(b"MZ"):
        return "PE/MZ"
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head.startswith(b"MDMP"):
        return "minidump"
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    if head.startswith(b"\x0a\x0d\x0d\x0a"):
        return "pcapng"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head and all(9 <= b < 127 or b in (10, 13, 9) for b in head[:64]):
        return "text"
    return "data"


def cmd_file_hash(args):
    import hashlib
    results = []
    for name in args.files:
        p = Path(name)
        if not p.is_file():
            eprint(f"not found: {p}")
            continue
        h256 = hashlib.sha256()
        h1 = hashlib.sha1()
        h5 = hashlib.md5()
        size = 0
        with p.open("rb") as f:
            head = f.read(64)
            f.seek(0)
            for chunk in iter(lambda: f.read(1 << 20), b""):
                size += len(chunk)
                h256.update(chunk)
                h1.update(chunk)
                h5.update(chunk)
        rec = {
            "file": str(p),
            "size": size,
            "type": _detect_file_type(head),
            "sha256": h256.hexdigest(),
            "sha1": h1.hexdigest(),
            "md5": h5.hexdigest(),
        }
        results.append(rec)
        if not args.json:
            print(f"file: {rec['file']}")
            print(f"  size={size:,} type={rec['type']}")
            print(f"  sha256={rec['sha256']}")
            print(f"  sha1  ={rec['sha1']}")
            print(f"  md5   ={rec['md5']}")
    if args.json:
        print(json.dumps(results, indent=2))
    return 0 if results else 1


def _shannon_entropy(data):
    import math
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def cmd_entropy(args):
    path = Path(args.file)
    if not path.exists():
        sys.exit(f"not found: {path}")
    data = path.read_bytes()
    ent = _shannon_entropy(data)
    print(f"file: {path} ({len(data):,} bytes) type={_detect_file_type(data[:64])}")
    print(f"overall entropy = {ent:.4f} bits/byte (0=constant, 8=random)")
    rows = [{"name": "FILE", "va": 0, "off": 0, "size": len(data), "entropy": round(ent, 4)}]
    if data[:2] == b"MZ" and not args.raw:
        try:
            pe, ib, _fs, secs = _pe_info(path)
            print("PE sections:")
            for sec in secs:
                chunk = data[sec["raw"]:sec["raw"] + sec["rsize"]]
                se = _shannon_entropy(chunk)
                rows.append({"name": sec["name"], "va": sec["va"], "off": sec["raw"],
                             "size": len(chunk), "entropy": round(se, 4)})
                flag = " HIGH" if se >= 7.0 else ""
                print(f"  {sec['name']:<8s} va={sec['va']:#x} off={sec['raw']:#x} "
                      f"size={len(chunk):>8d} entropy={se:.4f}{flag}")
            # overlay = bytes not covered by any section raw data
            covered = sum(s["rsize"] for s in secs)
            if len(data) > covered:
                print(f"  overlay/other bytes: {len(data) - covered:,}")
        except Exception as e:
            print(f"  (PE section parse failed: {e})")
    if args.json:
        print(json.dumps(rows, indent=2))
    # exit 1 if any high entropy section (useful for scripts)
    if args.fail_high and any(r["entropy"] >= args.threshold for r in rows[1:]):
        return 1
    return 0


def cmd_make_profile(args):
    path = Path(args.pe)
    if not path.exists():
        sys.exit(f"not found: {path}")
    module = (args.module or path.name).lower()
    try:
        _pe, ib, _fs, _secs = _pe_info(path)
    except Exception as e:
        sys.exit(f"PE parse failed: {e}")
    sha = sha256_file(path)
    rvas = {}
    bin_ref = str(path.resolve())
    if args.copy:
        bdir = HERE / "binaries"
        bdir.mkdir(exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", args.name)
        dest = bdir / f"{Path(module).stem}_{safe}{Path(module).suffix}"
        import shutil
        shutil.copyfile(path, dest)
        bin_ref = str(dest.relative_to(HERE)).replace("\\", "/")
    entry = {
        "label": args.label or args.name,
        "binaries": {module: bin_ref},
        "hashes": {module: sha},
        "rvas": {module: rvas},
        "notes": args.notes or f"Generated by make-profile v{TOOLKIT_VERSION}; imagebase={ib:#x}",
    }
    prof_path = Path(args.profiles or DEFAULT_PROFILES)
    if args.update:
        if prof_path.exists():
            doc = json.loads(prof_path.read_text())
        else:
            doc = {"version": 1, "description": "Generated profiles", "profiles": {}}
        doc.setdefault("profiles", {})
        if args.name in doc["profiles"] and not args.force:
            sys.exit(f"profile {args.name!r} already exists in {prof_path}; use --force to overwrite")
        doc["profiles"][args.name] = entry
        prof_path.write_text(json.dumps(doc, indent=2) + "\n")
        print(f"updated {prof_path}: profile={args.name} module={module} "
              f"sha256={sha} rvas={len(rvas)}")
    else:
        print(json.dumps({"profiles": {args.name: entry}}, indent=2))
    return 0


# ---------------------------------------------------------------------------
# LFH slot-state model
# ---------------------------------------------------------------------------
from dataclasses import dataclass as _lfh_dataclass, field as _lfh_field
from typing import List as _LfhList, Optional as _LfhOptional

@_lfh_dataclass
class HeapSlot:
    index: int
    allocated: bool = False
    label: _LfhOptional[str] = None

@_lfh_dataclass
class LFHModel:
    slot_count: int = 32
    slots: _LfhList[HeapSlot] = _lfh_field(default_factory=list)

    def __post_init__(self):
        if (not isinstance(self.slot_count, int)
                or isinstance(self.slot_count, bool)
                or self.slot_count < 0):
            raise ValueError("slot_count must be a non-negative integer")
        if not self.slots:
            self.slots = [HeapSlot(i) for i in range(self.slot_count)]
            return
        if not isinstance(self.slots, list):
            raise TypeError("slots must be a list of HeapSlot objects")
        if len(self.slots) != self.slot_count:
            raise ValueError(
                f"slots length {len(self.slots)} does not match slot_count {self.slot_count}")
        for position, slot in enumerate(self.slots):
            if not isinstance(slot, HeapSlot):
                raise TypeError(f"slot {position} is not a HeapSlot")
            if slot.index != position:
                raise ValueError(
                    f"slot at position {position} has mismatched index {slot.index}")
            if not isinstance(slot.allocated, bool):
                raise TypeError(f"slot {position} allocated flag is not bool")
            if slot.label is not None and not isinstance(slot.label, str):
                raise TypeError(f"slot {position} label must be a string or None")

    def _check_index(self, index):
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("index must be an integer")
        if not 0 <= index < len(self.slots):
            raise IndexError(f"slot index {index} out of range 0..{len(self.slots) - 1}")

    def allocate(self, index, label="unknown"):
        self._check_index(index)
        slot = self.slots[index]
        if slot.allocated:
            raise ValueError(f"Slot {index} already occupied")
        if label is not None and not isinstance(label, str):
            label = str(label)
        slot.allocated = True
        slot.label = label
        return slot

    def free(self, index):
        self._check_index(index)
        slot = self.slots[index]
        if not slot.allocated:
            raise ValueError(f"Slot {index} already free")
        old_label = slot.label
        slot.allocated = False
        slot.label = None
        return old_label

    def allocate_first_free(self, label="unknown"):
        for slot in self.slots:
            if not slot.allocated:
                return self.allocate(slot.index, label)
        return None

    def bitmap(self):
        return [1 if slot.allocated else 0 for slot in self.slots]

    def bitmap_hex(self):
        value = 0
        for slot in self.slots:
            if slot.allocated:
                value |= 1 << slot.index
        width = max(1, (self.slot_count + 3) // 4)
        return f"0x{value:0{width}X}"

    def reset(self):
        for slot in self.slots:
            slot.allocated = False
            slot.label = None

    def to_dict(self):
        return {
            "slot_count": self.slot_count,
            "bitmap": self.bitmap(),
            "bitmap_hex": self.bitmap_hex(),
            "slots": [
                {"index": slot.index, "allocated": slot.allocated, "label": slot.label}
                for slot in self.slots
            ],
        }

    def display(self):
        print("\nLFH SLOT STATE")
        print("-" * 45)
        for slot in self.slots:
            state = "USED" if slot.allocated else "FREE"
            label = "-" if slot.label is None else slot.label
            print(f"Slot {slot.index:03d} | {state:4s} | {label}")
        print("\nBitmap:", self.bitmap())
        print("Hex:   ", self.bitmap_hex())


def lfh_self_test(verbose=True):
    heap = LFHModel(slot_count=32)
    heap.allocate(0, "Object A")
    heap.allocate(3, "Object B")
    heap.allocate(7, "Object C")
    heap.allocate(12, "Status buffer")
    heap.free(3)
    expected = [1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    assert heap.bitmap() == expected
    assert heap.bitmap_hex() == "0x00001081"
    for bad in (-1, 32, 100):
        try:
            heap.allocate(bad)
        except IndexError:
            pass
        else:
            raise AssertionError(f"allocate({bad}) should raise IndexError")
    try:
        heap.allocate(True)
    except TypeError:
        pass
    else:
        raise AssertionError("allocate(True) should raise TypeError")
    try:
        heap.allocate(0)
    except ValueError:
        pass
    else:
        raise AssertionError("double allocate should raise ValueError")
    try:
        heap.free(1)
    except ValueError:
        pass
    else:
        raise AssertionError("free on unallocated slot should raise ValueError")
    assert len(heap.slots) == 32
    if verbose:
        print("LFH self-test: PASS")
    return True


def _parse_alloc_spec(spec):
    if ":" in spec:
        idx_s, label = spec.split(":", 1)
    else:
        idx_s, label = spec, "unknown"
    return int(idx_s, 0), label


def cmd_lfh(args):
    if args.test:
        lfh_self_test(verbose=not args.quiet)
        return 0
    if args.demo:
        heap = LFHModel(slot_count=args.slots)
        heap.allocate(0, "Object A")
        heap.allocate(3, "Object B")
        heap.allocate(7, "Object C")
        heap.allocate(12, "Status buffer")
        heap.free(3)
    else:
        heap = LFHModel(slot_count=args.slots)
        for spec in args.alloc or []:
            try:
                idx, label = _parse_alloc_spec(spec)
                heap.allocate(idx, label)
            except (ValueError, TypeError, IndexError) as exc:
                sys.exit(f"lfh allocate {spec!r}: {exc}")
        for spec in args.free or []:
            try:
                heap.free(int(spec, 0))
            except (ValueError, TypeError, IndexError) as exc:
                sys.exit(f"lfh free {spec!r}: {exc}")
    if args.json:
        print(json.dumps(heap.to_dict(), indent=2))
    else:
        heap.display()
    return 0


TOOL_CATALOG = [
    ("profiles", "Lists every build profile stored in profiles.json, showing profile labels, modules, binary paths, RVA counts, hash availability and notes, so researchers confirm the correct target build and available offsets before analysis starts."),
    ("check-bin", "Computes a PE file's SHA-256 hash and matches it against every configured profile, printing the matching profile name, module and known RVA map, or clearly reporting no exact match for newly extracted or rebuilt binaries."),
    ("scan-bin", "Inventories any PE executable, DLL or driver: machine architecture, image base, subsystem, imports, exception functions and driver flags, giving fast static triage before choosing deeper reversing, disassembly or debugging work."),
    ("analyze-dump", "Parses a Windows minidump, reporting exception records and classification, unwinding x64 call stacks through PE .pdata tables, scanning chosen address references and optionally decoding allocator subsegment bitmaps for heap inspection."),
    ("pcap-stats", "Summarises packet captures quickly with packet counts, UDP datagrams, payload bytes, link type, top UDP flows and port pairs, supporting fast triage of small probes and larger captures."),
    ("dump-view", "Hexdumps any chosen virtual-address range from a minidump with an ASCII sidebar, useful for inspecting memory, embedded pointers and neighboring structures quickly during focused analysis sessions."),
    ("find-marker", "Searches minidumps, raw files, PE files or packet captures for marker values, including little-endian, big-endian and zero-padded variants, reporting virtual or file addresses plus surrounding context bytes for review."),
    ("sigscan", "Scans any binary or raw file for hexadecimal byte patterns containing wildcard bytes, reporting matching file offsets plus PE RVA, virtual address, section name and surrounding context bytes for patch or function discovery work."),
    ("rva", "Converts a PE virtual address, RVA or file offset between all three representations, identifies the containing section, and hexdumps nearby bytes at the resolved location for quick inspection during reversing work."),
    ("disasm", "Disassembles x64 instructions at a PE virtual address, RVA or file offset using capstone, printing machine bytes, mnemonics and operands for focused static analysis without loading a full interactive disassembler."),
    ("strings", "Extracts ASCII and UTF-16LE strings from binaries, dumps, captures or arbitrary files, optionally filtering, deduplicating and annotating each discovered string with PE RVA, virtual address and section name for fast binary analysis."),
    ("search-bytes", "Searches PE files, minidump virtual memory or raw files for hexadecimal, wildcard, ASCII or UTF-16 patterns, reporting matching virtual or file addresses, PE section mapping and surrounding context bytes for immediate inspection."),
    ("file-hash", "Computes SHA-256, SHA-1 and MD5 hashes together with file size and magic-based file-type detection for one or more files, optionally emitting clean JSON output for automation and reliable hash comparison checks."),
    ("entropy", "Calculates overall and per-PE-section Shannon entropy, flags high-entropy packed or encrypted sections, reports overlay bytes, and supports JSON output plus threshold-based exit status for scripted malware and packer triage."),
    ("make-profile", "Generates or updates a profiles.json build entry from an extracted PE file, automatically populating module key, SHA-256 hash, optional binaries copy and descriptive notes for repeatable multi-build analysis workflows."),
    ("lfh", "Models a fixed-size LFH-style slot table with allocation and free operations, validation of indices and labels, list and hex bitmaps, reset, JSON export and a built-in self-test for quick heap-state checks."),
    ("memdiag", "Universal Memory Diagnostics engine: parses JSONL events or custom regex rules, tracking allocations, pointer slots, frees, stale references, dangling pointers, leaks, markers and exceptions into console, JSON and CSV reports."),
    ("selftest", "Verifies profiles.json and referenced binaries exist, recomputes SHA-256 hashes for configured files, reports toolkit version and binary directory state, then returns clear pass or fail for quick validation of the local environment."),
    ("list-tools", "Prints this complete catalog of toolkit commands and companion scripts with each short description and word count, helping users quickly discover available capabilities without opening the README file by hand."),
    ("win_dbg.py", "Windows guest debugger using ctypes only: attaches to services or GUI applications, sets software breakpoints and hardware watchpoints, logs exceptions and registers, and launches new GUI processes without requiring external Python packages."),
    ("kernel_dbg.py", "Windows kernel and driver debugging frontend driving cdb, kd or windbg for crash dumps, KDNET or serial connections, with built-in driver, memory and crash scripts plus clean scripted support for custom WinDbg commands."),
    ("frida_hook.py", "Host-side Frida wrapper for Windows user-mode processes: hooks profile RVAs, logs arguments and return values, traces small heap allocations and frees, watches memory pages and spawns GUI targets for flexible dynamic inspection work."),
    ("h_analyser.py", "Standalone front-end that runs the integrated Universal Memory Diagnostics analyzer on one or many logs without typing toolbelt memdiag, offering identical options, output formatting and JSON or CSV reports for convenient workflows."),
    ("test_umd.py", "Unit and CLI regression suite for Universal Memory Diagnostics: validates JSONL lifecycle detection, pointer leaks, custom regex rules, slot context scoping, exception deduplication and report export behavior using focused automated tests."),
    ("test_toolkit.py", "Regression suite for toolkit commands: verifies PE address conversion, disassembly, strings, search, entropy, hashes, profile generation, pcap parsing and companion script command-line interfaces across detailed automated tests."),
]


def cmd_list_tools(args):
    print(f"{TOOLKIT_NAME} v{TOOLKIT_VERSION} - tools")
    print("=" * 78)
    for name, desc in TOOL_CATALOG:
        words = len(desc.split())
        print(f"{name:16s} ({words:2d}w) {desc}")
    return 0


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--version', action='version', version=f'{TOOLKIT_NAME} {TOOLKIT_VERSION}')
    ap.add_argument('--profiles', default=str(DEFAULT_PROFILES))
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('profiles'); p.set_defaults(func=cmd_profiles)
    p = sub.add_parser('check-bin'); p.add_argument('pe'); p.set_defaults(func=cmd_check_bin)
    p = sub.add_parser('scan-bin'); p.add_argument('pe'); p.add_argument('--max-functions', type=int, default=200); p.set_defaults(func=cmd_scan_bin)
    p = sub.add_parser('analyze-dump'); p.add_argument('dump'); p.add_argument('--addr'); p.add_argument('--subsegment'); p.add_argument('--frames', type=int, default=25); p.set_defaults(func=cmd_analyze_dump)
    p = sub.add_parser('pcap-stats'); p.add_argument('pcap'); p.set_defaults(func=cmd_pcap_stats)
    p = sub.add_parser('rva'); p.add_argument('pe'); p.add_argument('value'); p.add_argument('--kind', choices=['auto','va','rva','off'], default='auto'); p.add_argument('--size', type=lambda x:int(x,0), default=0x40); p.set_defaults(func=cmd_rva)
    p = sub.add_parser('disasm'); p.add_argument('pe'); p.add_argument('value'); p.add_argument('--kind', choices=['auto','va','rva','off'], default='auto'); p.add_argument('--count', type=int, default=20); p.add_argument('--length', type=lambda x:int(x,0), default=0x100); p.add_argument('--raw', action='store_true'); p.add_argument('--base', default='0x0'); p.set_defaults(func=cmd_disasm)
    p = sub.add_parser('strings'); p.add_argument('file'); p.add_argument('--min', type=int, default=4); p.add_argument('--max-len', type=int, default=256); p.add_argument('--limit', type=int, default=500); p.add_argument('--encoding', choices=['both','ascii','utf16le','utf16'], default='both'); p.add_argument('--filter'); p.add_argument('--dedupe', action='store_true'); p.add_argument('--raw', action='store_true'); p.set_defaults(func=cmd_strings)
    p = sub.add_parser('search-bytes'); p.add_argument('file'); p.add_argument('pattern'); p.add_argument('--limit', type=int, default=100); p.add_argument('--context', type=int, default=8); p.add_argument('--raw', action='store_true'); p.set_defaults(func=cmd_search_bytes)
    p = sub.add_parser('file-hash'); p.add_argument('files', nargs='+'); p.add_argument('--json', action='store_true'); p.set_defaults(func=cmd_file_hash)
    p = sub.add_parser('entropy'); p.add_argument('file'); p.add_argument('--raw', action='store_true'); p.add_argument('--json', action='store_true'); p.add_argument('--threshold', type=float, default=7.0); p.add_argument('--fail-high', action='store_true'); p.set_defaults(func=cmd_entropy)
    p = sub.add_parser('make-profile'); p.add_argument('pe'); p.add_argument('--name', required=True); p.add_argument('--module', help='module name used as key in profiles.json (default: PE filename)'); p.add_argument('--label'); p.add_argument('--notes'); p.add_argument('--copy', action='store_true'); p.add_argument('--update', action='store_true'); p.add_argument('--force', action='store_true'); p.add_argument('--profiles', default=argparse.SUPPRESS, help='profiles.json path (also accepted before subcommand)'); p.set_defaults(func=cmd_make_profile)
    p = sub.add_parser('list-tools'); p.set_defaults(func=cmd_list_tools)
    p = sub.add_parser('dump-view'); p.add_argument('dump'); p.add_argument('va'); p.add_argument('--size', type=int, default=0x100); p.set_defaults(func=cmd_dump_view)
    p = sub.add_parser('sigscan'); p.add_argument('pe'); p.add_argument('pattern'); p.add_argument('--limit', type=int, default=50); p.set_defaults(func=cmd_sigscan)
    p = sub.add_parser('find-marker'); p.add_argument('file'); p.add_argument('--marker', default='0xdeadbeef'); p.add_argument('--limit', type=int, default=100); p.add_argument('--raw', action='store_true'); p.set_defaults(func=cmd_find_marker)
    p = sub.add_parser('lfh', help='LFH slot-state model: allocate/free slots, show list/hex bitmap, self-test')
    p.add_argument('--slots', type=int, default=32, help='slot count (default 32)')
    p.add_argument('--alloc', action='append', metavar='INDEX[:LABEL]', help='allocate a slot (repeatable)')
    p.add_argument('--free', action='append', metavar='INDEX', help='free a slot (repeatable)')
    p.add_argument('--json', action='store_true', help='emit JSON state')
    p.add_argument('--demo', action='store_true', help='run built-in demo sequence')
    p.add_argument('--test', action='store_true', help='run LFH self-test')
    p.add_argument('--quiet', action='store_true', help='suppress self-test output')
    p.set_defaults(func=cmd_lfh)
    p = sub.add_parser('memdiag', aliases=['umd', 'lifecycle', 'hlife', 'h-analyse'], help='Universal Memory Diagnostics v2.2 (lifecycle/pointer analyzer)')
    add_memdiag_args(p); p.set_defaults(func=cmd_memdiag)
    p = sub.add_parser('selftest'); p.set_defaults(func=cmd_selftest)
    args = ap.parse_args()
    rc = args.func(args)
    if isinstance(rc, int) and not isinstance(rc, bool) and rc != 0:
        sys.exit(rc)

if __name__ == '__main__':
    main()
