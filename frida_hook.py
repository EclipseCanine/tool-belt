#!/usr/bin/env python3
"""
frida_hook.py - Frida-based dynamic tracer for Windows user-mode targets
(service, GUI app, exe or DLL inside a process).

Requires the frida Python package on the host and frida-server running with
appropriate privileges in the target Windows VM or machine.

Examples:
  # attach to a process by PID; hook heap allocations/frees
  frida_hook.py --host <host>:27042 --pid 1200 --heap-hook --size-max 0x40

  # hook functions by module and RVA
  frida_hook.py --host <host>:27042 --name target.exe \
      --profile profiles.json --profile-name example_generic \
      --module target.exe --rva 0x1000:EntryPoint \
      --heap-hook --size-max 0x40 --duration 30 --log frida.log

  # attach to a GUI app by name or spawn one
  frida_hook.py --host <host>:27042 --name notepad.exe
  frida_hook.py --host <host>:27042 --spawn notepad.exe

Notes:
  * Frida is a dev-only instrumenter; it changes timing. Validate findings without it.
  * --rva adds entry hooks (argument logging). --heap-hook uses ntdll exports
    RtlAllocateHeap/RtlFreeHeap; filter sizes with --size-max.
"""
import argparse, json, os, sys, time, threading, pathlib

TOOLKIT_VERSION = "2.0.1"

try:
    import frida
except Exception as e:
    sys.stderr.write("frida Python package required (install frida with pip): %s\n" % e)
    sys.exit(2)

HERE = pathlib.Path(__file__).resolve().parent

JS_TEMPLATE = r"""
'use strict';
var CFG = __CFG__;
var log = function(s) { send({type:'log', msg:s}); };
var modBase = null;
if (CFG.module) {
    var m = Process.findModuleByName(CFG.module);
    if (!m) { log('module not found: ' + CFG.module); }
    else { modBase = m.base; log('module ' + CFG.module + ' base=' + modBase + ' size=0x' + m.size.toString(16)); }
}
function hexptr(p){ return p ? p.toString() : 'null'; }
function readQ(addr){ try { return addr.readPointer().toString(); } catch(e){ return 'err'; } }
function regDump(ctx){ try { return {rax:hexptr(ctx.rax), rcx:hexptr(ctx.rcx), rdx:hexptr(ctx.rdx), r8:hexptr(ctx.r8), r9:hexptr(ctx.r9), rsp:hexptr(ctx.rsp)}; } catch(e){ return {}; } }

if (CFG.hooks && modBase) {
    CFG.hooks.forEach(function(h){
        var addr = modBase.add(h.rva);
        try {
            Interceptor.attach(addr, {
                onEnter: function(args) {
                    this.ctx0 = regDump(this.context);
                    send({type:'hook', name:h.name, rva:'0x'+h.rva.toString(16), phase:'enter', regs:this.ctx0});
                },
                onLeave: function(retval) {
                    send({type:'hook', name:h.name, rva:'0x'+h.rva.toString(16), phase:'leave', ret:hexptr(retval)});
                }
            });
            log('hook ' + h.name + ' @ ' + addr + ' (rva 0x' + h.rva.toString(16) + ')');
        } catch(e) { log('hook failed ' + h.name + ': ' + e); }
    });
}

if (CFG.heapHook) {
    try {
        var alloc = Module.getExportByName('ntdll.dll', 'RtlAllocateHeap');
        var free  = Module.getExportByName('ntdll.dll', 'RtlFreeHeap');
        Interceptor.attach(alloc, {
            onEnter: function(args) { this.size = args[2].toInt32(); this.flags = args[1].toInt32(); },
            onLeave: function(ret) {
                if (CFG.sizeMax > 0 && this.size > CFG.sizeMax) return;
                send({type:'alloc', size:this.size, flags:this.flags, ret:hexptr(ret),
                      caller: hexptr(this.returnAddress), tid: Process.getCurrentThreadId()});
            }
        });
        Interceptor.attach(free, {
            onEnter: function(args) {
                send({type:'free', ptr:hexptr(args[2]), caller: hexptr(this.returnAddress),
                      tid: Process.getCurrentThreadId()});
            }
        });
        log('heap hooks installed (RtlAllocateHeap/RtlFreeHeap) sizeMax=0x' + CFG.sizeMax.toString(16));
    } catch(e) { log('heap hook failed: ' + e); }
}

if (CFG.watchAddr) {
    var wbase = ptr(CFG.watchAddr);
    try {
        var ranges = Process.enumerateRanges({protection:'rw-', coalesce:true});
        var page = wbase.and(ptr('0xfffffffffffff000'));
        MemoryAccessMonitor.enable({base: page, size: 0x1000}, {
            onAccess: function(details) {
                send({type:'access', from:hexptr(details.from), address:hexptr(details.address),
                      protection:details.protection, pageProtection:details.pageProtection,
                      tid: Process.getCurrentThreadId()});
            }
        });
        log('MemoryAccessMonitor page watch on ' + page + ' for ' + wbase);
    } catch(e) { log('watch failed: ' + e); }
}
send({type:'ready'});
"""

def build_js(args, profile, rva_specs):
    hooks = []
    mod_default = args.module or ""
    # from profile
    if profile and args.profile_name:
        p = profile.get('profiles', {}).get(args.profile_name, {})
        rvas = p.get('rvas', {})
        for mod, rvmap in rvas.items():
            if mod.lower() != mod_default.lower(): continue
            for name, rva in rvmap.items():
                if isinstance(rva, int) and name in (args.hook_name or []):
                    hooks.append({'name': name, 'rva': rva})
    for spec in rva_specs:
        try:
            rva_s, name = spec.split(':', 1)
        except ValueError:
            rva_s, name = spec, f"rva_{spec}"
        hooks.append({'name': name, 'rva': int(rva_s, 0)})
    cfg = {
        'module': mod_default if (hooks or args.module) else None,
        'hooks': hooks,
        'heapHook': bool(args.heap_hook),
        'sizeMax': args.size_max,
        'watchAddr': args.watch_addr,
    }
    return JS_TEMPLATE.replace('__CFG__', json.dumps(cfg))

def on_message(message, data):
    if message.get('type') == 'send':
        p = message.get('payload', {})
        if p.get('type') == 'log':
            print('[frida]', p.get('msg'), flush=True)
        else:
            # compact one-line JSON
            print(json.dumps(p, separators=(',', ':')), flush=True)
    elif message.get('type') == 'error':
        print('[frida-error]', message.get('stack') or message.get('description'), flush=True)
    else:
        print('[frida-msg]', message, flush=True)

def main():
    ap = argparse.ArgumentParser(description="Frida dynamic tracer for any Windows user-mode process")
    ap.add_argument('--version', action='version', version=f'frida_hook.py {TOOLKIT_VERSION}')
    ap.add_argument('--host', help='frida-server host:port (e.g. host:27042); omit for local')
    ap.add_argument('--device', default=None, help='frida device id/type (local/usb)')
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--pid', type=int)
    g.add_argument('--name', help='process image name (e.g. svchost.exe)')
    g.add_argument('--spawn', help='path to EXE/GUI to spawn suspended and instrument')
    ap.add_argument('--profile')
    ap.add_argument('--profile-name')
    ap.add_argument('--module', default='')
    ap.add_argument('--rva', action='append', default=[], help='RVA[:name] in --module to hook')
    ap.add_argument('--hook-name', action='append', default=[], help='profile RVA name to hook (repeatable)')
    ap.add_argument('--heap-hook', action='store_true', help='hook ntdll RtlAllocateHeap/RtlFreeHeap')
    ap.add_argument('--size-max', type=lambda x:int(x,0), default=0x40, help='only log allocs <= size-max (0=all)')
    ap.add_argument('--watch-addr', help='hex VA to page-watch (MemoryAccessMonitor)')
    ap.add_argument('--duration', type=float, default=0, help='0=until Ctrl-C')
    ap.add_argument('--log', help='append JSON event log to file')
    ap.add_argument('--list-processes', action='store_true')
    args = ap.parse_args()

    if args.host:
        dev = frida.get_device_manager().add_remote_device(args.host)
    elif args.device:
        dev = frida.get_device_manager().get_device(args.device)
    else:
        dev = frida.get_local_device()

    if args.list_processes:
        for p in dev.enumerate_processes():
            print(p.pid, p.name)
        return

    profile = json.loads(pathlib.Path(args.profile).read_text()) if args.profile and os.path.exists(args.profile) else None
    js = build_js(args, profile, args.rva)
    logf = open(args.log, 'a', buffering=1) if args.log else None

    def handle(msg, data):
        if logf:
            if msg.get('type') == 'send':
                logf.write(json.dumps(msg.get('payload', {}), separators=(',', ':')) + "\n")
            else:
                logf.write(json.dumps(msg) + "\n")
        on_message(msg, data)

    spawned = False
    if args.spawn:
        pid = dev.spawn([args.spawn])
        sess = dev.attach(pid)
        script = sess.create_script(js)
        script.on('message', handle)
        script.load()
        dev.resume(pid)
        spawned = True
        print(f"[*] spawned {args.spawn} pid={pid}", flush=True)
    else:
        target = args.pid if args.pid else args.name
        sess = dev.attach(target)
        script = sess.create_script(js)
        script.on('message', handle)
        script.load()
        print(f"[*] attached to {target}", flush=True)
    try:
        if args.duration and args.duration > 0:
            time.sleep(args.duration)
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        try: sess.detach()
        except Exception: pass
        print("[*] detached", flush=True)

if __name__ == '__main__':
    main()
