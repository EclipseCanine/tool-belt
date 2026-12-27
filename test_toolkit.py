#!/usr/bin/env python3
"""Regression tests for Tool Belt commands."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOLBELT = HERE / "toolbelt.py"
PY = sys.executable

sys.path.insert(0, str(HERE))
import toolbelt as T


def run(args, timeout=120):
    return subprocess.run([PY, str(TOOLBELT)] + list(args),
                          capture_output=True, text=True, timeout=timeout)


def make_pcap(path):
    global_hdr = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    payload = b'abcd'
    udp = struct.pack('>HHHH', 1234, 5678, 8 + len(payload), 0) + payload
    total_len = 20 + len(udp)
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, total_len, 0x1234, 0, 64, 17, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    eth = b'\x00' * 12 + b'\x08\x00'
    pkt = eth + ip + udp
    rec = struct.pack('<IIII', 1, 0, len(pkt), len(pkt)) + pkt
    path.write_bytes(global_hdr + rec)


class ToolkitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="toolbelt_test_")
        cls.dir = Path(cls.tmp.name)
        pdlls = sorted((HERE / "binaries").glob("*.dll"))
        cls.PE = pdlls[0] if pdlls else None

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def write(self, name, data):
        p = self.dir / name
        if isinstance(data, str):
            p.write_text(data, encoding="utf-8")
        else:
            p.write_bytes(data)
        return p

    def test_version_and_list_tools(self):
        r = run(["--version"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), f"{T.TOOLKIT_NAME} {T.TOOLKIT_VERSION}")
        r = run(["list-tools"])
        self.assertEqual(r.returncode, 0)
        for name, desc in T.TOOL_CATALOG:
            self.assertIn(name, r.stdout)
            wc = len(desc.split())
            self.assertGreaterEqual(wc, 25, f"{name} description too short: {wc} words")
            self.assertLessEqual(wc, 55, f"{name} description too long: {wc} words")

    def test_selftest(self):
        r = run(["selftest"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("SELFTEST PASS", r.stdout)

    def test_pcap_stats_synthetic(self):
        pcap = self.dir / "synthetic.pcap"
        make_pcap(pcap)
        parsed = T.parse_pcap_fast(pcap)
        self.assertEqual(parsed["packets"], 1)
        self.assertEqual(len(parsed["udp"]), 1)
        self.assertEqual(parsed["udp"][0][6], b"abcd")
        r = run(["pcap-stats", str(pcap)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("1 packets", r.stdout)
        self.assertIn("1234->5678", r.stdout)

    def test_raw_disasm(self):
        p = self.write("code.bin", b"\x55\x48\x89\xe5\x90\xc3")
        r = run(["disasm", str(p), "0", "--raw", "--base", "0x1000", "--count", "4"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("push     rbp", r.stdout)
        self.assertIn("ret", r.stdout)

    def test_strings_filter(self):
        p = self.write("s.bin", b"\x00hello-world\x00\x00" + "Test".encode("utf-16le") + b"\x00")
        r = run(["strings", str(p), "--min", "4", "--filter", "hello", "--dedupe"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("hello-world", r.stdout)
        r = run(["strings", str(p), "--min", "4", "--encoding", "utf16le"])
        self.assertIn("Test", r.stdout)

    def test_search_bytes_raw(self):
        p = self.write("raw.bin", b"\x00\x00hello-sample\x00\x00")
        r = run(["search-bytes", str(p), "ascii:hello-sample", "--raw"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("off=0x2", r.stdout)
        self.assertIn("matches: 1", r.stdout)
        r = run(["search-bytes", str(p), "68 65 ?? 6c 6f", "--raw"])
        self.assertIn("matches: 1", r.stdout)
        r = run(["search-bytes", str(p), "utf16:hello", "--raw"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("matches: 0", r.stdout)

    def test_file_hash(self):
        p = self.write("hash.bin", b"abc123")
        r = run(["file-hash", str(p), "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data[0]["sha256"], hashlib.sha256(b"abc123").hexdigest())
        self.assertEqual(data[0]["size"], 6)

    def test_entropy(self):
        p = self.write("ent.bin", bytes(range(256)))
        r = run(["entropy", str(p), "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("overall entropy", r.stdout)
        idx = r.stdout.index("[\n")
        rows = json.loads(r.stdout[idx:])
        self.assertEqual(rows[0]["name"], "FILE")
        self.assertAlmostEqual(rows[0]["entropy"], 8.0, places=3)

    def test_make_profile_raw_rejected_and_pe_optional(self):
        raw = self.write("notpe.bin", b"hello")
        r = run(["make-profile", str(raw), "--name", "bad"])
        self.assertNotEqual(r.returncode, 0)
        if not self.PE:
            self.skipTest("no sample PE under binaries/")
        prof = self.dir / "profiles.json"
        r = run(["--profiles", str(prof), "make-profile", str(self.PE),
                 "--name", "test_build", "--module", "sample.dll", "--update"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(prof.read_text())
        entry = doc["profiles"]["test_build"]
        self.assertEqual(entry["hashes"]["sample.dll"], hashlib.sha256(self.PE.read_bytes()).hexdigest())
        r2 = run(["--profiles", str(prof), "make-profile", str(self.PE),
                  "--name", "test_build", "--module", "sample.dll", "--update"])
        self.assertNotEqual(r2.returncode, 0)

    def test_pe_commands_optional(self):
        if not self.PE:
            self.skipTest("no sample PE under binaries/")
        r = run(["check-bin", str(self.PE)])
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run(["scan-bin", str(self.PE), "--max-functions", "5"])
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run(["entropy", str(self.PE)])
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run(["rva", str(self.PE), "0", "--size", "8"])
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run(["disasm", str(self.PE), "0", "--count", "2"])
        self.assertEqual(r.returncode, 0, r.stderr)


    def test_lfh_model(self):
        h = T.LFHModel(slot_count=32)
        h.allocate(0, "A")
        h.allocate(3, "B")
        h.free(3)
        self.assertEqual(h.bitmap_hex(), "0x00000001")
        with self.assertRaises(IndexError):
            h.allocate(-1)
        with self.assertRaises(TypeError):
            h.allocate(True)
        with self.assertRaises(ValueError):
            h.allocate(0)
        with self.assertRaises(ValueError):
            h.free(3)
        r = run(["lfh", "--test", "--quiet"])
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run(["lfh", "--slots", "8", "--alloc", "2:X", "--free", "2", "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["slot_count"], 8)
        self.assertEqual(data["bitmap_hex"], "0x00")


    def test_heapscope_cli(self):
        hs = HERE / "heapscope.py"
        self.assertTrue(hs.is_file())
        db = self.dir / "hs.db"
        def run_hs(args, inp=None):
            return subprocess.run([sys.executable, str(hs), "--db", str(db)] + args,
                                  input=inp, capture_output=True, text=True)
        # invalid event choices must be rejected
        for bad in ("0", "-1", "7"):
            r = run_hs(["record"], inp=f"My Run\n{bad}\n")
            self.assertEqual(r.returncode, 0)
            self.assertIn("Invalid event type", r.stdout)
        # free-form run name, valid record
        r = run_hs(["record"], inp="My Custom Run\n1\nseg-1\n2\n3\nslotA\nref\nnote\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Observation saved", r.stdout)
        # list/summary filters work case-insensitively
        r = run_hs(["list", "--run", "my custom run"])
        self.assertIn("My Custom Run", r.stdout)
        r = run_hs(["summary", "--run", "MY CUSTOM RUN"])
        self.assertIn("Snapshot", r.stdout)
        # exports
        jout = self.dir / "hs.json"; cout = self.dir / "hs.csv"
        r = run_hs(["export", "json", "--run", "my custom run", "--output", str(jout)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(jout.read_text())[0]["run"], "My Custom Run")
        r = run_hs(["export", "csv", "--output", str(cout)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("id,timestamp,run,event_type", cout.read_text().splitlines()[0])

    def test_companion_files_compile_and_cli(self):
        for f in ("win_dbg.py", "kernel_dbg.py", "frida_hook.py", "heapscope.py", "toolbelt.py"):
            r = subprocess.run([sys.executable, "-m", "py_compile", str(HERE / f)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{f}: {r.stderr}")
        r = subprocess.run([sys.executable, str(HERE / "kernel_dbg.py"),
                            "--list-debuggers"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("cdb.exe", r.stdout)
        r = subprocess.run([sys.executable, str(HERE / "kernel_dbg.py"), "--version"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("2.0.2", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
