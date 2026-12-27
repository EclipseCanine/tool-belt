#!/usr/bin/env python3
"""Tests for Universal Memory Diagnostics (UMD)."""
import csv
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from io import StringIO

import toolbelt as T


class UmdUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="umd_test_")
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        p = self.dir / name
        p.write_text(text, encoding="utf-8")
        return p

    def analyse(self, path, **kw):
        app = T.UniversalDiagnostics(**kw)
        app.analyse(str(path))
        return app

    def categories(self, app):
        return [f.category for f in app.detector.findings]

    def test_jsonl_lifecycle_and_double_free(self):
        log = self.write("events.jsonl", "\n".join([
            '{"kind":"ALLOC","timestamp":1,"pid":"42","run":"demo","object":"ctx","address":"0x1000","alloc_id":"A1"}',
            '{"kind":"STORE","timestamp":2,"pid":"42","run":"demo","object":"ctx","slot":"0x2000","value":"0x1000"}',
            '{"kind":"FREE","timestamp":3,"pid":"42","run":"demo","object":"ctx","address":"0x1000","confidence":"confirmed"}',
            '{"kind":"OBSERVE","timestamp":4,"pid":"42","run":"demo","object":"ctx","slot":"0x2000","value":"0x1000"}',
            '{"kind":"FREE","timestamp":5,"pid":"42","run":"demo","object":"ctx","address":"0x1000","confidence":"confirmed"}',
        ]) + "\n")
        app = self.analyse(log)
        cats = self.categories(app)
        self.assertIn("DANGLING_REFERENCE", cats)
        self.assertIn("STALE_REFERENCE", cats)
        self.assertIn("DOUBLE_FREE", cats)
        self.assertNotIn("INVALID_FREE_POINTER", cats)
        alloc = app.allocations.records["A1"]
        self.assertEqual(alloc.status, "FREED")
        self.assertEqual(alloc.freed_count, 2)

    def test_pointer_leak_from_freed_memory(self):
        log = self.write("leak.jsonl", "\n".join([
            '{"kind":"ALLOC","timestamp":1,"pid":"43","run":"leak","object":"ctx","address":"0x4000","alloc_id":"H1"}',
            '{"kind":"FREE","timestamp":2,"pid":"43","run":"leak","object":"ctx","address":"0x4000","confidence":"allocator_confirmed"}',
            '{"kind":"READ","timestamp":3,"pid":"43","run":"leak","object":"ctx","address":"0x4000","mem":"4023010000000000"}',
        ]) + "\n")
        app = self.analyse(log)
        cats = self.categories(app)
        self.assertIn("USE_AFTER_FREE", cats)
        self.assertIn("POINTER_LEAK", cats)
        self.assertNotIn("INVALID_FREE_POINTER", cats)
        leak = [f for f in app.detector.findings if f.category == "POINTER_LEAK"][0]
        self.assertEqual(leak.severity, "CRITICAL")
        self.assertIn("0x12340", leak.message)

    def test_custom_regex_rules(self):
        rules = [
            {"name": "my_alloc", "pattern": r"LOG alloc ptr=(?P<ptr>0x[0-9a-fA-F]+)",
             "kind": "ALLOC", "fields": {"address": "ptr"}},
            {"name": "my_store", "pattern": r"LOG store slot=(?P<slot>0x[0-9a-fA-F]+) val=(?P<val>0x[0-9a-fA-F]+)",
             "kind": "STORE", "fields": {"slot": "slot", "value": "val"}},
            {"name": "my_free", "pattern": r"LOG free ptr=(?P<ptr>0x[0-9a-fA-F]+)",
             "kind": "FREE", "confidence": "confirmed", "fields": {"address": "ptr"}},
            {"name": "my_obs", "pattern": r"LOG observe slot=(?P<slot>0x[0-9a-fA-F]+)",
             "kind": "OBSERVE", "fields": {"slot": "slot"}},
        ]
        rp = self.write("rules.json", json.dumps(rules))
        log = self.write("custom.log", "\n".join([
            "LOG alloc ptr=0x5000",
            "LOG store slot=0x6000 val=0x5000",
            "LOG free ptr=0x5000",
            "LOG observe slot=0x6000",
            "LOG free ptr=0x5000",
        ]) + "\n")
        app = T.UniversalDiagnostics(rules=T.load_rules(str(rp)), preset="none")
        app.analyse(str(log))
        self.assertEqual(app.parser.matched, 5)
        self.assertEqual(app.parser.unrecognized, 0)
        cats = self.categories(app)
        self.assertIn("DANGLING_REFERENCE", cats)
        self.assertIn("STALE_REFERENCE", cats)
        self.assertIn("DOUBLE_FREE", cats)
        self.assertEqual(app.parser.rule_hits["my_free"], 2)

    def test_marker_and_controlled_free(self):
        log = self.write("marker.jsonl", "\n".join([
            '{"kind":"ALLOC","timestamp":1,"pid":"7","run":"m","object":"ctx","address":"0x1000","alloc_id":"A"}',
            '{"kind":"READ","timestamp":2,"pid":"7","run":"m","object":"ctx","address":"0x1000","mem":"efbeadde00000000"}',
            '{"kind":"FREE","timestamp":3,"pid":"7","run":"m","object":"ctx","address":"0xdeadbeef00000000","confidence":"debugger_confirmed"}',
        ]) + "\n")
        app = self.analyse(log)
        cats = self.categories(app)
        self.assertIn("MARKER_IN_MEMORY", cats)
        self.assertIn("CONTROLLED_FREE", cats)
        ctrl = [f for f in app.detector.findings if f.category == "CONTROLLED_FREE"][0]
        self.assertEqual(ctrl.severity, "CRITICAL")

    def test_slot_scoped_by_context(self):
        log = self.write("ctx.jsonl", "\n".join([
            '{"kind":"STORE","timestamp":1,"pid":"1","run":"r","object":"o1","slot":"0x2000","value":"0x1000"}',
            '{"kind":"STORE","timestamp":2,"pid":"1","run":"r","object":"o2","slot":"0x2000","value":"0x3000"}',
            '{"kind":"OBSERVE","timestamp":3,"pid":"1","run":"r","object":"o1","slot":"0x2000","value":"0x1000"}',
            '{"kind":"OBSERVE","timestamp":4,"pid":"1","run":"r","object":"o2","slot":"0x2000","value":"0x3000"}',
        ]) + "\n")
        app = self.analyse(log)
        self.assertEqual(len(app.pointers.slots), 2)
        self.assertNotIn("SLOT_CHANGED", self.categories(app))

    def test_exception_deduplication(self):
        log = self.write("exc.jsonl", "\n".join([
            '{"kind":"EXCEPTION","timestamp":1,"run":"e","thread":"9","metadata":{"code":"c0000374","addr":"mod+1","first":"1"}}',
            '{"kind":"EXCEPTION","timestamp":2,"run":"e","thread":"9","metadata":{"code":"c0000374","addr":"mod+1","first":"0"}}',
        ]) + "\n")
        app = self.analyse(log)
        self.assertEqual(self.categories(app).count("EXCEPTION"), 1)

    def test_cli_multi_json_csv_fail_on(self):
        a = self.write("a.jsonl", '{"kind":"ALLOC","timestamp":1,"address":"0x1000","alloc_id":"A"}\n'
                                  '{"kind":"ALLOC","timestamp":2,"address":"0x1000","alloc_id":"B"}\n')
        b = self.write("b.jsonl", '{"kind":"ALLOC","timestamp":1,"address":"0x2000","alloc_id":"C"}\n'
                                  '{"kind":"FREE","timestamp":2,"address":"0x2000","confidence":"confirmed"}\n'
                                  '{"kind":"FREE","timestamp":3,"address":"0x2000","confidence":"confirmed"}\n')
        jout = self.dir / "out.json"
        cout = self.dir / "out.csv"
        rc = T.umd_main([str(a), str(b), "--quiet", "--json", str(jout),
                         "--csv", str(cout), "--fail-on", "HIGH"])
        self.assertEqual(rc, 1)
        data = json.loads(jout.read_text())
        self.assertEqual(len(data["inputs"]), 2)
        self.assertTrue(any(f["category"] == "DOUBLE_FREE" for f in data["findings"]))
        with cout.open(newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertTrue(any(r["category"] == "DOUBLE_FREE" for r in rows))

    def test_cli_missing_input_and_invalid_marker(self):
        buf = StringIO()
        with redirect_stdout(buf):
            rc = T.umd_main([str(self.dir / "nope.log"), "--quiet"])
        self.assertEqual(rc, 2)
        log = self.write("x.jsonl", '{"kind":"ALLOC","address":"0x1000"}\n')
        rc = T.umd_main([str(log), "--quiet", "--marker", "not-a-number"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
