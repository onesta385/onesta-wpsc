# SPDX-License-Identifier: GPL-2.0-or-later
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("wpsc", ROOT / "wpsc.py")
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.inv = engine.load_document(ROOT / "examples/inventory.json")
        self.rules = engine.load_document(ROOT / "examples/rules.json")

    def status(self, kind, name):
        return next(f["status"] for f in engine.diagnose(self.inv, self.rules)
                    if f["check"] == kind and f["subject"] == name)

    def test_example_and_no_automatic_advisory_coverage(self):
        self.assertEqual(self.status("version_rule", "example-only"), "warning")
        self.assertEqual(self.status("version_coverage", "php_cli"), "not_assessed")
        self.assertEqual(self.status("fingerprint", "fixture-file"), "pass")

    def test_version_interval(self):
        for ver, result in [("0.9", "outside_range"), ("1", "unknown"), ("01.2","unknown"),
                            ("1.3.0", "outside_range"), ("1.10", "outside_range"),
                            ("1.3-rc1", "unknown"), ("", "unknown")]:
            with self.subTest(ver=ver):
                self.inv["components"]["plugin/example/example.php"] = ver
                self.assertEqual(self.status("version_rule", "example-only"), result)
        self.inv["components"].clear()
        self.assertEqual(self.status("version_rule", "example-only"), "not_listed")

    def test_config_absence_and_unsafe_value(self):
        self.inv["flags"] = {"debug_display": True}
        self.assertEqual(self.status("configuration", "debug_display"), "warning")
        self.assertEqual(self.status("configuration", "force_ssl_admin"), "unknown")

    def test_changed_unknown_and_empty_fingerprint(self):
        rec = self.inv["fingerprints"]["fixture-file"]
        rec["observed"] = "b" * 64
        self.assertEqual(self.status("fingerprint", "fixture-file"), "warning")
        rec["observed"] = None
        self.assertEqual(self.status("fingerprint", "fixture-file"), "unknown")
        self.inv["fingerprints"].clear()
        self.assertEqual(self.status("integrity", "baseline"), "not_requested")

    def test_invalid_schemas(self):
        for key, val in [("schema", True), ("components", []), ("flags", {"debug_display": 1}),
                         ("fingerprints", {"bad": {"observed": "a", "expected": None}}),
                         ("components", {"../secret": "1"}), ("private_metadata", {})]:
            with self.subTest(key=key):
                invalid = dict(self.inv)
                invalid[key] = val
                with self.assertRaises(ValueError):
                    engine.diagnose(invalid, self.rules)

    def test_ambiguous_or_reversed_rules(self):
        for item in [dict(self.rules["rules"][0], until_exclusive="1"),
                     dict(self.rules["rules"][0], from_inclusive="beta")]:
            with self.assertRaises(ValueError):
                engine.diagnose(self.inv, {"schema": 1, "rules": [item]})
        with self.assertRaises(ValueError):
            engine.diagnose(self.inv, {"schema": 1, "rules": self.rules["rules"] * 2})

    def test_cli_exit_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "input.json"
            for txt, code in [(json.dumps(self.inv), 3),
                              ('{"schema":1,"schema":1,"private-marker":1}', 2),
                              ('x' * (1024 * 1024 + 1), 2)]:
                fixture.write_text(txt, encoding="utf-8")
                result = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "wpsc.py"),
                                         str(fixture)], capture_output=True)
                self.assertEqual(result.returncode, code)
                self.assertNotIn(b"private-marker", result.stdout + result.stderr)
            result = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "wpsc.py"),
                                     str(ROOT / "examples/inventory.json"), "--rules",
                                     str(ROOT / "examples/rules.json")], capture_output=True)
            self.assertEqual(result.returncode, 1)

    def test_not_applicable_is_separate_from_missing_evidence(self):
        self.inv["components"]={"php_cli":"8.2.0"}
        self.inv["fingerprints"]={}
        one=dict(self.rules["rules"][0],id="cli",component="php_cli")
        rules={"schema":1,"rules":[one,self.rules["rules"][0]]}
        with tempfile.TemporaryDirectory() as tmp:
            a,b=Path(tmp)/"snapshot.json",Path(tmp)/"rules.json"
            a.write_text(json.dumps(self.inv),encoding="utf8")
            b.write_text(json.dumps(rules),encoding="utf8")
            out=subprocess.run([sys.executable,"-I","-B",str(ROOT/"wpsc.py"),str(a),"--rules",str(b)],capture_output=True)
            self.assertEqual(out.returncode,0)
            summary=json.loads(out.stdout)["summary"]
            self.assertEqual(summary["unknown"],0)
            self.assertEqual(summary["not_applicable"],2)
