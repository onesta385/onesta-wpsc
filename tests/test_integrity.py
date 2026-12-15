# SPDX-License-Identifier: GPL-2.0-or-later
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

APP = Path(__file__).resolve().parents[1]
PHP = shutil.which("php")


@unittest.skipUnless(PHP, "PHP CLI required")
class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        tmp = Path(self.tmp.name).resolve()
        self.copy = tmp / "copy"
        self.store = tmp / "private"
        self.store.mkdir()
        self.admin = self.copy / "wp-admin"
        self.admin.mkdir(parents=True)
        (self.copy / "wp-content/uploads").mkdir(parents=True)
        (self.copy / "wp-includes").mkdir()
        self.sample = self.admin / "example.php"
        self.sample.write_text("fictional baseline", encoding="utf8")

    def command(self, *args, expected):
        result = subprocess.run([PHP, "-d", "sys_temp_dir=\x27" + str(getattr(self,"php_temp",self.copy.parent)) + "\x27", str(APP / "integrity.php"), args[0], str(self.copy),
                                 str(self.store), *args[1:]], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, expected, (result.stderr, result.stdout[:350]))
        data = result.stdout or result.stderr
        self.assertNotIn(str(self.copy).encode(), data)
        self.assertNotIn(b"fictional baseline", data)
        return json.loads(data)

    def test_approval_and_change_types(self):
        res = self.command("run", expected=3)
        self.assertTrue(res["complete"] and res["coverage"])
        self.assertEqual(res["events"], [])
        self.assertEqual(res["observed_files"], 1)
        self.command("approve", "0"*32, expected=2)
        self.command("approve", res["run"], expected=0)
        self.command("run", expected=0)
        self.sample.write_text("fictional update", encoding="utf8")
        one = self.command("run", expected=1)
        two = self.command("run", expected=1)
        self.assertEqual(one["events"], two["events"])
        self.assertEqual(one["events"][0]["change"], "modified")
        self.assertEqual(one["events"][0]["relative_path"], "wp-admin/example.php")
        self.sample.unlink()
        self.assertEqual(self.command("run", expected=1)["events"][0]["change"], "deleted")

    def test_resume_across_processes(self):
        start = self.command("start", expected=3)
        self.assertFalse(start["complete"])
        self.assertEqual(self.command("start", expected=2)["error"], "scan_in_progress")
        self.command("tick", expected=3)
        self.command("approve", start["run"], expected=2)
        self.assertEqual(self.command("run", expected=3)["run"], start["run"])

    def test_coverage_blocks_approval(self):
        with (self.admin / "big.css").open("wb") as f:
            f.truncate(16777217)
        result = self.command("run", expected=3)
        self.assertFalse(result["coverage"])
        self.assertIn("file_limit", [ev.get("reason") for ev in result["events"]])
        self.command("approve", result["run"], expected=2)

    def test_scope_and_exclusions(self):
        for name in ["uploads","cache","backup","vendor","node_modules",".hidden","db","exports"]:
            path = self.copy / name
            path.mkdir()
            (path / "ignored.php").write_text("synthetic", encoding="utf8")
        (self.copy / "wp-config.php").write_text("synthetic", encoding="utf8")
        result = self.command("run", expected=3)
        self.assertEqual(result["observed_files"], 1)
        self.assertGreater(sum(result["excluded"].values()), 0)
        self.store = self.admin
        self.command("run", expected=2)
        self.assertFalse((self.admin / "integrity.sqlite").exists())

    def test_link_ancestor_and_link_entry(self):
        link = self.copy.parent / "linked"
        inside = self.admin / "fake-dir"
        target = self.copy.parent / "elsewhere"
        target.mkdir()
        (target / "hidden.php").write_text("synthetic", encoding="utf8")
        for name, dest in [(link,self.copy),(inside,target)]:
            if os.name == "nt":
                subprocess.run(["cmd","/d","/c","mklink","/J",str(name),str(dest)],
                               capture_output=True,check=True)
            else:
                name.symlink_to(dest, target_is_directory=True)
        res = self.command("run", expected=3)
        self.assertIn("symlink_excluded", [e.get("reason") for e in res["events"]])
        self.assertEqual(res["observed_files"], 1)
        self.copy = link
        self.command("run", expected=2)

    def test_lock_rejection_and_transaction_rollback(self):
        helper = self.copy.parent / "lock-test.php"
        helper.write_text("<?php $f=fopen($argv[1], 'c+b'); flock($f,LOCK_EX); echo 'locked'.PHP_EOL; fflush(STDOUT); fgets(STDIN);", encoding="utf8")
        with subprocess.Popen([PHP,str(helper),str(self.store / "scan.lock")],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as holder:
            self.assertEqual(holder.stdout.readline().strip(), b"locked")
            try:
                self.assertEqual(self.command("start", expected=2)["error"], "busy")
            finally:
                holder.communicate(b"done\n", timeout=5)
        started = self.command("start", expected=3)
        with closing(sqlite3.connect(self.store / "integrity.sqlite", isolation_level=None)) as db:
            db.execute("CREATE TRIGGER forced_failure BEFORE UPDATE ON meta BEGIN SELECT RAISE(ABORT,'fixture'); END")
            db.execute("CREATE TRIGGER forced_insert BEFORE INSERT ON meta BEGIN SELECT RAISE(ABORT,'fixture'); END")
        self.command("tick", expected=2)
        with closing(sqlite3.connect(self.store / "integrity.sqlite", isolation_level=None)) as db:
            db.execute("DROP TRIGGER forced_failure")
            db.execute("DROP TRIGGER forced_insert")
        self.assertEqual(self.command("run", expected=3)["run"], started["run"])

    def test_uploads_and_missing_coverage(self):
        first=self.command("run",expected=3)
        self.command("approve",first["run"],expected=0)
        upload=self.copy / "wp-content/uploads/example.php"
        (upload.parent/"ordinary.jpg").write_bytes(b"fictional image bytes")
        upload.write_text("inert fixture text",encoding="utf-8")
        found=self.command("run",expected=1)
        self.assertEqual(found["events"][0]["change"],"added")
        self.assertTrue(found["uploads_checked"])
        self.assertEqual(found["excluded"]["uploads_non_executable"], 1)
        self.command("approve",found["run"],"--accept-executable-uploads",expected=0)
        upload.write_text("revised inert fixture",encoding="utf-8")
        self.assertEqual(self.command("run",expected=1)["events"][0]["change"],"modified")
        upload.unlink()
        self.assertEqual(self.command("run",expected=1)["events"][0]["change"],"deleted")
        (upload.parent/"ordinary.jpg").unlink()
        upload.parent.rmdir()
        partial=self.command("run",expected=3)
        self.assertFalse(partial["coverage"])
        self.command("approve",partial["run"],expected=2)

    def test_initial_upload_requires_review_and_resolves_locally(self):
        item = self.copy / "wp-content/uploads/example.php"
        item.write_text("ordinary test text", encoding="utf-8")
        res = self.command("run", expected=3)
        file_id = res["executable_upload_ids"][0]
        self.assertEqual(res["executable_upload_count"], 1)
        self.assertIn(file_id, [e.get("file_id") for e in res["events"]])
        self.assertEqual(self.command("resolve", file_id, expected=0)["relative_path"], "wp-content/uploads/example.php")
        self.assertEqual(self.command("approve", res["run"], expected=2)["error"], "upload_review_required")
        self.assertFalse(self.command("status", expected=3)["has_baseline"])
        self.command("approve", res["run"], "--accept-executable-uploads", expected=0)
        self.assertEqual(self.command("run", expected=0)["executable_upload_count"], 1)

    def test_coverage_reason_has_local_reference(self):
        (self.copy/"wp-content/uploads").rmdir()
        res=self.command("run",expected=3)
        gap=next(e for e in res["events"] if e["kind"]=="coverage")
        detail=self.command("resolve", gap["location_id"], expected=0)
        self.assertEqual(detail["relative_path"],"wp-content/uploads")

    def test_actionable_path_errors_without_path_disclosure(self):
        self.store=self.copy/"wp-admin"
        self.assertEqual(self.command("run",expected=2)["error"],"state_location_invalid")
        self.store=self.copy.parent/"missing"
        self.assertEqual(self.command("run",expected=2)["error"],"directory_missing")
        self.store=Path("relative")
        self.assertEqual(self.command("run",expected=2)["error"],"absolute_local_path_required")

    def test_repeat_with_system_temp_alias(self):
        folder = self.copy.parent / "long temporary directory for WPSC"
        folder.mkdir()
        self.php_temp = str(folder)
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            short_path = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
            short_path.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
            short_path.restype = wintypes.DWORD
            needed = short_path(str(folder), None, 0)
            self.assertGreater(needed, 0)
            buf = ctypes.create_unicode_buffer(needed)
            self.assertEqual(short_path(str(folder),buf,needed),needed-1)
            self.php_temp = buf.value
            if "~" not in self.php_temp or self.php_temp.casefold() == str(folder).casefold():
                self.skipTest("Regression verification needs a Windows volume with 8.3 aliases")
            self.assertTrue(os.path.samefile(self.php_temp,folder))
            probe = self.copy.parent / "php-temp-name.php"
            probe.write_text("<?php echo sys_get_temp_dir();", encoding="utf8")
            observed = subprocess.check_output([PHP,"-d","sys_temp_dir='"+self.php_temp+"'",str(probe)])
            self.assertIn("~", os.fsdecode(observed))
            self.assertTrue(os.path.samefile(os.fsdecode(observed),folder))
        first = self.command("start", expected=3)
        second = self.command("status", expected=3)
        self.assertEqual(first["run"],second["run"])
        self.assertEqual(len(list(folder.glob("wpsc-*.lock"))), 1)
        self.php_temp = str(folder)
        self.assertEqual(self.command("status", expected=3)["run"], first["run"])

    def test_resolve_unused_state_leaves_directory_empty(self):
        self.assertEqual(self.command("resolve", "0"*64, expected=2)["error"],"start_required")
        self.assertEqual(list(self.store.iterdir()),[])
