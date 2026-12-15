# SPDX-License-Identifier: GPL-2.0-or-later
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

PHP=shutil.which("php")
@unittest.skipUnless(PHP,"PHP required")
class DistributionTests(unittest.TestCase):
    def test_local_official_format_and_missing_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp).resolve()
            (r/"wp-admin").mkdir()
            (r/"wp-includes").mkdir()
            paths=["wp-includes/version.php","wp-settings.php","wp-includes/class-wp-application-passwords.php"]
            reference={}
            for name in paths:
                (r/name).write_bytes(b"fictional")
                reference[name]=hashlib.md5(b"fictional").hexdigest()
            reference["not-a-core-file.txt"]="a"*32
            reference["wp-content/themes/fixture/font_wdth,wght.woff2"]="a"*32
            reference["wp-content/plugins/fixture/.htaccess"]="b"*32
            reference["wp-content/plugins/fixture/logo@2x.png"]="c"*32
            manifest=r/"official-format.json"
            manifest.write_text(json.dumps({"checksums":reference}),encoding="utf8")
            def run(*args):
                return subprocess.run([PHP,str(Path(__file__).resolve().parents[1]/"checksums.php"),str(r),str(manifest),*args],capture_output=True)
            self.assertEqual(run().returncode,0)
            extra=r/"wp-admin/extra.txt"
            extra.write_bytes(b"fictional addition")
            report=run()
            self.assertEqual(report.returncode,1)
            self.assertEqual(json.loads(report.stdout)["counts"]["extra"],1)
            item = next(i for i in json.loads(report.stdout)["findings"] if i["status"]=="extra")
            self.assertNotIn("relative_path",item)
            detailed=json.loads(run("--show-extra-paths").stdout)
            self.assertIn("wp-admin/extra.txt",[i.get("relative_path") for i in detailed["findings"]])
            extra.unlink()
            (r/paths[2]).write_bytes(b"changed fixture")
            self.assertEqual(run().returncode,1)
            (r/paths[2]).unlink()
            res=run()
            self.assertEqual(res.returncode,3)
            self.assertEqual(json.loads(res.stdout)["counts"]["out_of_scope"],4)
            reference["wp-content/../outside.txt"]="d"*32
            manifest.write_text(json.dumps({"checksums":reference}),encoding="utf8")
            res=run()
            self.assertEqual(res.returncode,3)
            self.assertEqual(json.loads(res.stdout)["counts"]["invalid_name"],1)
