# SPDX-License-Identifier: GPL-2.0-or-later
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("php"), "PHP CLI is required for the WP adapter test")
class AdapterTests(unittest.TestCase):
    def test_wordpress_stub_and_no_direct_output(self):
        php = shutil.which("php")
        adapter = ROOT / "adapters/wp-cli-inventory.php"
        subprocess.run([php, "-l", str(adapter)], check=True, capture_output=True)
        direct = subprocess.run([php, str(adapter)], check=True, capture_output=True)
        self.assertEqual(direct.stdout.strip(), b"")
        with tempfile.TemporaryDirectory() as tmp:
            include = Path(tmp) / "wp-admin/includes/plugin.php"
            include.parent.mkdir(parents=True)
            include.write_text("<?php\n", encoding="utf8")
            res = subprocess.run([php, str(ROOT / "tests/wp-fixture.php"), tmp],
                                 check=True, capture_output=True)
            obj = json.loads(res.stdout)
            self.assertEqual(obj["components"]["plugin/example/example.php"], "1.2")
            self.assertEqual(obj["components"]["theme/example"], "1.0")
            self.assertEqual(obj["flags"], {"debug_display": False, "force_ssl_admin": True,
                                          "file_editor_disabled": True})
            self.assertIn("plugin/MixedCase/Plugin.php", obj["components"])
            self.assertEqual(sum(k.startswith("uninspected/") for k in obj["components"]), 1)
            self.assertEqual(obj["fingerprints"], {})
