"""Task 83: one version label per tree, single source each.

App 0.3.0 lives only in gharbase/__init__.py (backup module_version
derives from it, Task 68). SDKs 0.2.0: JS in package.json, Python in
gharbase_sdk/client.py with pyproject reading it dynamically, so no
second hand-kept label can drift.
"""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from gharbase import __version__ as app_version  # noqa: E402
from gharbase.backup import MODULE_VERSION  # noqa: E402
from gharbase_sdk import __version__ as py_sdk_version  # noqa: E402


class TestVersionTask83(unittest.TestCase):
    def test_app_version_is_030(self):
        self.assertEqual(app_version, "0.3.0")

    def test_backup_module_version_derives_from_app(self):
        self.assertEqual(MODULE_VERSION, app_version)

    def test_js_sdk_version_is_020(self):
        pkg = json.loads((ROOT / "sdk/js/package.json").read_text())
        self.assertEqual(pkg["version"], "0.2.0")

    def test_python_sdk_version_is_020_single_source(self):
        self.assertEqual(py_sdk_version, "0.2.0")
        pyproject = (ROOT / "sdk/python/pyproject.toml").read_text()
        self.assertIn('dynamic = ["version"]', pyproject)
        self.assertIn("gharbase_sdk.client.__version__", pyproject)
        self.assertNotIn('version = "0.', pyproject)


if __name__ == "__main__":
    unittest.main()
