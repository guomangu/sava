import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from scripts.modules import node


@patch.object(node.shutil, "which", return_value="/fake/npm")
class FreshPrefixTests(unittest.TestCase):
    def test_fresh_profile(self, _which):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / ".npm-global"
            runner = Mock(return_value=SimpleNamespace(returncode=0, stdout="{}"))
            context = {"home": directory, "dry_run": True}
            with patch.object(node, "_run_npm", runner):
                self.assertEqual(node.apply({"npm": ["typescript"]}, context)[0], 0)
                self.assertFalse(prefix.exists())
                runner.assert_not_called()
                context["dry_run"] = False
                self.assertEqual(node.apply({"npm": ["typescript"]}, context)[0], 0)
                self.assertEqual(prefix.stat().st_mode & 0o777, 0o700)
                self.assertTrue((prefix / "lib/node_modules").is_dir())
                self.assertEqual(runner.call_count, 2)

    def test_reject_dangling_link(self, _which):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / ".npm-global"
            prefix.symlink_to("missing")
            with patch.object(node, "_run_npm") as runner:
                self.assertEqual(node.apply({"npm": ["typescript"]}, {"home": directory})[0], 20)
                runner.assert_not_called()
                self.assertTrue(prefix.is_symlink())
