"""Synthetic reproduction of a 0/20 restore with a common failure."""

import subprocess
import unittest
from unittest.mock import patch

from scripts.lib.gnome_ext_installer import DIAGNOSTICS
from scripts.modules import gnome


class GnomeDiagnosticsTests(unittest.TestCase):
    def restore(self, entries, install_result, failed=()):
        def run(argv, **kwargs):
            self.assertNotEqual(argv[:2], ["gsettings", "set"])
            if argv[-1] in failed:
                return subprocess.CompletedProcess(argv, 1, "", "private-stderr")
            names = "\n".join(entry["uuid"] for entry in entries)
            output = names if argv == ["gnome-extensions", "list"] else ""
            return subprocess.CompletedProcess(argv, 0, output, "")

        context = {"has_gui": True, "run_command": run, "target_gnome_shell_version": "51.1"}
        with patch.object(gnome, "_save_private_backup", return_value=True), patch.object(
            gnome, "install_extension", return_value=install_result
        ):
            code, detail = gnome.apply({"extensions": entries}, context)
        self.assertEqual(code, 20)
        diagnostics = context["gnome_diagnostics"]
        self.assertEqual([index for index, _ in diagnostics], list(range(1, len(entries) + 1)))
        self.assertLessEqual(len(detail), 240)
        for secret in ("private-stderr", "example.invalid"):
            self.assertNotIn(secret, detail + repr(diagnostics))
        return detail, diagnostics

    def test_twenty_dns_failures(self):
        entries = [{"uuid": f"ext{i}@example.invalid", "enabled": i < 9} for i in range(20)]
        reason = next(key for key, label in DIAGNOSTICS.items() if label == "DNS")
        detail, diagnostics = self.restore(entries, (20, reason))
        self.assertIn("DNS", detail)
        self.assertIn("51.1", detail)
        self.assertIn("0/20", detail)
        for _, diagnosis in diagnostics:
            self.assertIn("DNS", diagnosis)

    def test_unknown_verification_state_is_not_success(self):
        entries = [{"uuid": "one@example.invalid", "enabled": True},
                   {"uuid": "two@example.invalid", "enabled": False}]
        self.restore(entries, (0, "ok"), ("--active", "--disabled"))
