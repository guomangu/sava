"""Retry GNOME independently after a completed application migration."""
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from scripts.lib import orchestrator
from scripts.lib.sanitizer import canonical_json
from scripts.modules import gnome


class GnomeRetryTests(unittest.TestCase):
    def test_only_gnome_preserves_application_state_and_reports_backup_failure(self):
        manifest = {
            "schema_version": 1,
            "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
            "modules": {
                "gnome": {
                    "dconf": "[shell/extensions/fixture]\nshow-title=true\n",
                    "extensions": [{"uuid": "fixture@extensions.invalid", "enabled": True}],
                },
                "dnf": {"packages": ["jq"]},
                "flatpak": {"apps": ["org.example.App"]},
            },
            "dotfiles": [],
        }
        calls = []

        def runner(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 1, "", "private fixture error")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(orchestrator.PROJECT_ROOT / "config", root / "config")
            (root / "sava-manifest.json").write_text(canonical_json(manifest))
            output = io.StringIO()
            with (
                patch.object(orchestrator, "PROJECT_ROOT", root),
                patch.object(orchestrator, "_os_release_values", return_value={"ID": "fedora", "VERSION_ID": "45"}),
                patch.object(orchestrator, "_load_module", return_value=gnome) as load,
                patch.object(orchestrator, "make_command_runner", return_value=runner),
                patch.object(gnome, "install_extension") as install,
                patch.dict(os.environ, {"HOME": str(root), "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent"}),
                redirect_stderr(output),
            ):
                status = orchestrator.main(["import", "--only", "gnome", "--no-sudo"])
            self.assertEqual(status, 20, output.getvalue())
            load.assert_called_once_with("gnome", root)
            install.assert_not_called()
            self.assertIn(["dconf", "dump", "/org/gnome/"], calls)
            self.assertFalse(any(cmd[:2] == ["dconf", "write"] for cmd in calls))
            report = (root / "RESTORE_REPORT.md").read_text()
            self.assertIn("| gnome | PARTIAL |", report)
            self.assertIn("| flatpak | SKIPPED |", report)
            self.assertIn("| dnf | SKIPPED |", report)
            self.assertNotIn("private fixture error", report + output.getvalue())
