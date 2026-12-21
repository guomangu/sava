"""Exercise the real dconf writer on a disposable private session bus."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(shutil.which("dbus-run-session") and shutil.which("dconf"), "requires dconf and D-Bus")
class DconfIntegrationTests(unittest.TestCase):
    def test_restore_extension_settings_and_backup(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            home = Path(directory)
            runtime = home / "run"
            runtime.mkdir(mode=0o700)
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": directory,
                "XDG_RUNTIME_DIR": str(runtime),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "TMPDIR": directory,
            }
            result = subprocess.run(
                ["dbus-run-session", "--", sys.executable, "-B", "-c", _RESTORE],
                cwd=ROOT, env=env, timeout=30, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((home / ".config/dconf/user").is_file())
            backups = list((home / ".local/state/sava/backups").rglob("dconf-before-*.ini"))
            self.assertTrue(any("size=17" in path.read_text() for path in backups))


_RESTORE = """
from pathlib import Path
from scripts.modules import gnome
from scripts.lib.runtime import make_command_runner

home = Path.home()
run = make_command_runner(home=home, no_sudo=True)
key = '/org/gnome/shell/extensions/sava-fixture/size'
assert run(['dconf', 'write', key, '17']).returncode == 0
context = {'home': home, 'run_command': run}
payload = {'dconf': '[shell/extensions/sava-fixture]\\nsize=42\\n', 'extensions': []}
for _ in range(2):
    status, detail = gnome.apply(payload, context)
    assert status == 0, detail
    assert run(['dconf', 'read', key]).stdout.strip() == '42'
"""
