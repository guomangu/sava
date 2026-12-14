from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash") or "/bin/bash"


class IsolatedEntryPointTests(unittest.TestCase):
    def test_help_ignores_pythonpath_sitecustomize_and_imports_portable_modules(self) -> None:
        python = shutil.which("python3")
        if python is None:
            self.skipTest("python3 is required for the wrapper isolation fixture")
        supported = subprocess.run(
            [python, "-I", "-S", "-c", "import sys; raise SystemExit(sys.version_info < (3, 11))"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
        if supported.returncode != 0:
            self.skipTest("Python 3.11+ is required to keep install.sh away from DNF")

        with tempfile.TemporaryDirectory() as temp_dir:
            fixture = Path(temp_dir)
            project = fixture / "portable-sava"
            project.mkdir()
            for name in ("export.sh", "import.sh", "install.sh"):
                shutil.copy2(PROJECT_ROOT / name, project / name)
            shutil.copytree(PROJECT_ROOT / "scripts", project / "scripts")
            shutil.copytree(PROJECT_ROOT / "config", project / "config")

            orchestrator = project / "scripts" / "lib" / "orchestrator.py"
            source = orchestrator.read_text(encoding="utf-8")
            marker = "MODULE_FILE_NAMES = {"
            self.assertIn(marker, source)
            probe = (
                "if os.environ.get('SAVA_PORTABLE_IMPORT_TRACE'):\n"
                "    import scripts.lib.json_safety as _sava_portable_probe\n"
                "    Path(os.environ['SAVA_PORTABLE_IMPORT_TRACE']).write_text(\n"
                "        f'{str(PROJECT_ROOT) in sys.path}\\n{_sava_portable_probe.__file__}\\n',\n"
                "        encoding='utf-8',\n"
                "    )\n\n"
            )
            orchestrator.write_text(source.replace(marker, probe + marker, 1), encoding="utf-8")

            poison = fixture / "poison-pythonpath"
            poison.mkdir()
            sitecustomize = poison / "sitecustomize.py"
            sitecustomize.write_text(
                "import os\n"
                "from pathlib import Path\n"
                "Path(os.environ['SAVA_SITECUSTOMIZE_MARKER']).write_text('loaded', encoding='utf-8')\n",
                encoding="utf-8",
            )
            site_marker = fixture / "sitecustomize.marker"
            fixture_home = fixture / "home"
            fixture_home.mkdir()
            normal_env = os.environ.copy()
            for name in tuple(normal_env):
                if name.startswith("PYTHON"):
                    normal_env.pop(name)
            normal_env.update(
                {
                    "PYTHONPATH": str(poison),
                    "HOME": str(fixture_home),
                    "SAVA_SITECUSTOMIZE_MARKER": str(site_marker),
                }
            )

            # Prove the fixture would detect sitecustomize when startup is not
            # isolated, then clear that control marker before testing wrappers.
            control = subprocess.run(
                [python, "-c", "pass"],
                env=normal_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(control.returncode, 0, control.stderr)
            self.assertTrue(site_marker.is_file())
            site_marker.unlink()

            for operation in ("export", "import"):
                with self.subTest(operation=operation):
                    import_trace = fixture / f"{operation}.imports"
                    environment = normal_env | {"SAVA_PORTABLE_IMPORT_TRACE": str(import_trace)}
                    result = subprocess.run(
                        [BASH, str(project / f"{operation}.sh"), "--help"],
                        cwd=project,
                        env=environment,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )

                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("usage:", result.stdout.casefold())
                    self.assertFalse(site_marker.exists())
                    self.assertTrue(import_trace.is_file())
                    import_lines = import_trace.read_text(encoding="utf-8").splitlines()
                    self.assertEqual(import_lines[0], "True")
                    self.assertEqual(
                        Path(import_lines[1]).resolve(),
                        (project / "scripts" / "lib" / "json_safety.py").resolve(),
                    )
                    self.assertFalse((project / "sava-manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
