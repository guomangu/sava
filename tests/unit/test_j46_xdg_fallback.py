from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import dotfiles_engine  # noqa: E402


_XDG_VARIABLES = (
    ("XDG_CONFIG_HOME", "{{XDG_CONFIG_HOME}}", ".config"),
    ("XDG_DATA_HOME", "{{XDG_DATA_HOME}}", ".local/share"),
    ("XDG_CACHE_HOME", "{{XDG_CACHE_HOME}}", ".cache"),
    ("XDG_STATE_HOME", "{{XDG_STATE_HOME}}", ".local/state"),
)


class XdgFallbackTests(unittest.TestCase):
    @staticmethod
    def _render(content: str, *, home: Path, env: dict[str, str]) -> str:
        controlled_env = {"USER": "fixture-user", **env}
        with (
            mock.patch.dict(os.environ, controlled_env, clear=True),
            mock.patch.object(dotfiles_engine.socket, "gethostname", return_value="fixture-host"),
            mock.patch.object(dotfiles_engine, "_read_target_fedora_version") as read_version,
        ):
            rendered = dotfiles_engine._render_tokens(
                content,
                home=home,
                fedora_version="45",
            )
        read_version.assert_not_called()
        return rendered

    def test_each_xdg_variable_uses_defaults_for_absent_empty_or_relative_values(self) -> None:
        home = Path("/fixture/home")
        absolute_custom = "/custom/../cfg//"

        for variable, marker, fallback_suffix in _XDG_VARIABLES:
            with self.subTest(variable=variable, value="absent"):
                rendered = self._render(marker, home=home, env={})
                self.assertEqual(str(home / fallback_suffix), rendered)

            with self.subTest(variable=variable, value="empty"):
                rendered = self._render(marker, home=home, env={variable: ""})
                self.assertEqual(str(home / fallback_suffix), rendered)

            with self.subTest(variable=variable, value="relative"):
                rendered = self._render(marker, home=home, env={variable: "relative/custom"})
                self.assertEqual(str(home / fallback_suffix), rendered)

            with self.subTest(variable=variable, value="absolute"):
                rendered = self._render(marker, home=home, env={variable: absolute_custom})
                self.assertEqual(absolute_custom, rendered)

    def test_inserted_xdg_values_stay_opaque_in_single_pass_rendering(self) -> None:
        home = Path("/home/{{USER}}")
        content = (
            "config={{XDG_CONFIG_HOME}};data={{XDG_DATA_HOME}};"
            "user={{USER}};host={{HOSTNAME}};fedora={{FEDORA_VERSION}};"
            "unknown={{UNMAPPED_MARKER}}"
        )

        rendered = self._render(
            content,
            home=home,
            env={"XDG_CONFIG_HOME": "/custom/{{USER}}/config"},
        )

        self.assertEqual(
            "config=/custom/{{USER}}/config;"
            "data=/home/{{USER}}/.local/share;"
            "user=fixture-user;host=fixture-host;fedora=45;"
            "unknown={{UNMAPPED_MARKER}}",
            rendered,
        )


if __name__ == "__main__":
    unittest.main()
