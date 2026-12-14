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


class SinglePassTokenRenderTests(unittest.TestCase):
    def test_source_tokens_are_replaced_once_and_inserted_values_stay_opaque(self) -> None:
        content = (
            "home={{HOME}};user={{USER}};host={{HOSTNAME}};"
            "fedora={{FEDORA_VERSION}};config={{XDG_CONFIG_HOME}};"
            "data={{XDG_DATA_HOME}};cache={{XDG_CACHE_HOME}};state={{XDG_STATE_HOME}}"
        )
        expected = (
            "home=/home/{{USER}};user=fixture-user;host=fixture-host;"
            "fedora=45;config=/xdg/{{HOSTNAME}}/config;"
            "data=/xdg/{{USER}}/data;cache=/xdg/{{FEDORA_VERSION}}/cache;"
            "state=/xdg/{{XDG_CONFIG_HOME}}/state"
        )
        env = {
            "USER": "fixture-user",
            "TARGET_FEDORA_VERSION": "ignored-env-version",
            "XDG_CONFIG_HOME": "/xdg/{{HOSTNAME}}/config",
            "XDG_DATA_HOME": "/xdg/{{USER}}/data",
            "XDG_CACHE_HOME": "/xdg/{{FEDORA_VERSION}}/cache",
            "XDG_STATE_HOME": "/xdg/{{XDG_CONFIG_HOME}}/state",
        }

        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(dotfiles_engine.socket, "gethostname", return_value="fixture-host"),
            mock.patch.object(dotfiles_engine, "_read_target_fedora_version") as read_version,
        ):
            rendered = dotfiles_engine._render_tokens(
                content,
                home=Path("/home/{{USER}}"),
                fedora_version="45",
            )

        self.assertEqual(expected, rendered)
        read_version.assert_not_called()

    def test_missing_fedora_version_preserves_its_source_marker(self) -> None:
        content = "{{HOME}}|{{USER}}|{{HOSTNAME}}|{{FEDORA_VERSION}}|{{XDG_CONFIG_HOME}}"
        env = {"USER": "", "XDG_CONFIG_HOME": ""}

        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(dotfiles_engine.socket, "gethostname", return_value="fixture-host"),
            mock.patch.object(dotfiles_engine, "_read_target_fedora_version", return_value=None),
        ):
            rendered = dotfiles_engine._render_tokens(
                content,
                home=Path("/home/fixture-user"),
                fedora_version=None,
            )

        self.assertEqual(
            "/home/fixture-user|fixture-user|fixture-host|{{FEDORA_VERSION}}|/home/fixture-user/.config",
            rendered,
        )


if __name__ == "__main__":
    unittest.main()
