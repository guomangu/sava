import subprocess
import unittest
from unittest.mock import patch

from scripts.modules import gnome


class GnomeActivationTests(unittest.TestCase):
    def setUp(self):
        self.settings = {
            "enabled-extensions": "['local@example.org']",
            "disabled-extensions": "['new@example.org']",
            "disable-user-extensions": "false",
        }
        self.states = {}
        self.payload = {"extensions": [{"uuid": "new@example.org", "enabled": True}]}
        self.context = {"has_gui": True, "run_command": self.run_command, "target_gnome_shell_version": "51"}

    def run_command(self, args, **kwargs):
        out = ""
        if args[0] == "gsettings":
            if args[1] == "get":
                out = self.settings[args[3]]
            else:
                self.settings[args[3]] = args[4]
        elif args[0] == "gnome-extensions":
            out = self.states.get(args[-1], "")
        return subprocess.CompletedProcess(args, 0, out, "")

    def restore(self, result=(0, "ok")):
        with patch.object(gnome, "_save_private_backup", return_value=True), patch.object(
            gnome, "install_extension", return_value=result
        ):
            return gnome.apply(self.payload, self.context)

    def test_pending_then_verified_after_login(self):
        code, detail = self.restore((20, "extension installed; activation pending"))
        self.assertEqual(code, 20)
        self.assertIn("reconnexion", detail)
        self.assertEqual(self.settings["enabled-extensions"], "['local@example.org', 'new@example.org']")
        self.assertEqual(self.settings["disabled-extensions"], "[]")
        self.states.update({"list": "new@example.org", "--active": "new@example.org"})
        self.assertEqual(self.restore()[0], 0)

    def test_global_switch_and_inactive_existing_extension(self):
        self.states["list"] = "new@example.org"
        self.settings["disable-user-extensions"] = "true"
        code, detail = self.restore()
        self.assertEqual(code, 20)
        self.assertIn("globalement", detail)
        self.assertEqual(self.settings["disable-user-extensions"], "true")

    def test_unavailable_extension_never_queued(self):
        original = self.settings.copy()
        self.assertEqual(self.restore((20, "unavailable"))[0], 20)
        self.assertEqual(self.settings, original)

    def test_failed_array_parse_preserves_local_state(self):
        self.settings["enabled-extensions"] = "unsupported"
        original = self.settings.copy()
        self.assertEqual(self.restore()[0], 20)
        self.assertEqual(self.settings, original)

    def test_session_missing(self):
        self.context["has_gui"] = False
        self.assertEqual(self.restore()[0], 20)
        self.context["no_gui"] = True
        self.assertEqual(self.restore()[0], 10)
