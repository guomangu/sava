"""Regression for the official archive redirect chain, without network access."""

import unittest
from urllib.request import Request

from scripts.lib import gnome_ext_installer as installer


class GnomeCDNTests(unittest.TestCase):
    path = "/extension-data/dash-to-dockmicxgx.gmail.com.v111.shell-extension.zip"
    source = "https://extensions.gnome.org" + path
    target = "https://cdn.extensions.gnome.org" + path

    def redirect(self, destination, *, archive=True, source=None):
        handler = installer._OfficialRedirectHandler(archive=archive)
        return handler.redirect_request(Request(source or self.source), None, 302, "Found", {}, destination)

    def test_official_mirror_for_exact_archive(self):
        self.assertEqual(self.redirect(self.target).full_url, self.target)

    def test_cdn_never_used_for_metadata_or_initial_requests(self):
        with self.assertRaises(installer.ExtensionInstallError):
            self.redirect(self.target, archive=False)
        with self.assertRaises(installer.ExtensionInstallError):
            installer._allowed_https_url(self.target)

    def test_no_retargeting_or_cdn_redirect_chains(self):
        for destination in (
            self.target.replace("111", "112"),
            self.target.replace("https:", "http:"),
            self.target.replace(".org/", ".org.example.invalid/"),
            self.target.replace("extension-data/", "extension-data/../"),
            self.target + "?token=1",
            self.target + "#frag",
        ):
            with self.subTest(url=destination), self.assertRaises(installer.ExtensionInstallError):
                self.redirect(destination)
        with self.assertRaises(installer.ExtensionInstallError):
            self.redirect(self.source, source=self.target)
