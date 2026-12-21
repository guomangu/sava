import ssl
import subprocess
import unittest
import urllib.error
from unittest.mock import patch

from scripts.lib import gnome_ext_installer as ego


class TransportTests(unittest.TestCase):
    url = "https://extensions.gnome.org/extension-info/?uuid=fixture"

    def fetch(self, error):
        with patch("urllib.request.OpenerDirector.open", side_effect=error):
            return ego._open_bounded(self.url, opener=None, max_bytes=32)

    @patch("subprocess.run")
    def test_retry_connection_reset(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, b"{}", b"200\n")
        self.assertEqual(self.fetch(urllib.error.URLError(ConnectionResetError())), b"{}")
        argv = run.call_args.args[0]
        self.assertEqual(argv[:2], ["/usr/bin/curl", "-q"])
        self.assertNotIn("-L", argv)
        self.assertNotIn("--insecure", argv)

    @patch("subprocess.run")
    def test_no_retry_after_tls_or_http_refusal(self, run):
        for error in (urllib.error.URLError(ssl.SSLCertVerificationError()),
                      urllib.error.HTTPError(self.url, 403, "", {}, None)):
            with self.assertRaises(ego.ExtensionInstallError):
                self.fetch(error)
        run.assert_not_called()

    @patch("subprocess.run")
    def test_reject_foreign_redirect_and_oversize(self, run):
        for body, status in [(b"", b"302\nhttps://example.invalid/"), (b"a"*33, b"200\n")]:
            run.return_value = subprocess.CompletedProcess([], 0, body, status)
            with self.assertRaises(ego.ExtensionInstallError):
                self.fetch(ConnectionResetError())
        self.assertEqual(run.call_count, 2)
