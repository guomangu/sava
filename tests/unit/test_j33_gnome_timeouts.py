from __future__ import annotations

import http.client
import inspect
import socket
import socketserver
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch

from scripts.lib import gnome_ext_installer as installer


_OFFICIAL_URL = "https://extensions.gnome.org/extension-info/?uuid=test@example.invalid"
_SLOW_BODY = b"J33_PRIVATE_BODY_SENTINEL-" * 5


class _FixtureServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def _write(self, body: bytes) -> bool:
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            return False
        return True

    def do_GET(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/fast":
            body = b"fast response fixture"
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self._write(body)
            return

        if path == "/slow-body":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(_SLOW_BODY)))
            self.end_headers()
            for byte in _SLOW_BODY:
                if not self._write(bytes((byte,))):
                    return
                time.sleep(0.02)
            return

        if path == "/slow-chunk-header":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            # HTTPResponse.read1() parses this line with readline(), which can
            # perform several receives while a peer trickles bytes under the
            # per-operation timeout.
            chunk_size_line = b"10;slow-framing=" + b"x" * 64 + b"\r\n"
            for byte in chunk_size_line:
                if not self._write(bytes((byte,))):
                    return
                time.sleep(0.02)
            self._write(b"CHUNKED_BODY_123\r\n0\r\n\r\n")
            return

        if path == "/oversized":
            body = b"J33_OVERSIZED_BODY_SENTINEL"
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self._write(body)
            return

        self.send_error(404)


class _HeaderDeadlineServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _TrickledHeaderHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(1.0)
        request = bytearray()
        try:
            while b"\r\n\r\n" not in request:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                request.extend(chunk)
            self.request.sendall(b"HTTP/1.1 200 OK\r\n")
            header = b"X-Slow-Header: " + b"x" * 64 + b"\r\nContent-Length: 0\r\n\r\n"
            for byte in header:
                self.request.sendall(bytes((byte,)))
                time.sleep(0.02)
        except OSError:
            # The client is expected to close the stream when the total
            # deadline expires while HTTPResponse.begin() is parsing headers.
            return


class _LoopbackOpener:
    """Map an official request to a server bound only to 127.0.0.1."""

    def __init__(
        self,
        port: int,
        route: str,
        *,
        final_url: str | None = None,
    ) -> None:
        self.port = port
        self.route = route
        self.final_url = final_url
        self.responses: list[http.client.HTTPResponse] = []

    def open(self, request: urllib.request.Request, timeout: float) -> http.client.HTTPResponse:
        official_url = request.full_url
        parts = urllib.parse.urlsplit(official_url)
        if parts.scheme != "https" or parts.hostname != installer._HOST:
            raise AssertionError("the fixture accepts only the expected official URL")

        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        connection.request("GET", self.route, headers={"Connection": "close"})
        response = connection.getresponse()
        response.close_calls = 0
        response.geturl = lambda: self.final_url if self.final_url is not None else official_url
        raw_close = response.close

        def tracked_close() -> None:
            response.close_calls += 1
            try:
                raw_close()
            finally:
                connection.close()

        response.close = tracked_close
        self.responses.append(response)
        return response


class GnomeResponseDeadlineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = _FixtureServer(("127.0.0.1", 0), _FixtureHandler)
        self.server_thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        self.server_thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=2)

    def _opener(self, route: str, *, final_url: str | None = None) -> _LoopbackOpener:
        return _LoopbackOpener(self.server.server_address[1], route, final_url=final_url)

    def test_https_handler_carries_deadline_into_response_factory_without_network(self) -> None:
        deadline = time.monotonic() + 10.0
        operation_timeout = 2.5
        handler = installer._DeadlineHTTPSHandler(deadline, operation_timeout)
        captured: dict[str, Any] = {}

        def capture_do_open(connection_factory: Any, request: Any, **kwargs: Any) -> str:
            captured["connection_factory"] = connection_factory
            captured["request"] = request
            captured["kwargs"] = kwargs
            return "captured-do-open"

        request = urllib.request.Request("https://extensions.gnome.org/test")
        with patch.object(handler, "do_open", side_effect=capture_do_open):
            self.assertEqual(handler.https_open(request), "captured-do-open")

        self.assertIs(captured["request"], request)
        self.assertIs(captured["kwargs"]["context"], handler._context)
        connection_parameters = inspect.signature(http.client.HTTPSConnection.__init__).parameters
        if "check_hostname" in connection_parameters:
            self.assertEqual(
                captured["kwargs"]["check_hostname"],
                getattr(handler, "_check_hostname", None),
            )
        else:
            self.assertNotIn("check_hostname", captured["kwargs"])

        connection_kwargs: dict[str, Any] = {
            "timeout": 1.25,
            "context": captured["kwargs"]["context"],
        }
        if "check_hostname" in connection_parameters:
            connection_kwargs["check_hostname"] = captured["kwargs"]["check_hostname"]
        connection = captured["connection_factory"]("dummy.invalid", **connection_kwargs)
        self.assertIsInstance(connection, installer._DeadlineHTTPSConnection)
        self.assertEqual(connection.timeout, 1.25)

        client, peer = socket.socketpair()
        response: http.client.HTTPResponse | None = None
        try:
            response = connection.response_class(client, method="GET", url="/")
            self.assertIsInstance(response, installer._DeadlineHTTPResponse)
            deadline_raw = response.fp.raw
            self.assertIsInstance(deadline_raw, installer._DeadlineSocketRaw)
            self.assertEqual(deadline_raw._deadline, deadline)
            self.assertEqual(deadline_raw._operation_timeout, operation_timeout)
        finally:
            if response is not None:
                response.close()
            connection.close()
            peer.close()

        opener = urllib.request.build_opener(installer._OfficialRedirectHandler(), handler)
        self.assertIn(handler, opener.handlers)

    def test_fast_loopback_response_is_accepted_and_closed(self) -> None:
        opener = self._opener("/fast")

        body = installer._open_bounded(
            _OFFICIAL_URL,
            opener=opener,
            max_bytes=1024,
            timeout=0.5,
            total_timeout=1.0,
        )

        self.assertEqual(body, b"fast response fixture")
        self.assertEqual(len(opener.responses), 1)
        self.assertGreaterEqual(opener.responses[0].close_calls, 1)
        self.assertTrue(opener.responses[0].isclosed())

    def test_progressive_body_exceeds_total_deadline_and_returns_generic_partial(self) -> None:
        opener = self._opener("/slow-body")
        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> Any:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        started = time.monotonic()
        with patch.object(installer, "_TOTAL_TIMEOUT_SECONDS", 0.25):
            code, detail = installer.install_extension(
                "test@example.invalid",
                "50",
                command_runner=command_runner,
                opener=opener,
            )
        elapsed = time.monotonic() - started

        self.assertEqual(code, 20)
        self.assertEqual(detail, "extension unavailable, incompatible, or failed security validation")
        self.assertLess(elapsed, 1.0, f"response exceeded total deadline too slowly: {elapsed:.3f}s")
        self.assertEqual(len(opener.responses), 1)
        self.assertGreaterEqual(opener.responses[0].close_calls, 1)
        self.assertTrue(opener.responses[0].isclosed())
        self.assertEqual(commands, [["gnome-extensions", "info", "test@example.invalid"]])
        self.assertNotIn("extensions.gnome.org", detail)
        self.assertNotIn(_SLOW_BODY.decode("ascii"), detail)

    def test_trickled_chunk_size_line_exceeds_deadline_and_closes_response(self) -> None:
        opener = self._opener("/slow-chunk-header")
        started = time.monotonic()

        with self.assertRaises(installer.ExtensionInstallError) as raised:
            installer._open_bounded(
                "https://extensions.gnome.org/download-extension/test@example.invalid.zip",
                opener=opener,
                max_bytes=1024,
                timeout=0.5,
                total_timeout=0.15,
            )
        elapsed = time.monotonic() - started

        self.assertGreaterEqual(elapsed, 0.15)
        self.assertLess(elapsed, 1.0, f"chunk framing exceeded the deadline too slowly: {elapsed:.3f}s")
        self.assertEqual(str(raised.exception), "Service officiel injoignable.")
        self.assertNotIn("extensions.gnome.org", str(raised.exception))
        self.assertNotIn("CHUNKED_BODY_123", str(raised.exception))
        self.assertEqual(len(opener.responses), 1)
        self.assertGreaterEqual(opener.responses[0].close_calls, 1)
        self.assertTrue(opener.responses[0].isclosed())

    def test_trickled_response_header_expires_during_begin_and_closes_stream(self) -> None:
        server = _HeaderDeadlineServer(("127.0.0.1", 0), _TrickledHeaderHandler)
        server_thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        server_thread.start()
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_address[1],
            timeout=0.5,
        )
        responses: list[http.client.HTTPResponse] = []
        response_sockets: list[Any] = []
        started = time.monotonic()
        deadline = started + 0.15

        def response_factory(sock: Any, *args: Any, **kwargs: Any) -> http.client.HTTPResponse:
            response_sockets.append(sock)
            response = installer._DeadlineHTTPResponse(
                sock,
                *args,
                deadline=deadline,
                operation_timeout=0.5,
                **kwargs,
            )
            responses.append(response)
            return response

        connection.response_class = response_factory
        try:
            connection.request("GET", "/", headers={"Connection": "close"})
            with self.assertRaises((OSError, http.client.HTTPException, TimeoutError)):
                connection.getresponse()
            elapsed = time.monotonic() - started

            self.assertLess(elapsed, 1.0, f"begin() exceeded its deadline too slowly: {elapsed:.3f}s")
            self.assertEqual(len(responses), 1)
            self.assertTrue(responses[0].isclosed())
            self.assertIsNone(responses[0].fp)
            self.assertEqual(len(response_sockets), 1)
            self.assertEqual(response_sockets[0].fileno(), -1)
        finally:
            connection.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_oversized_response_is_refused_and_closed(self) -> None:
        opener = self._opener("/oversized")

        with self.assertRaises(installer.ExtensionInstallError) as raised:
            installer._open_bounded(
                _OFFICIAL_URL,
                opener=opener,
                max_bytes=4,
                timeout=0.5,
                total_timeout=1.0,
            )

        self.assertIsInstance(raised.exception, installer.ExtensionInstallError)
        self.assertNotIn("J33_OVERSIZED_BODY_SENTINEL", str(raised.exception))
        self.assertNotIn("extensions.gnome.org", str(raised.exception))
        self.assertGreaterEqual(opener.responses[0].close_calls, 1)
        self.assertTrue(opener.responses[0].isclosed())

    def test_nonofficial_final_url_and_redirect_target_are_rejected(self) -> None:
        attacker_url = "https://attacker.invalid/J33_PRIVATE_REDIRECT"
        opener = self._opener("/fast", final_url=attacker_url)

        with self.assertRaises(installer.ExtensionInstallError) as raised:
            installer._open_bounded(
                _OFFICIAL_URL,
                opener=opener,
                max_bytes=1024,
                timeout=0.5,
                total_timeout=1.0,
            )

        self.assertEqual(str(raised.exception), "URL officielle invalide.")
        self.assertNotIn("attacker.invalid", str(raised.exception))
        self.assertNotIn("J33_PRIVATE_REDIRECT", str(raised.exception))
        self.assertGreaterEqual(opener.responses[0].close_calls, 1)
        self.assertTrue(opener.responses[0].isclosed())

        request = urllib.request.Request(_OFFICIAL_URL)
        handler = installer._OfficialRedirectHandler()
        with self.assertRaises(installer.ExtensionInstallError) as redirect_error:
            handler.redirect_request(
                request,
                None,
                302,
                "Found",
                {"Location": attacker_url},
                attacker_url,
            )
        self.assertNotIn("attacker.invalid", str(redirect_error.exception))


if __name__ == "__main__":
    unittest.main()
