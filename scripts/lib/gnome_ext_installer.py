#!/usr/bin/env python3
"""Install GNOME extensions only after a bounded official compatibility check.

The helper contacts extensions.gnome.org and its archive CDN over HTTPS. Network access and
the command runner are injectable so callers can test error paths offline.
"""

from __future__ import annotations

import http.client
import inspect
import io
import json
import math
import os
import re
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import PurePosixPath
from typing import Any, Callable


_HOST = "extensions.gnome.org"
_API_ROOT = f"https://{_HOST}"
_UUID_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,78}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_SHELL_VERSION_RE = re.compile(r"^[0-9]{1,3}(?:\.[0-9]{1,3})?$")
_MAX_JSON_BYTES = 1_000_000
_MAX_JSON_DEPTH = 128
_MAX_ZIP_BYTES = 20 * 1024 * 1024
_MAX_UNPACKED_BYTES = 50 * 1024 * 1024
_MAX_MEMBERS = 1000
_MAX_MEMBER_BYTES = 10 * 1024 * 1024
_TIMEOUT_SECONDS = 20
_TOTAL_TIMEOUT_SECONDS = 60.0
_READ_CHUNK_BYTES = 64 * 1024


class ExtensionInstallError(ValueError):
    """An extension cannot be installed safely; text is always redacted."""


class _UnsupportedShell(ExtensionInstallError):
    pass


class _DeadlineExpired(ExtensionInstallError):
    pass


# Keep both report and summary strings independent of remote and CLI output.
DIAGNOSTICS = {
    "Résolution DNS impossible": "DNS",
    "Connexion TLS refusée": "TLS",
    "Délai réseau dépassé": "délai",
    "Service GNOME inaccessible": "réseau",
    "Ressource GNOME introuvable (HTTP 404)": "HTTP 404",
    "Limite de requêtes atteinte (HTTP 429)": "HTTP 429",
    "Accès refusé (HTTP 403)": "HTTP 403",
    "Erreur HTTP du service GNOME": "HTTP",
    "Métadonnées GNOME refusées": "API",
    "Version GNOME non prise en charge": "compatibilité",
    "Téléchargement de l’archive refusé": "archive",
    "Archive ZIP invalide ou refusée": "ZIP",
    "Commande GNOME indisponible": "commande",
    "Installation locale impossible": "installation",
    "Changement d’état impossible": "état",
}


def _download_failure(exc: Exception, fallback: str) -> str:
    if isinstance(exc, _UnsupportedShell):
        return "Version GNOME non prise en charge"
    if isinstance(exc, _DeadlineExpired):
        return "Délai réseau dépassé"
    cause = exc.__cause__ if isinstance(exc, ExtensionInstallError) else exc
    if isinstance(cause, urllib.error.HTTPError):
        return {
            403: "Accès refusé (HTTP 403)",
            404: "Ressource GNOME introuvable (HTTP 404)",
            429: "Limite de requêtes atteinte (HTTP 429)",
        }.get(cause.code, "Erreur HTTP du service GNOME")
    if isinstance(cause, urllib.error.URLError):
        cause = cause.reason
    if isinstance(cause, socket.gaierror):
        return "Résolution DNS impossible"
    if isinstance(cause, ssl.SSLError):
        return "Connexion TLS refusée"
    if isinstance(cause, TimeoutError):
        return "Délai réseau dépassé"
    if isinstance(cause, (OSError, http.client.HTTPException)) or isinstance(exc.__cause__, urllib.error.URLError):
        return "Service GNOME inaccessible"
    return fallback


def _json_object_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ExtensionInstallError("Réponse JSON officielle avec clé dupliquée.")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> None:
    raise ExtensionInstallError("Réponse JSON officielle invalide.")


def _validate_json_depth(value: Any) -> None:
    """Reject deeply nested remote JSON before callers inspect it recursively."""

    # Keep only iterators on the stack so wide, bounded documents do not need
    # an additional list of every parsed value.
    pending: list[tuple[Any, int]] = [(iter((value,)), 0)]
    while pending:
        iterator, parent_depth = pending[-1]
        try:
            current = next(iterator)
        except StopIteration:
            pending.pop()
            continue
        if isinstance(current, dict):
            depth = parent_depth + 1
            if depth > _MAX_JSON_DEPTH:
                raise ExtensionInstallError("Réponse JSON officielle trop imbriquée.")
            pending.append((iter(current.values()), depth))
        elif isinstance(current, list):
            depth = parent_depth + 1
            if depth > _MAX_JSON_DEPTH:
                raise ExtensionInstallError("Réponse JSON officielle trop imbriquée.")
            pending.append((iter(current), depth))


def _parse_json_bounded(data: bytes) -> Any:
    """Parse strict UTF-8 JSON with duplicate-key and nesting limits."""

    try:
        text = data.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_json_object_no_duplicates,
            parse_constant=_reject_json_constant,
        )
    except ExtensionInstallError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ExtensionInstallError("Réponse JSON officielle invalide ou trop imbriquée.") from exc
    _validate_json_depth(value)
    return value


def _allowed_https_url(url: str, *, require_download_path: bool = False) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
        if (
            parts.scheme != "https"
            or parts.hostname != _HOST
            or parts.username is not None
            or parts.password is not None
            or parts.port not in {None, 443}
            or parts.fragment
        ):
            raise ExtensionInstallError("URL officielle invalide.")
    except ValueError as exc:
        if isinstance(exc, ExtensionInstallError):
            raise
        raise ExtensionInstallError("URL officielle invalide.") from exc
    if require_download_path and not parts.path.startswith("/download-extension/"):
        raise ExtensionInstallError("URL d’archive officielle invalide.")
    return url


def _is_archive_cdn(url: str) -> bool:
    # No query, userinfo, port, escapes, subdirectories or alternate hosts.
    return bool(re.fullmatch(
        r"https://cdn[.]extensions[.]gnome[.]org/extension-data/"
        r"[A-Za-z0-9_-][A-Za-z0-9_.-]*[.]v[0-9]+[.]shell-extension[.]zip",
        url,
    ))


class _OfficialRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, *, archive: bool = False) -> None:
        super().__init__()
        self.archive = archive


    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        try:
            # Only mirror the exact file selected by the official archive service.
            _allowed_https_url(req.full_url)
            if not (self.archive and _is_archive_cdn(newurl)
                    and req.full_url == newurl.replace("https://cdn.", "https://", 1)):
                _allowed_https_url(newurl)
        except ExtensionInstallError:
            close = getattr(fp, "close", None)
            if callable(close):
                try:
                    close()
                except (OSError, ValueError):
                    pass
            raise
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _DeadlineSocketRaw(io.RawIOBase):
    """Socket reader that reapplies one absolute deadline on every recv."""

    def __init__(
        self,
        sock: Any,
        deadline: float,
        operation_timeout: float,
        *,
        prefix: bytes = b"",
    ) -> None:
        super().__init__()
        self._sock = sock
        # A file reference keeps the underlying descriptor usable when
        # HTTPConnection closes a Connection: close socket before returning
        # its HTTPResponse to the caller.
        self._socket_anchor = sock.makefile("rb", buffering=0)
        self._deadline = deadline
        self._operation_timeout = operation_timeout
        self._prefix = memoryview(prefix)
        self._prefix_offset = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed response")
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("response deadline expired")
        prefix_left = len(self._prefix) - self._prefix_offset
        if prefix_left:
            count = min(prefix_left, len(buffer))
            buffer[:count] = self._prefix[self._prefix_offset : self._prefix_offset + count]
            self._prefix_offset += count
            return count
        self._sock.settimeout(min(self._operation_timeout, remaining))
        count = self._socket_anchor.readinto(buffer)
        if time.monotonic() >= self._deadline:
            raise TimeoutError("response deadline expired")
        return count

    def close(self) -> None:
        if self.closed:
            return
        try:
            self._sock.close()
        finally:
            try:
                self._socket_anchor.close()
            finally:
                super().close()


class _DeadlineSocketAdapter:
    """Give HTTPResponse a deadline-aware buffered socket file."""

    def __init__(self, sock: Any, deadline: float, operation_timeout: float) -> None:
        self._sock = sock
        self._deadline = deadline
        self._operation_timeout = operation_timeout

    def makefile(self, mode: str, buffering: int | None = None) -> io.BufferedReader:
        if mode != "rb":
            raise ValueError("GNOME HTTP response must be read-only")
        raw = _DeadlineSocketRaw(self._sock, self._deadline, self._operation_timeout)
        return io.BufferedReader(raw, buffer_size=buffering or io.DEFAULT_BUFFER_SIZE)


class _DeadlineHTTPResponse(http.client.HTTPResponse):
    """HTTPResponse that applies a shared deadline before every socket read."""

    def __init__(
        self,
        sock: Any,
        *args: Any,
        deadline: float,
        operation_timeout: float,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            _DeadlineSocketAdapter(sock, deadline, operation_timeout),
            *args,
            **kwargs,
        )
        self._sava_deadline_aware = True

    def begin(self) -> None:
        try:
            super().begin()
        except BaseException:
            fp = getattr(self, "fp", None)
            self.fp = None
            if fp is not None:
                try:
                    fp.close()
                except Exception:
                    pass
            raise


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection whose status, headers, and body share one deadline."""

    def __init__(
        self,
        *args: Any,
        deadline: float,
        operation_timeout: float,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)

        def response_factory(sock: Any, *response_args: Any, **response_kwargs: Any) -> _DeadlineHTTPResponse:
            return _DeadlineHTTPResponse(
                sock,
                *response_args,
                deadline=deadline,
                operation_timeout=operation_timeout,
                **response_kwargs,
            )

        self.response_class = response_factory


class _DeadlineHTTPSHandler(urllib.request.HTTPSHandler):
    """Build HTTPS connections that enforce the response's absolute deadline."""

    def __init__(self, deadline: float, operation_timeout: float) -> None:
        super().__init__()
        self._deadline = deadline
        self._operation_timeout = operation_timeout

    def https_open(self, request: Any) -> Any:
        def connection_factory(host: str, **kwargs: Any) -> _DeadlineHTTPSConnection:
            return _DeadlineHTTPSConnection(
                host,
                deadline=self._deadline,
                operation_timeout=self._operation_timeout,
                **kwargs,
            )

        connection_kwargs: dict[str, Any] = {
            "context": getattr(self, "_context", None),
        }
        if "check_hostname" in inspect.signature(http.client.HTTPSConnection.__init__).parameters:
            connection_kwargs["check_hostname"] = getattr(self, "_check_hostname", None)
        return self.do_open(connection_factory, request, **connection_kwargs)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _DeadlineExpired("Service officiel injoignable.")
    return remaining


def _deadline_wrap_existing_response(
    response: Any,
    *,
    deadline: float,
    operation_timeout: float,
) -> None:
    """Apply the deadline to an injected CPython response after its headers."""
    if not isinstance(response, http.client.HTTPResponse) or getattr(
        response, "_sava_deadline_aware", False
    ):
        return
    fp = getattr(response, "fp", None)
    if fp is None:
        raise ExtensionInstallError("Service officiel injoignable.")
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is None or not callable(getattr(sock, "settimeout", None)):
        raise ExtensionInstallError("Service officiel injoignable.")
    remaining = _remaining(deadline)
    sock.settimeout(min(operation_timeout, remaining))
    buffered = fp.peek()
    prefix = fp.read(len(buffered)) if buffered else b""
    if time.monotonic() >= deadline:
        raise _DeadlineExpired("Service officiel injoignable.")
    raw_reader = _DeadlineSocketRaw(sock, deadline, operation_timeout, prefix=prefix)
    wrapped_fp = io.BufferedReader(raw_reader)
    fp.close()
    response.fp = wrapped_fp
    response._sava_deadline_aware = True


def _transport_failure(exc: Exception) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return False
    cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    return isinstance(cause, (OSError, http.client.RemoteDisconnected, http.client.IncompleteRead)) and not isinstance(
        cause, (ssl.SSLError, urllib.error.HTTPError)
    )


def _curl_bounded(url: str, *, max_bytes: int, deadline: float, operation_timeout: float) -> bytes:
    """Retry a transport failure with Fedora curl, checking each hop ourselves."""
    _allowed_https_url(url)
    archive = urllib.parse.urlsplit(url).path.startswith("/download-extension/")
    redirects = _OfficialRedirectHandler(archive=archive)
    # Preserve proxy routing but never load curlrc, TLS overrides or debug logs.
    environment = {k: v for k, v in os.environ.items()
                   if k.lower() in {"https_proxy", "all_proxy", "no_proxy"}}
    for _ in range(6):
        if not url.isascii() or re.search(r"[\\\x00-\x20\x7f]", url):
            raise ExtensionInstallError("URL officielle invalide.")
        remaining = _remaining(deadline)
        try:
            result = subprocess.run(
                ["/usr/bin/curl", "-q", "--silent", "--globoff", "--proto", "=https",
                 "--max-filesize", str(max_bytes), "--max-time", f"{remaining:.6f}",
                 "--connect-timeout", f"{min(operation_timeout, remaining):.6f}",
                 "--write-out", "%{stderr}%{http_code}\n%{redirect_url}", "--url", url],
                env=environment, stdin=subprocess.DEVNULL, capture_output=True,
                timeout=remaining, check=False,
            )
        except subprocess.TimeoutExpired:
            raise _DeadlineExpired("Service officiel injoignable.") from None
        except OSError as exc:
            raise ExtensionInstallError("Service officiel injoignable.") from exc
        _remaining(deadline)
        if result.returncode == 63 or len(result.stdout) > max_bytes:
            raise ExtensionInstallError("Réponse officielle trop volumineuse.")
        if result.returncode:
            cause = {5: socket.gaierror, 6: socket.gaierror, 28: TimeoutError,
                     35: ssl.SSLError, 60: ssl.SSLError}.get(result.returncode, OSError)
            raise ExtensionInstallError("Service officiel injoignable.") from cause()
        status, _, location = result.stderr.partition(b"\n")
        if status == b"200":
            return result.stdout
        if status not in {b"301", b"302", b"303", b"307", b"308"}:
            code = int(status) if re.fullmatch(rb"[0-9]{3}", status) else 0
            raise ExtensionInstallError("Erreur HTTP.") from urllib.error.HTTPError(url, code, "", {}, None)
        if not location or len(location) > 8192 or not location.isascii():
            raise ExtensionInstallError("Redirection officielle invalide.")
        target = location.decode("ascii")
        redirects.redirect_request(urllib.request.Request(url), None, int(status), "", {}, target)
        url = target
    raise ExtensionInstallError("Trop de redirections.")


def _open_bounded(
    url: str,
    *,
    opener: Any,
    max_bytes: int,
    timeout: int = _TIMEOUT_SECONDS,
    on_fallback: Callable[[Exception], None] | None = None,
    total_timeout: float | None = None,
) -> bytes:
    _allowed_https_url(url)
    budget = _TOTAL_TIMEOUT_SECONDS if total_timeout is None else total_timeout
    try:
        budget = float(budget)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExtensionInstallError("Service officiel injoignable.") from exc
    if not math.isfinite(budget) or budget <= 0:
        raise ExtensionInstallError("Service officiel injoignable.")
    try:
        operation_timeout = float(timeout)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExtensionInstallError("Service officiel injoignable.") from exc
    if not math.isfinite(operation_timeout) or operation_timeout <= 0:
        raise ExtensionInstallError("Service officiel injoignable.")
    started = time.monotonic()
    deadline = started + budget
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Sava/0.1 (GNOME extension restore)"},
    )
    archive = urllib.parse.urlsplit(url).path.startswith("/download-extension/")
    active_opener = opener
    if active_opener is None:
        active_opener = urllib.request.build_opener(
            _OfficialRedirectHandler(archive=archive),
            _DeadlineHTTPSHandler(deadline, operation_timeout),
        )
    try:
        remaining = _remaining(deadline)
        response = active_opener.open(request, timeout=min(operation_timeout, remaining))
        try:
            _remaining(deadline)
            final_url = response.geturl() if hasattr(response, "geturl") else url
            if not (archive and _is_archive_cdn(final_url)):
                _allowed_https_url(final_url)
            headers = getattr(response, "headers", {})
            length = headers.get("Content-Length") if hasattr(headers, "get") else None
            if length:
                try:
                    declared_length = int(length)
                except (TypeError, ValueError):
                    raise ExtensionInstallError("Taille de réponse officielle invalide.")
                if declared_length > max_bytes:
                    raise ExtensionInstallError("Réponse officielle trop volumineuse.")
            _deadline_wrap_existing_response(
                response,
                deadline=deadline,
                operation_timeout=operation_timeout,
            )
            read1 = getattr(response, "read1", None)
            if not callable(read1):
                body = response.read(max_bytes + 1)
                _remaining(deadline)
                if len(body) > max_bytes:
                    raise ExtensionInstallError("Réponse officielle trop volumineuse.")
                return body

            body = bytearray()
            while True:
                _remaining(deadline)
                amount = min(_READ_CHUNK_BYTES, max_bytes + 1 - len(body))
                if amount <= 0:
                    raise ExtensionInstallError("Réponse officielle trop volumineuse.")
                chunk = read1(amount)
                _remaining(deadline)
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise ExtensionInstallError("Réponse officielle trop volumineuse.")
            return bytes(body)
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()
    except ExtensionInstallError:
        raise
    except (http.client.HTTPException, OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        if opener is None and _transport_failure(exc):
            _remaining(deadline)
            if on_fallback is not None:
                on_fallback(exc)
            return _curl_bounded(url, max_bytes=max_bytes, deadline=deadline, operation_timeout=operation_timeout)
        raise ExtensionInstallError("Service officiel injoignable.") from exc


def _extension_download_url(info: Any, uuid: str, shell_version: str) -> str:
    if not isinstance(info, dict):
        raise ExtensionInstallError("Réponse de compatibilité invalide.")
    if info.get("uuid") not in {None, uuid}:
        raise ExtensionInstallError("Identifiant d’extension incohérent.")
    version_map = info.get("shell_version_map")
    major_version = shell_version.split(".", 1)[0]
    version_key = next(
        (candidate for candidate in (shell_version, major_version) if isinstance(version_map, dict) and candidate in version_map),
        None,
    )
    if not isinstance(version_map, dict) or version_key is None:
        raise _UnsupportedShell("Extension non déclarée compatible avec cette version GNOME.")
    version_info = version_map[version_key]
    if not isinstance(version_info, dict):
        raise ExtensionInstallError("Métadonnées de compatibilité invalides.")
    raw_url = version_info.get("download_url") or info.get("download_url")
    version_tag = version_info.get("pk")
    if isinstance(version_tag, int) and not isinstance(version_tag, bool) and version_tag > 0:
        version_tag_text = str(version_tag)
    elif isinstance(version_tag, str) and version_tag.isdecimal() and int(version_tag) > 0:
        version_tag_text = version_tag
    else:
        version_tag_text = None
    if isinstance(raw_url, str) and raw_url:
        joined = urllib.parse.urljoin(_API_ROOT, raw_url)
        parts = urllib.parse.urlsplit(joined)
        if not parts.query and version_tag_text is not None:
            joined = urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode({"version_tag": version_tag_text}), "")
            )
    elif version_tag_text:
        extension_path = urllib.parse.quote(uuid, safe="@._-")
        joined = f"{_API_ROOT}/download-extension/{extension_path}.shell-extension.zip?version_tag={version_tag_text}"
    else:
        raise ExtensionInstallError("Archive compatible indisponible.")
    parts = urllib.parse.urlsplit(joined)
    try:
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
    except ValueError as exc:
        raise ExtensionInstallError("URL d’archive officielle invalide.") from exc
    if query and (
        len(query) != 1
        or query[0][0] != "version_tag"
        or not query[0][1].isdecimal()
        or int(query[0][1]) <= 0
        or (version_tag_text is not None and query[0][1] != version_tag_text)
    ):
        raise ExtensionInstallError("URL d’archive officielle invalide.")
    return _allowed_https_url(joined, require_download_path=True)


def _validate_zip(data: bytes, expected_uuid: str, shell_version: str) -> None:
    if not data or len(data) > _MAX_ZIP_BYTES:
        raise ExtensionInstallError("Archive d’extension invalide ou trop volumineuse.")
    metadata_entry: zipfile.ZipInfo | None = None
    metadata_bytes: bytes | None = None
    try:
        import io

        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if not infos or len(infos) > _MAX_MEMBERS:
                raise ExtensionInstallError("Archive d’extension invalide.")
            unpacked = 0
            seen_paths: set[str] = set()
            for entry in infos:
                name = entry.filename.replace("\\", "/")
                is_directory = name.endswith("/")
                clean_name = name[:-1] if is_directory else name
                raw_parts = clean_name.split("/")
                path = PurePosixPath(clean_name)
                mode = (entry.external_attr >> 16) & 0xFFFF
                if (
                    not name
                    or name.startswith("/")
                    or "\x00" in name
                    or any(part in {"", ".", ".."} for part in raw_parts)
                    or (raw_parts and re.fullmatch(r"[A-Za-z]:", raw_parts[0]) is not None)
                    or stat.S_ISLNK(mode)
                    or entry.flag_bits & 0x1
                    or entry.file_size > _MAX_MEMBER_BYTES
                ):
                    raise ExtensionInstallError("Archive d’extension non sûre.")
                # Downstream ZIP readers may resolve duplicate member names
                # differently. Treat a directory and file with the same path
                # as a collision too; case and Unicode forms remain distinct.
                if clean_name in seen_paths:
                    raise ExtensionInstallError("Archive d’extension avec chemins ambigus.")
                seen_paths.add(clean_name)
                unpacked += entry.file_size
                if unpacked > _MAX_UNPACKED_BYTES:
                    raise ExtensionInstallError("Archive d’extension trop volumineuse après extraction.")
                if entry.file_size and entry.compress_size == 0:
                    raise ExtensionInstallError("Archive d’extension invalide.")
                if entry.compress_size and entry.file_size / entry.compress_size > 200:
                    raise ExtensionInstallError("Archive d’extension trop compressée.")
                if path.name == "metadata.json":
                    if path.parts != ("metadata.json",) or metadata_entry is not None:
                        raise ExtensionInstallError("Métadonnées d’extension ambiguës.")
                    metadata_entry = entry
            if metadata_entry is None:
                raise ExtensionInstallError("Métadonnées d’extension absentes.")
            # Validate every member, not only metadata.json, before passing the
            # original archive to GNOME's separate ZIP reader. The central
            # directory has already been checked against byte/member quotas.
            try:
                bad_member = archive.testzip()
            except Exception as exc:
                # Archives come from the network and readers may raise
                # different exceptions for malformed local headers/data.
                raise ExtensionInstallError("Archive d’extension invalide.") from exc
            if bad_member is not None:
                # Do not expose the untrusted archive member name in reports.
                raise ExtensionInstallError("Archive d’extension invalide.")
            metadata_bytes = archive.read(metadata_entry)
    except ExtensionInstallError:
        raise
    except (EOFError, OSError, zipfile.BadZipFile, RuntimeError, ValueError) as exc:
        raise ExtensionInstallError("Archive d’extension invalide.") from exc
    if metadata_bytes is None:
        raise ExtensionInstallError("Métadonnées d’extension absentes.")
    metadata = _parse_json_bounded(metadata_bytes)
    if not isinstance(metadata, dict) or metadata.get("uuid") != expected_uuid:
        raise ExtensionInstallError("L’archive ne correspond pas à l’extension demandée.")
    supported = metadata.get("shell-version")
    major_version = shell_version.split(".", 1)[0]
    if (
        not isinstance(supported, list)
        or not all(isinstance(item, str) for item in supported)
        or shell_version not in supported and major_version not in supported
    ):
        raise _UnsupportedShell("L’archive ne déclare pas la version GNOME cible.")


def install_extension(
    uuid: str,
    shell_version: str,
    *,
    enabled: bool = True,
    command_runner: Callable[..., Any],
    opener: Any | None = None,
) -> tuple[int, str]:
    """Download a compatible archive and install it for the current user.

    Returns ``(0, summary)`` on success, ``(20, redacted reason)`` when the
    extension is unavailable/incompatible, and ``(1, summary)`` for bad input.
    No URL, downloaded bytes, or command output is returned to the caller.
    """
    if not isinstance(uuid, str) or not _UUID_RE.fullmatch(uuid):
        return 1, "invalid extension UUID"
    if not isinstance(shell_version, str) or not _SHELL_VERSION_RE.fullmatch(shell_version):
        return 1, "invalid GNOME Shell version"
    if not callable(command_runner):
        return 20, "Commande GNOME indisponible"

    # Never overwrite extension code already installed on the target. Existing
    # code is kept as-is and only its enabled state is reconciled; newly fetched
    # archives are installed without --force to close the race safely.
    try:
        existing = command_runner(
            ["gnome-extensions", "info", uuid],
            privileged=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError, TimeoutError):
        existing = None
    if getattr(existing, "returncode", 1) == 0:
        action = "enable" if enabled else "disable"
        try:
            state_result = command_runner(
                ["gnome-extensions", action, uuid],
                privileged=False,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return 20, "Changement d’état impossible"
        if getattr(state_result, "returncode", 1) != 0:
            return 20, "Changement d’état impossible"
        return 0, "existing extension state applied without replacing code"
    stage = "Métadonnées GNOME refusées"
    try:
        api_url = f"{_API_ROOT}/extension-info/?{urllib.parse.urlencode({'uuid': uuid, 'shell_version': shell_version})}"
        info_bytes = _open_bounded(api_url, opener=opener, max_bytes=_MAX_JSON_BYTES)
        info = _parse_json_bounded(info_bytes)
        download_url = _extension_download_url(info, uuid, shell_version)
        stage = "Téléchargement de l’archive refusé"
        archive_bytes = _open_bounded(download_url, opener=opener, max_bytes=_MAX_ZIP_BYTES)
        stage = "Archive ZIP invalide ou refusée"
        _validate_zip(archive_bytes, uuid, shell_version)
    except (ValueError, OSError, http.client.HTTPException) as exc:
        return 20, _download_failure(exc, stage)

    try:
        with tempfile.TemporaryDirectory(prefix="sava-gnome-ext-") as temp_dir:
            os.chmod(temp_dir, 0o700)
            archive_path = os.path.join(temp_dir, "extension.zip")
            fd = os.open(archive_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(archive_bytes)
            install_result = command_runner(
                ["gnome-extensions", "install", archive_path],
                privileged=False,
                timeout=60,
            )
            if getattr(install_result, "returncode", 1) != 0:
                return 20, "Installation locale impossible"
            action = "enable" if enabled else "disable"
            state_result = command_runner(
                ["gnome-extensions", action, uuid],
                privileged=False,
                timeout=30,
            )
            if getattr(state_result, "returncode", 1) != 0:
                return 20, "extension installed; activation pending"
    except (OSError, subprocess.SubprocessError, TimeoutError):
        return 20, "Installation locale impossible"
    return 0, "extension installed and state applied"
