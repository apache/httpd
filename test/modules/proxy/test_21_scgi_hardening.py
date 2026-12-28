"""Hardening regression tests for mod_proxy_scgi:

- send_headers() tolerates NULL values in r->subprocess_env (e.g.
  DOCUMENT_PATH_INFO set by mod_ext_filter on proxied/virtual requests)
  instead of crashing on strlen(NULL).
- pass_response() rejects invalid and 1xx interim Status headers from the
  backend with 502 Bad Gateway (without leaking backend headers or corrupting
  Content-Length framing).
- pass_response() turns pre-response backend body read errors / timeouts into
  502 / 504 (without leaking backend headers or miscounting Content-Length)
  and terminates keep-alive connections cleanly without a terminating chunk on
  mid-body failures.
- scgi_request_status() propagates ProxySCGISendfile subrequest execution
  failures instead of silently returning 200 OK with an empty body.
"""

import os
import re
import socket
import struct
import sys
import time

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf
from .env import TCPFaker


def _parse_scgi_netstring(raw):
    """Parse an SCGI netstring header block and return (headers_dict, body)."""
    colon = raw.index(b":")
    ns_len = int(raw[:colon].decode("ascii"))
    assert raw[colon + 1 + ns_len:colon + 2 + ns_len] == b",", (
        f"SCGI netstring length mismatch: declared {ns_len}, "
        f"byte at end={raw[colon + 1 + ns_len:colon + 2 + ns_len]!r}"
    )
    payload = raw[colon + 1:colon + 1 + ns_len]
    body = raw[colon + 2 + ns_len:]
    parts = payload.split(b"\x00")
    assert parts[-1] == b""
    parts = parts[:-1]
    assert len(parts) % 2 == 0
    headers = {}
    for i in range(0, len(parts), 2):
        headers[parts[i].decode("latin1")] = parts[i + 1].decode("latin1")
    return headers, body


def _raw_http(port, req_bytes, timeout=3.0):
    """Send raw HTTP/1.1 bytes and read until EOF or timeout."""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(req_bytes)
    chunks = []
    timed_out = False
    try:
        while True:
            try:
                data = s.recv(65536)
                if not data:
                    break
                chunks.append(data)
            except socket.timeout:
                timed_out = True
                break
            except OSError:
                break
    finally:
        s.close()
    return b"".join(chunks), timed_out


def _split_http_response(raw):
    """Return (status_line, status_code, headers_dict_lower, body)."""
    assert b"\r\n\r\n" in raw, f"incomplete HTTP response: {raw!r}"
    head, body = raw.split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else -1
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.setdefault(k.strip().lower(), []).append(v.strip())
    return status_line, status_code, headers, body


class _ScgiHardeningFaker(TCPFaker):
    threaded = True

    def __init__(self, host, port):
        super().__init__(host, port)
        self.routes = {}
        self.captured = {}

    def _recv_scgi(self, c):
        c.settimeout(2.0)
        buf = b""
        while b":" not in buf:
            chunk = c.recv(4096)
            if not chunk:
                return buf
            buf += chunk
        colon = buf.index(b":")
        ns_len = int(buf[:colon].decode("ascii"))
        header_end = colon + 1 + ns_len + 1
        while len(buf) < header_end:
            chunk = c.recv(4096)
            if not chunk:
                break
            buf += chunk
        hdrs, body = _parse_scgi_netstring(buf[:header_end])
        cl = int(hdrs.get("CONTENT_LENGTH", "0"))
        body = buf[header_end:]
        while len(body) < cl:
            chunk = c.recv(4096)
            if not chunk:
                break
            body += chunk
        return buf[:header_end] + body

    def _handle_connection(self, c, read_buffer):
        raw = self._recv_scgi(c)
        if not raw:
            return
        hdrs, body = _parse_scgi_netstring(raw)
        uri = hdrs.get("SCRIPT_NAME") or hdrs.get("REQUEST_URI", "")
        self.captured[uri] = (raw, hdrs, body)
        handler = self.routes.get(uri)
        if callable(handler):
            handler(c, raw, hdrs, body)
            return
        if handler is None:
            resp = b"Content-Type: text/plain\r\n\r\nOK:" + body
        else:
            resp = handler
        c.sendall(resp)
        try:
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class _SsiParentHttpFaker(TCPFaker):
    threaded = True

    def _make_response(self, data):
        body = b'BEFORE[<!--#include virtual="/scgi/nullenv" -->]AFTER\n'
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html\r\n"
            b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
            b"Connection: close\r\n\r\n" + body
        )


def _rst_close(c):
    try:
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        c.close()
    except OSError:
        pass


class TestProxyScgiHardening:

    @pytest.fixture(scope="class")
    @classmethod
    def scgi_env(cls, env):
        env.require(
            env.has_shared_module("proxy_scgi"),
            "mod_proxy_scgi not available",
            dep="mod_proxy_scgi",
            detected=f"no mod_proxy_scgi.so in {env.libexec_dir}",
        )
        docs = os.path.join(env.gen_dir, "scgi-hardening-docs")
        os.makedirs(docs, exist_ok=True)
        good_file = os.path.join(docs, "good.txt")
        with open(good_file, "wb") as fd:
            fd.write(b"sendfile-good-content")
        unreadable_file = os.path.join(docs, "unreadable.txt")
        if os.path.exists(unreadable_file):
            os.chmod(unreadable_file, 0o644)
        with open(unreadable_file, "wb") as fd:
            fd.write(b"sendfile-secret-content")
        os.chmod(unreadable_file, 0o000)

        scgi_faker = None
        http_faker = None
        try:
            scgi_faker = _ScgiHardeningFaker("127.0.0.1", 0)
            scgi_faker.bind()

            def early_strict_rst(c, raw, hdrs, body):
                # Core HEAD + ap_cgilike_strict_head + Content-Length: 100
                # enters cgilike_cl_strict_head(), which calls APR_BLOCK_READ
                # directly without flushing headers (zero race, no mod_deflate).
                c.sendall(
                    b"Content-Type: application/octet-stream\r\n"
                    b"Content-Length: 100\r\n"
                    b"Set-Cookie: early_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\n\r\n"
                )
                time.sleep(0.05)
                _rst_close(c)

            def early_strict_rst_prebody(c, raw, hdrs, body):
                c.sendall(
                    b"Content-Type: application/octet-stream\r\n"
                    b"Content-Length: 100\r\n"
                    b"Set-Cookie: early_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\n\r\n"
                    b"12345"
                )
                time.sleep(0.05)
                _rst_close(c)

            def early_strict_timeout(c, raw, hdrs, body):
                c.sendall(
                    b"Content-Type: application/octet-stream\r\n"
                    b"Content-Length: 100\r\n"
                    b"Set-Cookie: early_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\n\r\n"
                )
                time.sleep(2.5)

            def early_rst(c, raw, hdrs, body):
                # With text/plain + mod_deflate active, deflate buffers headers
                # while performing APR_BLOCK_READ -> deterministic GET 502.
                c.sendall(
                    b"Content-Type: text/plain\r\n"
                    b"Set-Cookie: early_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\n\r\n"
                )
                time.sleep(0.05)
                _rst_close(c)

            def early_rst_prebody(c, raw, hdrs, body):
                c.sendall(
                    b"Content-Type: text/plain\r\n"
                    b"Set-Cookie: early_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\n\r\n"
                    b"12345"
                )
                time.sleep(0.05)
                _rst_close(c)

            def early_timeout(c, raw, hdrs, body):
                c.sendall(
                    b"Content-Type: text/plain\r\n"
                    b"Set-Cookie: early_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\n\r\n"
                )
                time.sleep(2.5)

            def mid_rst_chunked(c, raw, hdrs, body):
                c.sendall(
                    b"Content-Type: application/octet-stream\r\n\r\n"
                    + b"A" * 32768
                )
                time.sleep(0.15)
                _rst_close(c)

            def mid_timeout_chunked(c, raw, hdrs, body):
                c.sendall(
                    b"Content-Type: application/octet-stream\r\n\r\n"
                    + b"B" * 32768
                )
                time.sleep(2.5)

            def mid_rst_with_cl(c, raw, hdrs, body):
                c.sendall(
                    b"Content-Type: application/octet-stream\r\n"
                    b"Content-Length: 65536\r\n\r\n" + b"C" * 32768
                )
                time.sleep(0.15)
                _rst_close(c)

            def mid_rst_te_chunked(c, raw, hdrs, body):
                chunk = b"D" * 32768
                c.sendall(
                    b"Content-Type: application/octet-stream\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n"
                    + f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n"
                )
                time.sleep(0.15)
                _rst_close(c)

            scgi_faker.routes = {
                "/scgi/ok": b"Content-Type: text/plain\r\n\r\nhello-scgi",
                "/scgi/nullenv": b"Content-Type: text/plain\r\n\r\nSCGI_OK",
                "/scgi/sub_long": (
                    b"Content-Type: text/plain\r\n\r\n" + b"X" * 200
                ),
                "/scgi/status_0": (
                    b"Status: 0\r\nSet-Cookie: backend_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\nContent-Type: text/plain\r\n\r\nbody0"
                ),
                "/scgi/status_99": (
                    b"Status: 99 Bad\r\nSet-Cookie: backend_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\nContent-Type: text/plain\r\n\r\nbody99"
                ),
                "/scgi/status_abc": (
                    b"Status: abc\r\nSet-Cookie: backend_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\nContent-Type: text/plain\r\n\r\nbodyabc"
                ),
                "/scgi/status_100": (
                    b"Status: 100 Continue\r\nSet-Cookie: backend_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\nContent-Type: text/plain\r\n\r\nbody100"
                ),
                "/scgi/status_101": (
                    b"Status: 101 Switching Protocols\r\nSet-Cookie: backend_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\nContent-Type: text/plain\r\n\r\nbody101"
                ),
                "/scgi/status_600": (
                    b"Status: 600 Bogus\r\nSet-Cookie: backend_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\nContent-Type: text/plain\r\n\r\nbody600"
                ),
                "/scgi/status_2000": (
                    b"Status: 2000 Bogus\r\nSet-Cookie: backend_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\nContent-Type: text/plain\r\n\r\nbody2000"
                ),
                "/scgi/status_0_sf": (
                    b"Status: 0\r\nSet-Cookie: backend_secret=1\r\n"
                    b"X-Backend-Leak: yes\r\n"
                    b"X-Sendfile: " + good_file.encode("ascii") + b"\r\n\r\n"
                ),
                "/scgi/early_strict_rst": early_strict_rst,
                "/scgi/early_strict_rst_prebody": early_strict_rst_prebody,
                "/scgi/early_strict_timeout": early_strict_timeout,
                "/scgi/early_rst": early_rst,
                "/scgi/early_rst_prebody": early_rst_prebody,
                "/scgi/early_timeout": early_timeout,
                "/scgi/mid_rst_chunked": mid_rst_chunked,
                "/scgi/mid_timeout_chunked": mid_timeout_chunked,
                "/scgi/mid_rst_with_cl": mid_rst_with_cl,
                "/scgi/mid_rst_te_chunked": mid_rst_te_chunked,
                "/scgi/sf_good": (
                    b"Content-Type: text/plain\r\n"
                    b"X-Sendfile: " + good_file.encode("ascii") + b"\r\n\r\n"
                ),
                "/scgi/sf_unreadable": (
                    b"Status: 200 Custom\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"X-Sendfile: " + unreadable_file.encode("ascii") + b"\r\n\r\n"
                ),
                "/scgi/sf_missing": (
                    b"Status: 200 Custom\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"X-Sendfile: "
                    + os.path.join(docs, "does-not-exist.txt").encode("ascii")
                    + b"\r\n\r\n"
                ),
            }
            scgi_faker.start()

            has_ext_filter = (
                sys.platform != "win32"
                and env.has_shared_module("ext_filter")
                and env.has_shared_module("include")
            )
            has_substitute = env.has_shared_module("substitute")
            if has_ext_filter:
                http_faker = _SsiParentHttpFaker("127.0.0.1", 0)
                http_faker.start()

            conf = HttpdConf(env)
            if has_ext_filter:
                conf.add([
                    "ExtFilterDefine scgi_passthru mode=output cmd=/bin/cat",
                ])
            conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
            vhost_lines = [
                "ProxyTimeout 1",
                "KeepAliveTimeout 5",
                f'<Directory "{docs}">',
                "  Require all granted",
                "  Options -Indexes",
                "</Directory>",
                "ProxySCGISendfile On",
                'SetEnvIf Request_URI "^/scgi/early_strict_" ap_cgilike_strict_head=1',
                f"ProxyPass /scgi/ scgi://127.0.0.1:{scgi_faker.port}/",
            ]
            if has_ext_filter:
                vhost_lines += [
                    "<Location /ssi-ext/>",
                    "  Options +Includes",
                    "  SetOutputFilter scgi_passthru;INCLUDES",
                    "</Location>",
                    f"ProxyPass /ssi-ext/ http://127.0.0.1:{http_faker.port}/",
                ]
            if has_substitute:
                vhost_lines += [
                    "<Location /scgi/sub_long>",
                    "  SetOutputFilter SUBSTITUTE",
                    "  SubstituteMaxLineLength 32",
                    "  Substitute s/X/Y/n",
                    "</Location>",
                ]
            conf.add(vhost_lines)
            conf.end_vhost()
            conf.install()
            assert env.apache_restart() == 0

            yield {
                "faker": scgi_faker,
                "docs": docs,
                "unreadable": unreadable_file,
                "has_ext_filter": has_ext_filter,
                "has_substitute": has_substitute,
                "host": f"test1.{env.http_tld}",
            }
        finally:
            try:
                os.chmod(unreadable_file, 0o644)
            except OSError:
                pass
            if scgi_faker is not None:
                scgi_faker.stop()
            if http_faker is not None:
                http_faker.stop()

    def test_proxy_21_01_baseline_ok(self, env, scgi_env):
        host = scgi_env["host"]
        raw, to = _raw_http(
            env.http_port,
            f"GET /scgi/ok HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
        )
        assert not to
        _, code, _, body = _split_http_response(raw)
        assert code == 200
        assert body == b"hello-scgi"

        payload = b"post-body-data"
        raw, to = _raw_http(
            env.http_port,
            (
                f"POST /scgi/echo HTTP/1.1\r\nHost: {host}\r\n"
                f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
            ).encode() + payload,
        )
        assert not to
        _, code, _, body = _split_http_response(raw)
        assert code == 200
        assert body == b"OK:" + payload
        _, hdrs, req_body = scgi_env["faker"].captured["/scgi/echo"]
        assert hdrs["SCGI"] == "1"
        assert hdrs["CONTENT_LENGTH"] == str(len(payload))
        assert req_body == payload

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="/bin/cat is not available on Windows")
    @skip_not_backported("gh-1314", "mod_proxy_scgi NULL subprocess_env value")
    def test_proxy_21_02_null_subprocess_env_value(self, env, scgi_env):
        env.require(
            scgi_env["has_ext_filter"],
            "mod_ext_filter and mod_include required",
            dep="mod_ext_filter",
        )
        host = scgi_env["host"]
        raw, to = _raw_http(
            env.http_port,
            f"GET /ssi-ext/page HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
            timeout=5.0,
        )
        assert not to
        _, code, _, body = _split_http_response(raw)
        assert code == 200
        assert b"BEFORE[" in body
        assert b"SCGI_OK" in body
        assert b"]AFTER" in body
        raw_scgi, hdrs, _ = scgi_env["faker"].captured["/scgi/nullenv"]
        assert b"DOCUMENT_PATH_INFO\x00\x00" in raw_scgi
        assert hdrs["DOCUMENT_PATH_INFO"] == ""

    @skip_not_backported("gh-1314", "mod_proxy_scgi invalid or 1xx Status rejection")
    @pytest.mark.parametrize("path", [
        "/scgi/status_0",
        "/scgi/status_99",
        "/scgi/status_abc",
        "/scgi/status_100",
        "/scgi/status_101",
        "/scgi/status_600",
        "/scgi/status_2000",
        "/scgi/status_0_sf",
    ])
    def test_proxy_21_03_invalid_status_rejected(self, env, scgi_env, path):
        host = scgi_env["host"]
        raw, to = _raw_http(
            env.http_port,
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
        )
        assert not to
        status_line, code, headers, body = _split_http_response(raw)
        assert code == 502, f"expected 502 for {path}, got {status_line!r}"
        assert "502 Bad Gateway" in status_line
        assert "set-cookie" not in headers
        assert "x-backend-leak" not in headers
        assert "content-length" in headers
        assert int(headers["content-length"][0]) == len(body)
        found = env.httpd_error_log.scan_recent(
            re.compile(r".*invalid response status .*"), timeout=2
        )
        env.httpd_error_log.ignore_recent(
            matches=[
                r".*Invalid status line from script .*",
                r".*invalid response status .*",
            ]
        )
        assert found

    @skip_not_backported("gh-1314", "mod_proxy_scgi pre-response body read error handling")
    @pytest.mark.parametrize("path,expected_status", [
        ("/scgi/early_strict_rst", 502),
        ("/scgi/early_strict_rst_prebody", 502),
        ("/scgi/early_strict_timeout", 504),
    ])
    def test_proxy_21_04_early_body_read_error(self, env, scgi_env, path, expected_status):
        host = scgi_env["host"]
        raw, to = _raw_http(
            env.http_port,
            f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
            timeout=4.0,
        )
        assert not to
        status_line, code, headers, body = _split_http_response(raw)
        assert code == expected_status, f"expected {expected_status} for {path}, got {status_line!r}"
        assert "set-cookie" not in headers
        assert "x-backend-leak" not in headers
        assert body == b""
        found = env.httpd_error_log.scan_recent(
            re.compile(r".*error reading response body from .*"), timeout=2
        )
        env.httpd_error_log.ignore_recent(
            lognos=["AH00574"],
            matches=[r".*error reading response body from .*"],
        )
        assert found

    @skip_not_backported("gh-1314", "mod_proxy_scgi pre-response GET body error handling")
    @pytest.mark.parametrize("path,expected_status", [
        ("/scgi/early_rst", 502),
        ("/scgi/early_rst_prebody", 502),
        ("/scgi/early_timeout", 504),
    ])
    def test_proxy_21_04b_early_body_error_deflate(self, env, scgi_env, path, expected_status):
        env.require(
            env.has_shared_module("deflate"),
            "mod_deflate required to buffer headers before blocking GET body read",
            dep="mod_deflate",
        )
        host = scgi_env["host"]
        raw, to = _raw_http(
            env.http_port,
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
            timeout=4.0,
        )
        assert not to
        status_line, code, headers, body = _split_http_response(raw)
        assert code == expected_status, f"expected {expected_status} for {path}, got {status_line!r}"
        assert "set-cookie" not in headers
        assert "x-backend-leak" not in headers
        assert "content-length" in headers
        assert int(headers["content-length"][0]) == len(body)
        found = env.httpd_error_log.scan_recent(
            re.compile(r".*error reading response body from .*"), timeout=2
        )
        env.httpd_error_log.ignore_recent(
            lognos=["AH00574"],
            matches=[r".*error reading response body from .*"],
        )
        assert found

    @skip_not_backported("gh-1314", "mod_proxy_scgi mid-body read error handling")
    @pytest.mark.parametrize("path,expect_chunked", [
        ("/scgi/mid_rst_chunked", True),
        ("/scgi/mid_timeout_chunked", True),
        ("/scgi/mid_rst_with_cl", False),
        ("/scgi/mid_rst_te_chunked", True),
    ])
    def test_proxy_21_05_mid_body_error_closes_keepalive(self, env, scgi_env, path, expect_chunked):
        host = scgi_env["host"]
        # Use keep-alive (no Connection: close) with a client timeout shorter
        # than KeepAliveTimeout (5s): httpd must close the connection promptly
        # instead of leaving the client hanging until KeepAliveTimeout.
        raw, to = _raw_http(
            env.http_port,
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode(),
            timeout=3.0,
        )
        assert not to, f"client hung waiting for keep-alive close on {path}"
        _, code, headers, body = _split_http_response(raw)
        assert code == 200
        assert len(body) > 0
        if expect_chunked:
            assert "chunked" in ",".join(headers.get("transfer-encoding", [])).lower()
            assert not body.endswith(b"\r\n0\r\n\r\n"), (
                "truncated chunked response must not emit final 0 chunk"
            )
        else:
            assert int(headers["content-length"][0]) == 65536
            assert len(body) < 65536
        found = env.httpd_error_log.scan_recent(
            re.compile(r".*error reading response body from .*"), timeout=2
        )
        env.httpd_error_log.ignore_recent(
            lognos=["AH00574"],
            matches=[r".*error reading response body from .*"],
        )
        assert found

    def test_proxy_21_06_sendfile_baseline(self, env, scgi_env):
        host = scgi_env["host"]
        # Control: readable file succeeds
        raw, to = _raw_http(
            env.http_port,
            f"GET /scgi/sf_good HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
        )
        assert not to
        _, code, _, body = _split_http_response(raw)
        assert code == 200
        assert b"sendfile-good-content" in body

        # Missing file fails cleanly with 500 Internal Server Error
        raw, to = _raw_http(
            env.http_port,
            f"GET /scgi/sf_missing HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
        )
        assert not to
        status_line, code, _, _ = _split_http_response(raw)
        assert code == 500
        assert "500 Internal Server Error" in status_line
        env.httpd_error_log.ignore_recent(lognos=["AH00864"])

    @skip_not_backported("gh-1314", "mod_proxy_scgi ProxySCGISendfile subrequest error propagation")
    def test_proxy_21_06b_sendfile_unreadable_error(self, env, scgi_env):
        host = scgi_env["host"]
        # Unreadable file (chmod 0000): stat() succeeds, ap_run_sub_req() fails
        # with EACCES/403; must return 500 rather than silently serving 200 OK
        # with an empty body.
        if not os.access(scgi_env["unreadable"], os.R_OK):
            raw, to = _raw_http(
                env.http_port,
                f"GET /scgi/sf_unreadable HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
            )
            assert not to
            status_line, code, _, _ = _split_http_response(raw)
            assert code == 500, f"expected 500 for unreadable X-Sendfile, got {status_line!r}"
            assert "500 Internal Server Error" in status_line
            found = env.httpd_error_log.scan_recent(
                re.compile(r".*Subrequest to file .* failed .*"), timeout=2
            )
            env.httpd_error_log.ignore_recent(
                lognos=["AH00132"],
                matches=[r".*Subrequest to file .* failed .*"],
            )
            assert found

    def test_proxy_21_07_downstream_filter_error_not_misattributed(self, env, scgi_env):
        env.require(
            scgi_env["has_substitute"],
            "mod_substitute required",
            dep="mod_substitute",
        )
        host = scgi_env["host"]
        raw, to = _raw_http(
            env.http_port,
            f"GET /scgi/sub_long HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
        )
        assert not to
        if b"\r\n\r\n" in raw:
            _, code, _, _ = _split_http_response(raw)
            assert code != 502
        # Downstream mod_substitute failure (AH01328) on a healthy SCGI backend
        # must not be misattributed as a backend socket read error.
        sub_err = env.httpd_error_log.scan_recent(
            re.compile(r".*AH01328:.*"), timeout=2
        )
        assert sub_err
        try:
            wrong = env.httpd_error_log.scan_recent(
                re.compile(r".*error reading response body from .*"), timeout=0.5
            )
        except TimeoutError:
            wrong = False
        env.httpd_error_log.ignore_recent(lognos=["AH01328"])
        assert not wrong
