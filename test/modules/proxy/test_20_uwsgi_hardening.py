"""
Regression tests for mod_proxy_uwsgi request packing, SCRIPT_NAME/PATH_INFO
handling, and response status-line / header validation.
"""
import re
import socket
import struct
import sys
import time
from threading import Event, Lock, Thread

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def _parse_uwsgi_vars(packet):
    """Parse key/value pairs from a uWSGI binary packet into a list of tuples."""
    if len(packet) < 4:
        return []
    datasize = struct.unpack_from("<H", packet, 1)[0]
    pos = 4
    end = min(len(packet), 4 + datasize)
    pairs = []
    while pos + 2 <= end:
        klen = struct.unpack_from("<H", packet, pos)[0]
        pos += 2
        if pos + klen > end:
            break
        key = packet[pos:pos + klen].decode("latin-1")
        pos += klen
        if pos + 2 > end:
            break
        vlen = struct.unpack_from("<H", packet, pos)[0]
        pos += 2
        if pos + vlen > end:
            break
        val = packet[pos:pos + vlen].decode("latin-1")
        pos += vlen
        pairs.append((key, val))
    return pairs


def _raw_http_request(host, port, request_bytes, timeout=3.0,
                      on_data_marker=None, on_data_event=None):
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        s.sendall(request_bytes)
        out = b""
        signaled = False
        while True:
            try:
                chunk = s.recv(4096)
                if not chunk:
                    break
                out += chunk
                if (not signaled and on_data_marker is not None
                        and on_data_event is not None
                        and on_data_marker in out):
                    on_data_event.set()
                    signaled = True
            except (socket.timeout, OSError):
                break
        return out
    finally:
        s.close()


class _UwsgiHardeningFaker:
    """Programmable TCP uWSGI backend recording request packets and emitting
    controlled responses based on PATH_INFO / QUERY_STRING."""

    def __init__(self, host="127.0.0.1", port=0):
        self._host = host
        self._port = port
        self._sock = None
        self._thread = None
        self._done = False
        self._lock = Lock()
        self.reset_event = Event()
        self.last_packet = None
        self.last_vars = []
        self.last_body = b""

    @property
    def port(self):
        return self._port

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self._host, self._port))
        self._port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        self._thread = Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self):
        self._done = True
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._sock is not None:
            self._sock.close()

    def _serve(self):
        while not self._done:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    def _handle(self, conn):
        reset = False
        try:
            conn.settimeout(3.0)
            hdr = _recv_exact(conn, 4)
            if len(hdr) < 4:
                return
            datasize = struct.unpack_from("<H", hdr, 1)[0]
            payload = _recv_exact(conn, datasize)
            packet = hdr + payload
            pairs = _parse_uwsgi_vars(packet)
            vars_map = dict(pairs)

            cl = int(vars_map.get("CONTENT_LENGTH", "0") or "0")
            body = _recv_exact(conn, cl) if cl > 0 else b""

            with self._lock:
                self.last_packet = packet
                self.last_vars = pairs
                self.last_body = body

            mode = vars_map.get("QUERY_STRING", "")
            reset = self._send_response(conn, mode, body)
        except OSError:
            reset = False
        finally:
            if not reset:
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            conn.close()

    def _send_response(self, conn, mode, req_body):
        if mode == "empty_reason":
            conn.sendall(
                b"HTTP/1.1 200\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"no-reason"
            )
        elif mode == "http2_status":
            conn.sendall(
                b"HTTP/2 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"h2-ok"
            )
        elif mode == "obs_fold_hdr":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"X-Folded: part1\r\n"
                b" part2\r\n"
                b"X-Empty:\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"folded-ok"
            )
        elif mode == "echo_body":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                + req_body
            )
        elif mode == "status_000":
            conn.sendall(
                b"HTTP/1.1 000 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"chunk1"
            )
            time.sleep(0.1)
            conn.sendall(b"chunk2")
        elif mode == "status_099":
            conn.sendall(
                b"HTTP/1.1 099 Bad\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "status_100":
            conn.sendall(
                b"HTTP/1.1 100 Continue\r\n"
                b"\r\n"
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "status_101":
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\n"
                b"Connection: Upgrade\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "status_600":
            conn.sendall(
                b"HTTP/1.1 600 Custom\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "status_2000":
            conn.sendall(
                b"HTTP/1.1 2000 Bad\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "status_200x":
            conn.sendall(
                b"HTTP/1.1 200X\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "ctrl_reason":
            conn.sendall(
                b"HTTP/1.1 200 OK\x01bad\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "bare_cr_reason":
            conn.sendall(
                b"HTTP/1.1 200 OK\rInjected\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "fold_status":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b" X-Folded: yes\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "empty_resp":
            return False
        elif mode == "oversized_status":
            conn.sendall(
                b"HTTP/1.1 200 " + (b"A" * 9000) + b"\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "empty_hdr_name":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b": val\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "vt_ff_hdr_val":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"X-Ctrl: \x0bhello\x0c\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "lead_cr_hdr_val":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"X-Ctrl: \rhello\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "trail_cr_hdr_val":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"X-Ctrl: hello\r\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "stale_502_status":
            conn.sendall(
                b"HTTP/1.1 502 Backend Custom Reason\r\n"
                b"NoColonHeader\r\n"
                b"\r\n"
                b"hello"
            )
        elif mode == "too_many_headers":
            hdrs = b"HTTP/1.1 200 OK\r\n" + (b"X-H: 1\r\n" * 1050) + b"\r\nhello"
            conn.sendall(hdrs)
        elif mode == "too_large_header_block":
            line = b"X-Big: " + (b"B" * 7500) + b"\r\n"
            hdrs = b"HTTP/1.1 200 OK\r\n" + (line * 40) + b"\r\nhello"
            conn.sendall(hdrs)
        elif mode == "eof_after_status":
            conn.sendall(b"HTTP/1.1 200 OK\r\n")
        elif mode == "eof_after_header":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n")
        elif mode == "mid_body_reset":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"part1"
            )
            self.reset_event.wait(timeout=3.0)
            linger_fmt = "HH" if sys.platform == "win32" else "ii"
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack(linger_fmt, 1, 0))
            return True
        else:
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"ok"
            )
        return False


class TestProxyUwsgiHardening:

    @pytest.fixture(scope="class", autouse=True)
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_uwsgi"),
                    "mod_proxy_uwsgi not available",
                    dep="mod_proxy_uwsgi",
                    detected=f"no mod_proxy_uwsgi.so in {env.libexec_dir}")
        faker = _UwsgiHardeningFaker()
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            "LimitRequestFields 200",
            f"ProxyPass /app uwsgi://127.0.0.1:{faker.port}/",
            f"ProxyPass /frontend_app uwsgi://127.0.0.1:{faker.port}/v1",
            f"ProxyPass /short uwsgi://127.0.0.1:{faker.port}/very/long/backend/prefix",
            f"ProxyPass /direct/ uwsgi://127.0.0.1:{faker.port}/",
            f"ProxyPass / uwsgi://127.0.0.1:{faker.port}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        cls._faker = faker
        yield faker
        faker.stop()

    @staticmethod
    def _scan_logno(env, logno):
        try:
            return bool(env.httpd_error_log.scan_recent(
                re.compile(rf".*{logno}:.*"), timeout=1))
        except TimeoutError:
            return False

    @staticmethod
    def _scan_log_msg(env, msg):
        try:
            return bool(env.httpd_error_log.scan_recent(
                re.compile(rf".*{re.escape(msg)}.*"), timeout=1))
        except TimeoutError:
            return False

    # --- Happy-path baseline tests (must pass on both trunk and 2.4.x) ---

    def test_proxy_20_01_valid_protocol_paths(self, env):
        # Empty reason phrase
        r = env.curl_get(env.mkurl("http", "test1", "/hello?empty_reason"))
        assert r.response["status"] == 200
        assert r.response["body"] == b"no-reason"
        pkt = self._faker.last_packet
        assert pkt[0] == 0 and pkt[3] == 0
        assert len(pkt) == 4 + struct.unpack_from("<H", pkt, 1)[0]

        # HTTP/2 status line (no minor version)
        r = env.curl_get(env.mkurl("http", "test1", "/hello?http2_status"))
        assert r.response["status"] == 200
        assert r.response["body"] == b"h2-ok"

        # Folded response header + empty response header value
        r = env.curl_get(env.mkurl("http", "test1", "/hello?obs_fold_hdr"))
        assert r.response["status"] == 200
        assert r.response["header"]["x-folded"] == "part1 part2"
        assert "x-empty" in r.response["header"]
        assert r.response["body"] == b"folded-ok"

        # POST request body forwarding
        r = env.curl_post_data(
            env.mkurl("http", "test1", "/hello?echo_body"),
            data="uwsgi-post-body",
        )
        assert r.response["status"] == 200
        assert r.response["body"] == b"uwsgi-post-body"

        # Matching suffix SCRIPT_NAME stripping (/app/items -> SCRIPT_NAME=/app, PATH_INFO=/items)
        r = env.curl_get(env.mkurl("http", "test1", "/app/items"))
        assert r.response["status"] == 200
        vars_map = dict(self._faker.last_vars)
        assert vars_map["SCRIPT_NAME"] == "/app"
        assert vars_map["PATH_INFO"] == "/items"

    def test_proxy_20_02_oversized_request_packet_rejected(self, env):
        # Send enough request headers to push uWSGI packet datasize past UINT16_MAX (65535)
        extra_headers = "".join(
            f"X-Pad-{i}: " + ("Z" * 1000) + "\r\n" for i in range(70)
        )
        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"{extra_headers}"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        raw = _raw_http_request("127.0.0.1", env.http_port, req)
        assert raw.startswith(b"HTTP/1.1 500 "), f"got: {raw[:200]!r}"
        assert self._scan_logno(env, "AH10259")
        env.httpd_error_log.ignore_recent(lognos=["AH10259"])

    # --- Hardening regression tests (fail on unpatched trunk / 2.4.x) ---

    @not_backported("trunk", "mod_proxy_uwsgi SCRIPT_NAME suffix and underflow guard")
    def test_proxy_20_03_script_name_no_underflow_or_corrupt_slice(self, env):
        # Mismatched prefix where strlen(script_name) > strlen(path_info):
        # unpatched code slices "/frontend_app/items" to "/frontend_".
        r = env.curl_get(env.mkurl("http", "test1", "/frontend_app/items"))
        assert r.response["status"] == 200
        vars_map = dict(self._faker.last_vars)
        assert vars_map["PATH_INFO"] == "/v1/items"
        assert vars_map["SCRIPT_NAME"] == "/frontend_app/items"

        # Mismatched prefix where strlen(script_name) < strlen(path_info):
        # unpatched code underflows size_t subtraction in apr_pstrndup().
        r = env.curl_get(env.mkurl("http", "test1", "/short/x"))
        assert r.response["status"] == 200
        vars_map = dict(self._faker.last_vars)
        assert vars_map["PATH_INFO"] == "/very/long/backend/prefix/x"
        assert vars_map["SCRIPT_NAME"] == "/short/x"

    @not_backported("trunk", "mod_proxy_uwsgi avoid mutating url in place")
    def test_proxy_20_04_url_not_mutated_in_place(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/direct/a%253Fb"))
        assert r.response["status"] == 200
        vars_map = dict(self._faker.last_vars)
        assert vars_map["PATH_INFO"] == "/a%3Fb"
        assert vars_map["SCRIPT_FILENAME"].endswith("/a%253Fb")

        r = env.curl_get(env.mkurl("http", "test1", "/direct/a%20b"))
        assert r.response["status"] == 200
        vars_map = dict(self._faker.last_vars)
        assert vars_map["PATH_INFO"] == "/a b"
        assert vars_map["SCRIPT_FILENAME"].endswith("/a%20b")

    @skip_not_backported("trunk", "mod_proxy_uwsgi validate HTTP status code range")
    @pytest.mark.parametrize("mode", [
        "status_000",
        "status_099",
        "status_100",
        "status_101",
        "status_600",
    ])
    def test_proxy_20_05_invalid_status_codes_rejected(self, env, mode):
        req = (
            f"GET /?{mode} HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        raw = _raw_http_request("127.0.0.1", env.http_port, req)
        assert raw.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"), f"got: {raw[:200]!r}"
        assert self._scan_log_msg(env, "malformed status line from uwsgi backend")
        env.httpd_error_log.ignore_recent(
            matches=[r".*malformed status line from uwsgi backend.*"]
        )

    @not_backported("trunk", "mod_proxy_uwsgi strict status-line parsing")
    @pytest.mark.parametrize("mode,expected_msg", [
        ("status_2000", "malformed status line from uwsgi backend"),
        ("status_200x", "malformed status line from uwsgi backend"),
        ("ctrl_reason", "malformed status line from uwsgi backend"),
        ("bare_cr_reason", "malformed status line from uwsgi backend"),
        ("fold_status", "invalid response headers from uwsgi backend"),
        ("empty_resp", "error reading status line from uwsgi backend"),
        ("oversized_status", "malformed status line from uwsgi backend"),
    ])
    def test_proxy_20_06_malformed_status_line_rejected(self, env, mode, expected_msg):
        req = (
            f"GET /?{mode} HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        raw = _raw_http_request("127.0.0.1", env.http_port, req)
        assert raw.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"), f"got: {raw[:200]!r}"
        assert self._scan_log_msg(env, expected_msg)
        env.httpd_error_log.ignore_recent(
            matches=[rf".*{re.escape(expected_msg)}.*"]
        )

    @skip_not_backported("trunk", "mod_proxy_uwsgi reject empty response header name")
    def test_proxy_20_07_empty_header_name_rejected(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/?empty_hdr_name"))
        assert r.response["status"] == 502
        assert self._scan_log_msg(env, "invalid response headers from uwsgi backend")
        env.httpd_error_log.ignore_recent(
            matches=[r".*invalid response headers from uwsgi backend.*"]
        )

    @not_backported("trunk", "mod_proxy_uwsgi strict RFC 9110 OWS trimming")
    @pytest.mark.parametrize("mode", [
        "vt_ff_hdr_val",
        "lead_cr_hdr_val",
        "trail_cr_hdr_val",
    ])
    def test_proxy_20_08_header_value_control_chars_rejected(self, env, mode):
        r = env.curl_get(env.mkurl("http", "test1", f"/?{mode}"))
        assert r.response["status"] == 502
        assert self._scan_log_msg(env, "invalid response headers from uwsgi backend")
        env.httpd_error_log.ignore_recent(
            matches=[r".*invalid response headers from uwsgi backend.*"]
        )

    @not_backported("trunk", "mod_proxy_uwsgi reset status_line on header parse failure")
    def test_proxy_20_09_stale_status_line_not_leaked(self, env):
        req = (
            f"GET /?stale_502_status HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        raw = _raw_http_request("127.0.0.1", env.http_port, req)
        assert raw.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"), f"got: {raw[:200]!r}"
        assert b"Backend Custom Reason" not in raw
        assert self._scan_log_msg(env, "invalid response headers from uwsgi backend")
        env.httpd_error_log.ignore_recent(
            matches=[r".*invalid response headers from uwsgi backend.*"]
        )

    @not_backported("trunk", "mod_proxy_uwsgi cap response header count and size")
    @pytest.mark.parametrize("mode", [
        "too_many_headers",
        "too_large_header_block",
        "eof_after_status",
        "eof_after_header",
    ])
    def test_proxy_20_10_response_header_limits_and_eof(self, env, mode):
        r = env.curl_get(env.mkurl("http", "test1", f"/?{mode}"))
        assert r.response["status"] == 502
        assert self._scan_log_msg(env, "invalid response headers from uwsgi backend")
        env.httpd_error_log.ignore_recent(
            matches=[r".*invalid response headers from uwsgi backend.*"]
        )

    @not_backported("trunk", "mod_proxy_uwsgi log mid-body backend read error")
    def test_proxy_20_11_mid_body_reset_logged(self, env):
        self._faker.reset_event.clear()
        req = (
            f"GET /?mid_body_reset HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        raw = _raw_http_request(
            "127.0.0.1", env.http_port, req,
            on_data_marker=b"part1",
            on_data_event=self._faker.reset_event,
        )
        assert b"part1" in raw, f"got: {raw[:200]!r}"
        assert self._scan_log_msg(env, "error reading response body from uwsgi backend")
        env.httpd_error_log.ignore_recent(
            matches=[r".*error reading response body from uwsgi backend.*"]
        )
