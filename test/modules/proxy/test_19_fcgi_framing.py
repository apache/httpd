"""
Regression tests for mod_proxy_fcgi FastCGI binary record framing,
FCGI_END_REQUEST validation, bogus record handling, and response header
buffering bounds.
"""
import re
import socket
import struct
import time
from threading import Lock, Thread

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf
from .env import TCPFaker
from .fcgi_faker import _parse_params

FCGI_VERSION_1 = 1
FCGI_BEGIN_REQUEST = 1
FCGI_END_REQUEST = 3
FCGI_PARAMS = 4
FCGI_STDIN = 5
FCGI_STDOUT = 6
FCGI_STDERR = 7
FCGI_KEEP_CONN = 1

# Single child worker so disablereuse=off pooled connections stay in one
# process across consecutive requests.
SINGLE_CHILD_CONFIG = [
    '<IfModule mpm_prefork_module>',
    '    StartServers 1',
    '    MinSpareServers 1',
    '    MaxSpareServers 1',
    '    MaxRequestWorkers 1',
    '</IfModule>',
    '<IfModule !mpm_prefork_module>',
    '<IfModule !mpm_winnt_module>',
    '    StartServers 1',
    '    ServerLimit 1',
    '<IfModule !mpm_motorz_module>',
    '    ThreadsPerChild 25',
    '    MaxRequestWorkers 25',
    '    MinSpareThreads 1',
    '    MaxSpareThreads 25',
    '</IfModule>',
    '</IfModule>',
    '</IfModule>',
]


def _fcgi_record(rtype, req_id, content, version=FCGI_VERSION_1, pad=None):
    if pad is None:
        pad = (8 - len(content) % 8) % 8
    return (struct.pack("!BBHHBx", version, rtype, req_id, len(content), pad)
            + content + b"\x00" * pad)


def _fcgi_end_request(req_id, app_status=0, proto_status=0, pad=None):
    body = struct.pack("!IBxxx", app_status, proto_status)
    return _fcgi_record(FCGI_END_REQUEST, req_id, body, pad=pad)


class _FCGIFramingFaker(TCPFaker):
    """Programmable FastCGI responder supporting both one-shot and keep-alive
    connections (FCGI_KEEP_CONN) and malformed response framing scenarios."""

    def __init__(self, host, port):
        super().__init__(host, port)
        self._lock = Lock()
        self.accepted = 0
        self.requests = 0

    def reset_counts(self):
        with self._lock:
            self.accepted = 0
            self.requests = 0

    def start(self):
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind((self._host, self._port))
        self._thread = Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        self._socket.listen(16)
        self._socket.settimeout(0.5)
        while not self._done:
            try:
                c, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self.accepted += 1
            Thread(target=self._serve_conn, args=(c,), daemon=True).start()

    def _read_request(self, c, buf):
        params_raw = b""
        req_id = 1
        keep_conn = False
        while True:
            while len(buf) >= 8:
                _, rtype, rid, clen, plen = struct.unpack_from("!BBHHBx", buf, 0)
                if len(buf) < 8 + clen + plen:
                    break
                content = buf[8:8 + clen]
                buf = buf[8 + clen + plen:]
                req_id = rid
                if rtype == FCGI_BEGIN_REQUEST and len(content) >= 3:
                    keep_conn = bool(content[2] & FCGI_KEEP_CONN)
                elif rtype == FCGI_PARAMS:
                    params_raw += content
                elif rtype == FCGI_STDIN and clen == 0:
                    return req_id, keep_conn, _parse_params(params_raw), buf
            try:
                data = c.recv(65536)
            except OSError:
                return None, False, None, b""
            if not data:
                return None, False, None, b""
            buf += data

    def _serve_conn(self, c):
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c.settimeout(5.0)
        buf = b""
        try:
            while not self._done:
                req_id, keep_conn, params, buf = self._read_request(c, buf)
                if params is None:
                    break
                with self._lock:
                    self.requests += 1
                uri = params.get("REQUEST_URI", "/")
                close_after = self._respond(c, req_id, uri)
                if close_after or not keep_conn:
                    try:
                        c.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    break
        except OSError:
            pass
        finally:
            c.close()

    def _respond(self, c, req_id, uri):
        """Send response for *uri*. Returns True to close the connection."""
        path = uri.split("?", 1)[0]
        # Strip worker-isolation prefixes when tested via disablereuse=off
        for prefix in ("/reuse-ok", "/reuse-frag", "/reuse-oversize"):
            if path.startswith(prefix + "/"):
                path = path[len(prefix):]
                break

        if path == "/normal":
            out = b"Content-Type: text/plain\r\n\r\nhello-normal"
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id, out, pad=3)
                      + _fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id, app_status=0, proto_status=0, pad=5))
            return False

        if path == "/lf-appstatus":
            out = b"Content-Type: text/plain\n\nhello-lf"
            c.sendall(_fcgi_record(FCGI_STDERR, req_id, b"app stderr note")
                      + _fcgi_record(FCGI_STDOUT, req_id, out)
                      + _fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id, app_status=42, proto_status=0))
            return False

        if path == "/status-304":
            out = b"Status: 304 Not Modified\r\n\r\n"
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id, out)
                      + _fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id))
            return False

        if path == "/bad-version":
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id, b"x", version=2))
            return True

        if path == "/bad-rid":
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id + 1, b"x"))
            return True

        if path == "/frag-end-req":
            # Omit empty FCGI_STDOUT before the split FCGI_END_REQUEST so the
            # client only finishes once dispatch() exits and releases the
            # backend socket back to the pool. Unpatched mod_proxy_fcgi reads
            # only the first 2 bytes of the 8-byte FCGI_END_REQUEST body and
            # leaves the trailing 6 bytes to poison the reused connection.
            out = b"Content-Type: text/plain\r\n\r\nfirst-frag"
            hdr = struct.pack("!BBHHBx", FCGI_VERSION_1, FCGI_END_REQUEST,
                              req_id, 8, 0)
            body = struct.pack("!IBxxx", 0, 0)
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id, out) + hdr + body[:2])
            time.sleep(0.1)
            c.sendall(body[2:])
            return False

        if path == "/end-req-clen-0":
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id,
                                   b"Content-Type: text/plain\r\n\r\n")
                      + _fcgi_record(FCGI_END_REQUEST, req_id, b""))
            return True

        if path == "/end-req-clen-4":
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id,
                                   b"Content-Type: text/plain\r\n\r\n")
                      + _fcgi_record(FCGI_END_REQUEST, req_id, b"\x00\x00\x00\x00"))
            return True

        if path == "/end-req-clen-16384":
            # Oversized FCGI_END_REQUEST (> AP_IOBUFSIZE = 8192)
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id,
                                   b"Content-Type: text/plain\r\n\r\n")
                      + _fcgi_record(FCGI_END_REQUEST, req_id, b"\x00" * 16384, pad=0))
            return False

        if path.startswith("/proto-status-"):
            pstat = int(path.rsplit("-", 1)[1])
            c.sendall(_fcgi_end_request(req_id, app_status=0, proto_status=pstat))
            return True

        if path == "/bogus-type-desync":
            # Embed valid FCGI_STDOUT + FCGI_END_REQUEST past the 8192-byte
            # iobuf boundary inside a bogus record type 99 payload.
            embedded = (_fcgi_record(FCGI_STDOUT, req_id,
                                     b"Content-Type: text/plain\r\n\r\nINJECTED")
                        + _fcgi_record(FCGI_STDOUT, req_id, b"")
                        + _fcgi_end_request(req_id))
            payload = b"A" * 8192 + embedded
            c.sendall(_fcgi_record(99, req_id, payload, pad=0))
            return True

        if path == "/bogus-type-empty":
            c.sendall(_fcgi_record(99, req_id, b"", pad=0)
                      + _fcgi_record(FCGI_STDOUT, req_id,
                                     b"Content-Type: text/plain\r\n\r\nafter-bogus")
                      + _fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id))
            return True

        if path == "/premature-stdout-eof":
            # Unterminated CGI headers followed directly by empty FCGI_STDOUT
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id,
                                   b"Status: 403 Forbidden\r\nX-Internal: secret\r\n")
                      + _fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id))
            return True

        if path == "/missing-hdrs-end-req":
            # Only FCGI_END_REQUEST, no FCGI_STDOUT at all
            c.sendall(_fcgi_end_request(req_id))
            return True

        if path == "/partial-hdrs-end-req":
            # Incomplete headers followed directly by FCGI_END_REQUEST
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id,
                                   b"Content-Type: text/plain\r\n")
                      + _fcgi_end_request(req_id))
            return True

        if path == "/mixed-crlf-lf":
            out = b"Content-Type: text/plain\r\n\nMixedBody1"
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id, out)
                      + _fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id))
            return False

        if path == "/mixed-lf-crlf":
            out = b"Content-Type: text/plain\n\r\nMixedBody2"
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id, out)
                      + _fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id))
            return False

        if path == "/huge-single-line":
            # Single header line > MAX_STRING_LEN (8192) with no newline,
            # followed by empty FCGI_STDOUT.
            chunk = b"X-Long: " + b"A" * 4088
            for _ in range(4):
                c.sendall(_fcgi_record(FCGI_STDOUT, req_id, chunk))
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id))
            return True

        if path == "/huge-header-block":
            # Many short valid headers totaling > 256 KiB before blank line
            line = b"X-Pad: " + b"B" * 1000 + b"\r\n"
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id,
                                   b"Content-Type: text/plain\r\n"))
            for _ in range(280):
                c.sendall(_fcgi_record(FCGI_STDOUT, req_id, line))
            c.sendall(_fcgi_record(FCGI_STDOUT, req_id, b"\r\nOK")
                      + _fcgi_record(FCGI_STDOUT, req_id, b"")
                      + _fcgi_end_request(req_id))
            return True

        out = b"Content-Type: text/plain\r\n\r\nunknown-path"
        c.sendall(_fcgi_record(FCGI_STDOUT, req_id, out)
                  + _fcgi_record(FCGI_STDOUT, req_id, b"")
                  + _fcgi_end_request(req_id))
        return True


class TestProxyFCGIFraming:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_fcgi"),
                    "mod_proxy_fcgi not available",
                    dep="mod_proxy_fcgi",
                    detected=f"no mod_proxy_fcgi.so in {env.libexec_dir}")
        faker = _FCGIFramingFaker("127.0.0.1", env.http_port2)
        faker.start()
        conf = HttpdConf(env)
        conf.add(SINGLE_CHILD_CONFIG)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            f"ProxyPass /reuse-ok/ fcgi://127.0.0.1:{env.http_port2}/reuse-ok/ disablereuse=off",
            f"ProxyPass /reuse-frag/ fcgi://127.0.0.1:{env.http_port2}/reuse-frag/ disablereuse=off",
            f"ProxyPass /reuse-oversize/ fcgi://127.0.0.1:{env.http_port2}/reuse-oversize/ disablereuse=off",
            f"ProxyPass / fcgi://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker
        faker.stop()

    def _scan_logno(self, env, logno):
        try:
            return env.httpd_error_log.scan_recent(
                re.compile(rf".*{logno}:.*"), timeout=2)
        except TimeoutError:
            return False

    def _scan_log_msg(self, env, msg):
        try:
            return env.httpd_error_log.scan_recent(
                re.compile(rf".*{re.escape(msg)}.*"), timeout=2)
        except TimeoutError:
            return False

    # --- Unmarked baseline tests (must pass on unpatched 2.4.x and trunk) ---

    def test_proxy_19_01_normal_response(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/normal"))
        assert r.response["status"] == 200
        assert r.response["header"]["content-type"] == "text/plain"
        assert r.response["body"] == b"hello-normal"

    def test_proxy_19_02_lf_headers_and_nonzero_appstatus(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/lf-appstatus"))
        assert r.response["status"] == 200
        assert r.response["body"] == b"hello-lf"
        env.httpd_error_log.ignore_recent(lognos=["AH01071"])

    def test_proxy_19_03_reusable_connection_normal(self, env, _class_scope):
        _class_scope.reset_counts()
        r1 = env.curl_get(env.mkurl("http", "test1", "/reuse-ok/normal"))
        r2 = env.curl_get(env.mkurl("http", "test1", "/reuse-ok/normal"))
        assert r1.response["status"] == 200
        assert r1.response["body"] == b"hello-normal"
        assert r2.response["status"] == 200
        assert r2.response["body"] == b"hello-normal"
        assert _class_scope.accepted == 1
        assert _class_scope.requests == 2

    def test_proxy_19_04_bogus_version_and_rid(self, env):
        r1 = env.curl_get(env.mkurl("http", "test1", "/bad-version"))
        assert r1.response["status"] == 503
        assert self._scan_logno(env, "AH01068")

        r2 = env.curl_get(env.mkurl("http", "test1", "/bad-rid"))
        assert r2.response["status"] == 503
        assert self._scan_logno(env, "AH01069")

        env.httpd_error_log.ignore_recent(
            lognos=["AH01068", "AH01069", "AH01075"])

    def test_proxy_19_05_status_304_no_body(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/status-304"))
        assert r.response["status"] == 304
        assert r.response["body"] == b""

    # --- Hardening regression tests (fail on unpatched trunk / 2.4.x) ---

    @skip_not_backported("trunk", "mod_proxy_fcgi full read of fragmented FCGI_END_REQUEST")
    def test_proxy_19_06_end_request_fragmented_reuse(self, env, _class_scope):
        _class_scope.reset_counts()
        r1 = env.curl_get(env.mkurl("http", "test1", "/reuse-frag/frag-end-req"))
        assert r1.response["status"] == 200
        assert r1.response["body"] == b"first-frag"

        r2 = env.curl_get(env.mkurl("http", "test1", "/reuse-frag/normal"))
        assert r2.response["status"] == 200
        assert r2.response["body"] == b"hello-normal"
        assert _class_scope.accepted == 1
        assert _class_scope.requests == 2

    @pytest.mark.parametrize("path", [
        pytest.param("/end-req-clen-0",
                     marks=not_backported("trunk", "mod_proxy_fcgi FCGI_END_REQUEST length check")),
        pytest.param("/end-req-clen-4",
                     marks=not_backported("trunk", "mod_proxy_fcgi FCGI_END_REQUEST length check")),
        pytest.param("/reuse-oversize/end-req-clen-16384",
                     marks=not_backported("trunk", "mod_proxy_fcgi oversized FCGI_END_REQUEST length check")),
    ])
    def test_proxy_19_07_end_request_bad_length(self, env, path):
        r = env.curl_get(env.mkurl("http", "test1", path))
        assert r.response["status"] == 503
        assert self._scan_log_msg(env, "Got bogus end request content length")
        env.httpd_error_log.ignore_recent(
            lognos=["AH01075"],
            matches=[r".*Got bogus end request content length.*"],
        )

        # Subsequent request on the reusable worker must still succeed cleanly
        if path.startswith("/reuse-oversize/"):
            r2 = env.curl_get(env.mkurl("http", "test1", "/reuse-oversize/normal"))
            assert r2.response["status"] == 200
            assert r2.response["body"] == b"hello-normal"

    @not_backported("trunk", "mod_proxy_fcgi FCGI_END_REQUEST protocolStatus check")
    @pytest.mark.parametrize("pstat", [1, 2, 3])
    def test_proxy_19_08_end_request_protocol_status(self, env, pstat):
        r = env.curl_get(env.mkurl("http", "test1", f"/proto-status-{pstat}"))
        assert r.response["status"] == 503
        assert self._scan_log_msg(env, "FastCGI backend returned non-zero protocol status")
        env.httpd_error_log.ignore_recent(
            lognos=["AH01075"],
            matches=[r".*FastCGI backend returned non-zero protocol status.*"],
        )

    @skip_not_backported("trunk", "mod_proxy_fcgi reject bogus record types without desync")
    @pytest.mark.parametrize("path", [
        "/bogus-type-desync",
        "/bogus-type-empty",
    ])
    def test_proxy_19_09_bogus_record_type_rejected(self, env, path):
        r = env.curl_get(env.mkurl("http", "test1", path))
        assert r.response["status"] == 503
        assert b"INJECTED" not in r.response["body"]
        assert b"after-bogus" not in r.response["body"]
        assert self._scan_logno(env, "AH01072")
        env.httpd_error_log.ignore_recent(lognos=["AH01072", "AH01075"])

    @not_backported("trunk", "mod_proxy_fcgi reject empty FCGI_STDOUT before end of headers")
    def test_proxy_19_10_premature_headers_stdout_eof(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/premature-stdout-eof"))
        assert r.response["status"] == 503
        assert b"X-Internal" not in r.response["body"]
        assert self._scan_log_msg(env, "Premature end of script headers on FastCGI stdout")
        env.httpd_error_log.ignore_recent(
            lognos=["AH01075"],
            matches=[r".*Premature end of script headers on FastCGI stdout.*"],
        )

    @not_backported("trunk", "mod_proxy_fcgi reject FCGI_END_REQUEST before end of headers")
    @pytest.mark.parametrize("path", [
        "/missing-hdrs-end-req",
        "/partial-hdrs-end-req",
    ])
    def test_proxy_19_11_missing_headers_end_request(self, env, path):
        r = env.curl_get(env.mkurl("http", "test1", path))
        assert r.response["status"] == 503
        assert self._scan_log_msg(env, "FastCGI request ended before end of script headers")
        env.httpd_error_log.ignore_recent(
            lognos=["AH01075"],
            matches=[r".*FastCGI request ended before end of script headers.*"],
        )

    @not_backported("trunk", "mod_proxy_fcgi mixed CRLF/LF blank-line header terminator")
    @pytest.mark.parametrize("path,expected", [
        ("/mixed-crlf-lf", b"MixedBody1"),
        ("/mixed-lf-crlf", b"MixedBody2"),
    ])
    def test_proxy_19_12_mixed_header_terminators(self, env, path, expected):
        r = env.curl_get(env.mkurl("http", "test1", path))
        assert r.response["status"] == 200
        assert r.response["header"]["content-type"] == "text/plain"
        assert r.response["body"] == expected

    @not_backported("trunk", "mod_proxy_fcgi cap buffered response headers")
    @pytest.mark.parametrize("path", [
        "/huge-single-line",
        "/huge-header-block",
    ])
    def test_proxy_19_13_header_size_limit(self, env, path):
        r = env.curl_get(env.mkurl("http", "test1", path))
        assert r.response is not None
        assert r.response["status"] == 503
        assert self._scan_log_msg(env, "FastCGI response headers exceed maximum size")
        env.httpd_error_log.ignore_recent(
            lognos=["AH01075"],
            matches=[r".*FastCGI response headers exceed maximum size.*"],
        )
