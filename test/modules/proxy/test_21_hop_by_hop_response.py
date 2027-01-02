"""RFC 9110 sections 7.6.1 and 11.7 hop-by-hop response headers across proxy
scheme modules (HTTP, AJP, uWSGI, SCGI, FastCGI):

- Standard hop-by-hop / proxy-only headers (Connection, Proxy-Connection,
  Keep-Alive, Proxy-Authenticate, Proxy-Authentication-Info,
  Proxy-Authorization, TE, Trailer, Upgrade) and every header field named in
  Connection are stripped before forwarding to clients, while end-to-end
  headers and pre-existing server headers are preserved.
- A malformed Connection header (illegal whitespace inside a token) fails the
  response with 502 Bad Gateway without leaking backend headers.
- Listing Transfer-Encoding in Connection cannot bypass CGI-like framing
  validation, and listing Content-Length in Connection on HTTP/1.1 keep-alive
  does not stall body framing.
"""
import struct
from types import SimpleNamespace

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf
from .backend_fakers import (AjpBackend, Backend, FcgiAnswer, FcgiBackend,
                             HttpBackend, MODE_ANSWER, RawClient, _ajp_string,
                             http_request, script_output)

NOT_BACKPORTED = not_backported("gh-1437",
                                "mod_proxy hop-by-hop response stripping")
SKIP_NOT_BACKPORTED = skip_not_backported(
    "gh-1437", "mod_proxy hop-by-hop response stripping")


_HOP_HEADERS = [
    ("Content-Type", "text/plain"),
    ("X-End-To-End", "preserved"),
    ("Connection", "X-Hop-One, X-Hop-Two, X-Server-Early"),
    ("Connection", "ETag"),
    ("X-Hop-One", "secret-1"),
    ("X-Hop-Two", "secret-2"),
    ("ETag", '"hop-etag"'),
    ("Proxy-Connection", "keep-alive"),
    ("Keep-Alive", "timeout=5, max=100"),
    ("Proxy-Authenticate", 'Basic realm="backend"'),
    ("Proxy-Authentication-Info", 'nextnonce="abc"'),
    ("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
    ("TE", "trailers"),
    ("Trailer", "X-Checksum"),
    ("Upgrade", "h2c"),
]

_BAD_CONN_HEADERS = [
    ("Content-Type", "text/plain"),
    ("X-End-To-End", "must-not-leak"),
    ("Connection", "bad token"),
]

_CONN_TE_HEADERS = [
    ("Content-Type", "text/plain"),
    ("Connection", "Transfer-Encoding"),
    ("Transfer-Encoding", "bogus"),
]

_CONN_CL_HEADERS = [
    ("Content-Type", "text/plain"),
    ("X-End-To-End", "cl-ok"),
    ("Connection", "Content-Length"),
]

_CONN_CLOSE_HEADERS = [
    ("Content-Type", "text/plain"),
    ("X-End-To-End", "closing"),
    ("Connection", "close, X-Hop-Close"),
    ("X-Hop-Close", "secret-close"),
]

_COND_304_HEADERS = [
    ("Content-Type", "text/plain"),
    ("ETag", '"cond-etag"'),
    ("Connection", "X-Hop-304"),
    ("X-Hop-304", "secret-304"),
    ("Keep-Alive", "timeout=5"),
    ("Upgrade", "h2c"),
]

_COND_304_BAD_HEADERS = [
    ("Content-Type", "text/plain"),
    ("ETag", '"cond-etag"'),
    ("Connection", "bad token"),
]

_FORBIDDEN = (
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    "x-hop-one",
    "x-hop-two",
    "etag",
)


class _ScgiBackend(Backend):
    """Minimal SCGI backend serving a fixed CGI-style response."""

    def __init__(self, host, headers, body=b"ok"):
        super().__init__(host)
        self._response = script_output(None, headers, body)

    def _make_response(self, data):
        self.requests += 1
        return self._response


class _DynamicHttpBackend(HttpBackend):
    """HTTP/uWSGI backend selecting response headers by request path."""

    def __init__(self, host):
        super().__init__(host, 200, "OK", _HOP_HEADERS, b"ok")

    def _make_response(self, data):
        self.requests += 1
        if b"/bad" in data:
            headers = _BAD_CONN_HEADERS
        elif b"/connte" in data:
            headers = _CONN_TE_HEADERS
        elif b"/conncl" in data:
            headers = _CONN_CL_HEADERS
        else:
            headers = _HOP_HEADERS
        head = "HTTP/1.1 200 OK\r\n"
        head += "".join(f"{n}: {v}\r\n" for n, v in headers)
        head += f"Content-Length: {len(self.body)}\r\n"
        return (head + "\r\n").encode() + self.body


class _KeepAliveConnClBackend(Backend):
    """Keep-alive HTTP/1.1 backend that sends Connection: Content-Length and
    keeps the TCP socket open after the body (would stall if framing were lost).
    """
    threaded = True

    def _handle_connection(self, c, read_buffer):
        c.settimeout(5)
        try:
            data = c.recv(4096)
            if not data:
                return
            self.requests += 1
            body = b"hello"
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Connection: Content-Length\r\n"
                b"Content-Length: 5\r\n"
                b"\r\n"
                + body
            )
            c.sendall(resp)
            # Keep the socket open until the proxy closes it
            c.recv(4096)
        except OSError:
            pass


class _DynamicAjpBackend(AjpBackend):
    """Thread-safe AJP13 backend selecting response headers per request."""

    def __init__(self, host):
        super().__init__(host, 200, "OK", (), b"ok", end=True)

    def _make_response(self, data):
        self.requests += 1
        if b"/bad" in data:
            headers = _BAD_CONN_HEADERS
        elif b"/connte" in data:
            headers = _CONN_TE_HEADERS
        elif b"/connclose" in data:
            headers = _CONN_CLOSE_HEADERS
        else:
            headers = _HOP_HEADERS
        out = self._packet(b"\x04" + struct.pack("!H", self.status)
                           + _ajp_string(self.reason.encode())
                           + struct.pack("!H", len(headers))
                           + b"".join(_ajp_string(n.encode())
                                      + _ajp_string(v.encode())
                                      for n, v in headers))
        if self.body:
            out += self._packet(b"\x03" + struct.pack("!H", len(self.body))
                                + self.body + b"\0")
        out += self._packet(b"\x05\x01")
        return out


def _fcgi_answer(uri):
    if uri.endswith("/bad"):
        return FcgiAnswer(script_output(None, _BAD_CONN_HEADERS, b"ok"),
                          MODE_ANSWER)
    if uri.endswith("/connte"):
        return FcgiAnswer(script_output(None, _CONN_TE_HEADERS, b"ok"),
                          MODE_ANSWER)
    if uri.endswith("/cond304"):
        return FcgiAnswer(script_output(None, _COND_304_HEADERS, b"ok"),
                          MODE_ANSWER)
    if uri.endswith("/cond304bad"):
        return FcgiAnswer(script_output(None, _COND_304_BAD_HEADERS, b"ok"),
                          MODE_ANSWER)
    if uri.endswith("/connclose"):
        return FcgiAnswer(script_output(None, _CONN_CLOSE_HEADERS, b"ok"),
                          MODE_ANSWER)
    return FcgiAnswer(script_output(None, _HOP_HEADERS, b"ok"), MODE_ANSWER)


@pytest.fixture(scope="module")
def hop_backends(env):
    b = SimpleNamespace()
    fakers = []
    try:
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)

        b.http = _DynamicHttpBackend("127.0.0.1")
        b.http_ka_cl = _KeepAliveConnClBackend("127.0.0.1")
        fakers += [b.http, b.http_ka_cl]
        conf.add([
            f"ProxyPass /http/ http://127.0.0.1:{b.http.port}/",
            f"ProxyPass /http-ka-cl/ http://127.0.0.1:{b.http_ka_cl.port}/",
        ])

        if env.has_shared_module("proxy_ajp"):
            b.ajp = _DynamicAjpBackend("127.0.0.1")
            fakers.append(b.ajp)
            conf.add([f"ProxyPass /ajp/ ajp://127.0.0.1:{b.ajp.port}/"])

        if env.has_shared_module("proxy_uwsgi"):
            b.uwsgi = _DynamicHttpBackend("127.0.0.1")
            fakers.append(b.uwsgi)
            conf.add([f"ProxyPass /uwsgi/ uwsgi://127.0.0.1:{b.uwsgi.port}/"])

        if env.has_shared_module("proxy_scgi"):
            b.scgi_hop = _ScgiBackend("127.0.0.1", _HOP_HEADERS, b"ok")
            b.scgi_bad = _ScgiBackend("127.0.0.1", _BAD_CONN_HEADERS, b"ok")
            b.scgi_connte = _ScgiBackend("127.0.0.1", _CONN_TE_HEADERS, b"ok")
            b.scgi_c304 = _ScgiBackend("127.0.0.1", _COND_304_HEADERS, b"ok")
            b.scgi_c304bad = _ScgiBackend("127.0.0.1", _COND_304_BAD_HEADERS,
                                          b"ok")
            b.scgi_close = _ScgiBackend("127.0.0.1", _CONN_CLOSE_HEADERS, b"ok")
            fakers += [b.scgi_hop, b.scgi_bad, b.scgi_connte,
                       b.scgi_c304, b.scgi_c304bad, b.scgi_close]
            conf.add([
                f"ProxyPass /scgi/hop scgi://127.0.0.1:{b.scgi_hop.port}/",
                f"ProxyPass /scgi/bad scgi://127.0.0.1:{b.scgi_bad.port}/",
                f"ProxyPass /scgi/connte scgi://127.0.0.1:{b.scgi_connte.port}/",
                f"ProxyPass /scgi/cond304 scgi://127.0.0.1:{b.scgi_c304.port}/",
                f"ProxyPass /scgi/cond304bad scgi://127.0.0.1:{b.scgi_c304bad.port}/",
                f"ProxyPass /scgi/connclose scgi://127.0.0.1:{b.scgi_close.port}/",
            ])

        if env.has_shared_module("proxy_fcgi"):
            b.fcgi = FcgiBackend("127.0.0.1", _fcgi_answer)
            fakers.append(b.fcgi)
            conf.add([f"ProxyPass /fcgi/ fcgi://127.0.0.1:{b.fcgi.port}/"])

        conf.end_vhost()
        conf.install()
        for f in fakers:
            f.start()
        assert env.apache_restart() == 0
        yield b
    finally:
        for f in fakers:
            f.stop()


class TestProxyHopByHopResponse:

    @NOT_BACKPORTED
    @pytest.mark.parametrize("scheme,mod", [
        ("http", None),
        ("ajp", "proxy_ajp"),
        ("uwsgi", "proxy_uwsgi"),
        ("scgi", "proxy_scgi"),
        ("fcgi", "proxy_fcgi"),
    ])
    def test_proxy_21_01_hop_by_hop_stripped(self, env, hop_backends,
                                             scheme, mod):
        if mod:
            env.require(env.has_shared_module(mod),
                        f"mod_{mod} not available", dep=f"mod_{mod}")
        resp = http_request(env.http_port, f"test1.{env.http_tld}",
                            f"/{scheme}/hop")
        assert resp.status == 200
        assert resp.body == b"ok"
        assert resp.headers.get("x-end-to-end") == ["preserved"]
        for hdr in _FORBIDDEN:
            assert hdr not in resp.headers, (
                f"{scheme}: hop-by-hop header {hdr!r} leaked: {resp.headers}"
            )
        for val in resp.headers.get("connection", []):
            low = val.lower()
            assert "x-hop-one" not in low and "x-hop-two" not in low
            assert "etag" not in low

    @pytest.mark.parametrize("scheme,mod", [
        ("http", None),
        pytest.param("ajp", "proxy_ajp", marks=NOT_BACKPORTED),
        pytest.param("uwsgi", "proxy_uwsgi", marks=NOT_BACKPORTED),
        pytest.param("scgi", "proxy_scgi", marks=NOT_BACKPORTED),
        pytest.param("fcgi", "proxy_fcgi", marks=NOT_BACKPORTED),
    ])
    def test_proxy_21_02_malformed_connection_502(self, env, hop_backends,
                                                  scheme, mod):
        if mod:
            env.require(env.has_shared_module(mod),
                        f"mod_{mod} not available", dep=f"mod_{mod}")
        resp = http_request(env.http_port, f"test1.{env.http_tld}",
                            f"/{scheme}/bad")
        assert resp.status == 502, f"{scheme}: got {resp.status}"
        assert "x-end-to-end" not in resp.headers, (
            f"{scheme}: leaked backend header on 502: {resp.headers}"
        )
        env.httpd_error_log.ignore_recent(
            lognos=["AH02806", "AH01114", "AH00898", "AH00893"],
            matches=[r".*Error parsing Connection header.*",
                     r".*Malformed connection header.*"],
        )

    @NOT_BACKPORTED
    @pytest.mark.parametrize("scheme,mod", [
        ("ajp", "proxy_ajp"),
        ("uwsgi", "proxy_uwsgi"),
        ("scgi", "proxy_scgi"),
        ("fcgi", "proxy_fcgi"),
    ])
    def test_proxy_21_03_connection_cannot_hide_bad_te(self, env, hop_backends,
                                                       scheme, mod):
        """Listing Transfer-Encoding in Connection must not bypass
        ap_cgilike_setup_content_length() validation."""
        env.require(env.has_shared_module(mod),
                    f"mod_{mod} not available", dep=f"mod_{mod}")
        resp = http_request(env.http_port, f"test1.{env.http_tld}",
                            f"/{scheme}/connte")
        assert resp.status == 502, f"{scheme}: got {resp.status}"
        env.httpd_error_log.ignore_recent(
            lognos=["AH10748", "AH00898", "AH00893"],
            matches=[r".*cannot decode the response's Transfer-Encoding.*"],
        )

    @NOT_BACKPORTED
    @pytest.mark.parametrize("scheme,mod", [
        ("fcgi", "proxy_fcgi"),
        ("scgi", "proxy_scgi"),
    ])
    def test_proxy_21_04_conditional_304_hop_by_hop_stripped(self, env,
                                                             hop_backends,
                                                             scheme, mod):
        """Conditional 304 from ap_meets_conditions() strips hop-by-hop headers."""
        env.require(env.has_shared_module(mod),
                    f"mod_{mod} not available", dep=f"mod_{mod}")
        resp = http_request(env.http_port, f"test1.{env.http_tld}",
                            f"/{scheme}/cond304",
                            headers={"If-None-Match": '"cond-etag"'})
        assert resp.status == 304
        assert resp.headers.get("etag") == ['"cond-etag"']
        for hdr in ("x-hop-304", "keep-alive", "upgrade"):
            assert hdr not in resp.headers, (
                f"{scheme} 304: hop-by-hop header {hdr!r} leaked: {resp.headers}"
            )

    @NOT_BACKPORTED
    @pytest.mark.parametrize("scheme,mod", [
        ("fcgi", "proxy_fcgi"),
        ("scgi", "proxy_scgi"),
    ])
    def test_proxy_21_05_conditional_304_malformed_connection_502(self, env,
                                                                  hop_backends,
                                                                  scheme, mod):
        """Malformed Connection on conditional 304 returns 502 cleanly."""
        env.require(env.has_shared_module(mod),
                    f"mod_{mod} not available", dep=f"mod_{mod}")
        resp = http_request(env.http_port, f"test1.{env.http_tld}",
                            f"/{scheme}/cond304bad",
                            headers={"If-None-Match": '"cond-etag"'})
        assert resp.status == 502, f"{scheme} 304 bad: got {resp.status}"
        env.httpd_error_log.ignore_recent(
            lognos=["AH02806", "AH00898"],
            matches=[r".*Error parsing Connection header.*"],
        )

    @SKIP_NOT_BACKPORTED
    def test_proxy_21_06_http_connection_content_length_no_stall(self, env,
                                                                 hop_backends):
        """Connection: Content-Length on an HTTP/1.1 keep-alive origin must not
        drop backend body framing and stall until timeout."""
        client = RawClient(env.http_port, f"test1.{env.http_tld}", timeout=3)
        try:
            resp = client.request("/http-ka-cl/test",
                                  headers={"Connection": "close"})
        finally:
            client.close()
        assert resp.status == 200
        assert resp.body == b"hello"

    @NOT_BACKPORTED
    @pytest.mark.parametrize("scheme,mod", [
        ("fcgi", "proxy_fcgi"),
        ("scgi", "proxy_scgi"),
        ("ajp", "proxy_ajp"),
    ])
    def test_proxy_21_07_backend_connection_close_closes_client(
            self, env, hop_backends, scheme, mod):
        """A FastCGI, SCGI, or AJP backend sending Connection: close still
        closes the client HTTP/1.1 connection while stripping hop-by-hop
        headers and emitting a single Connection: close from httpd."""
        env.require(env.has_shared_module(mod),
                    f"mod_{mod} not available", dep=f"mod_{mod}")
        client = RawClient(env.http_port, f"test1.{env.http_tld}", timeout=3)
        try:
            resp = client.request(f"/{scheme}/connclose")
            assert resp.status == 200
            assert resp.body == b"ok"
            assert resp.headers.get("x-end-to-end") == ["closing"]
            assert "x-hop-close" not in resp.headers
            assert resp.headers.get("connection") == ["close"]
            has_cl = "content-length" in resp.headers
            has_chunked = any("chunked" in v.lower()
                              for v in resp.headers.get("transfer-encoding", []))
            assert has_cl or has_chunked, (
                f"{scheme}: response body not explicitly delimited: {resp.headers}"
            )
            assert client.eof or not client._fill(), (
                f"{scheme}: client connection remained open after Connection: close"
            )
        finally:
            client.close()
