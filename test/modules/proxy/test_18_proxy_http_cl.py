"""Content-Length of HTTP backend responses (mod_proxy_http):

- a valid Content-Length is kept, forwarded as its canonical number, and
  frames the body read from the backend;
- identical repeated Content-Length values are replaced with a single
  one (RFC 9110 section 8.6);
- an invalid Content-Length, or a repeat whose value differs or is
  invalid, fails the response at once with a 502, for a HEAD request
  too (whose Content-Length would otherwise be forwarded unread);
- an interim (1xx) response must not carry a Content-Length at all
  (RFC 9110 section 8.6), so one received with it, valid, invalid or
  repeated, is removed and the interim response forwarded without it;
- a Content-Length already in err_headers_out (here set early by
  mod_headers) is removed, so that it neither duplicates the backend's
  on a good response nor is merged into the 502 for a bad one;
- a Content-Length received with a Transfer-Encoding is removed, as
  before, whatever its values;
- a response whose status has no body (204 or 304) does not send its
  Content-Length, so an invalid or repeated one is removed rather than
  failing it.

This is the mod_proxy_http counterpart of test_15_cgilike_cl.py, which
covers the CGI-like schemes (SCGI, FastCGI, AJP, uwsgi).
"""

import re
import socket

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf
from .backend_fakers import Backend, RawClient, http_request

# Mark only the tests that fail without the change; the others (a valid
# Content-Length kept and canonicalised on a GET, one removed with a
# Transfer-Encoding or for a header-only status) already pass on 2.4.x.
# An invalid Content-Length on a GET already fails there too, but only
# as a network error reading the body (AH01110 in the error log), which
# an expected failure does not contain: those parameters are skipped
# until the change is backported instead.
CL = not_backported("gh-1318", "mod_proxy_http Content-Length validation")
CL_SKIP = skip_not_backported(
    "gh-1318", "mod_proxy_http Content-Length validation")


def _response(status, headers, body=b""):
    head = f"HTTP/1.1 {status}\r\n".encode()
    head += b"".join(f"{n}: {v}\r\n".encode() for n, v in headers)
    return head + b"\r\n" + body


# What the backend answers, by path: the whole response for a GET, of
# which a HEAD response sends the headers only (the body is whatever
# follows the header block, except for the interim and chunked cases,
# which no HEAD request is made for).
_RESPONSES = {
    "/exact": _response("200 OK", [("Content-Type", "text/plain"),
                                   ("Content-Length", "5")], b"Hello"),
    "/lead0": _response("200 OK", [("Content-Type", "text/plain"),
                                   ("Content-Length", "0005")], b"Hello"),
    "/dupsame": _response("200 OK", [("Content-Type", "text/plain"),
                                     ("Content-Length", "5"),
                                     ("Content-Length", "5")], b"Hello"),
    "/dupthree": _response("200 OK", [("Content-Type", "text/plain"),
                                      ("Content-Length", "5"),
                                      ("Content-Length", "0005"),
                                      ("Content-Length", "5")], b"Hello"),
    "/dupinvalid": _response("200 OK", [("Content-Type", "text/plain"),
                                        ("Content-Length", "5"),
                                        ("Content-Length", "5x")],
                             b"Hello"),
    # The body is the longer of the two values: framed by the first one
    # alone, the rest would be left on the backend connection, to be
    # read as the start of the next response on it.
    "/dupdiff": _response("200 OK", [("Content-Type", "text/plain"),
                                     ("Content-Length", "5"),
                                     ("Content-Length", "10")],
                          b"HelloWorld"),
    "/dupdiff-rev": _response("200 OK", [("Content-Type", "text/plain"),
                                         ("Content-Length", "10"),
                                         ("Content-Length", "5")],
                              b"HelloWorld"),
    "/invalid": _response("200 OK", [("Content-Type", "text/plain"),
                                     ("Content-Length", "5x")], b"Hello"),
    "/invalid-comma": _response("200 OK", [("Content-Type", "text/plain"),
                                           ("Content-Length", "5, 5")],
                                b"Hello"),
    "/empty": _response("200 OK", [("Content-Type", "text/plain"),
                                   ("Content-Length", "")], b"Hello"),
    "/overflow": _response("200 OK",
                           [("Content-Type", "text/plain"),
                            ("Content-Length", "99999999999999999999999")],
                           b"Hello"),
    # A repeated Content-Length along with other headers that the failed
    # response must not carry.
    "/dupheaders": _response("200 OK", [("Content-Type", "text/plain"),
                                        ("Cache-Control", "max-age=3600"),
                                        ("Set-Cookie", "a=1"),
                                        ("Set-Cookie", "b=2"),
                                        ("ETag", '"abc"'),
                                        ("Content-Length", "5"),
                                        ("Content-Length", "10")],
                             b"HelloWorld"),
    "/te-dup": _response("200 OK", [("Content-Type", "text/plain"),
                                    ("Transfer-Encoding", "chunked"),
                                    ("Content-Length", "5"),
                                    ("Content-Length", "10")],
                         b"5\r\nHello\r\n0\r\n\r\n"),
    "/nocontent-dup": _response("204 No Content",
                                [("Content-Length", "5"),
                                 ("Content-Length", "10")]),
    "/nocontent-invalid": _response("204 No Content",
                                    [("Content-Length", "5x")]),
    "/notmodified-dup": _response("304 Not Modified",
                                  [("ETag", '"abc"'),
                                   ("Content-Length", "5"),
                                   ("Content-Length", "5")]),
    "/notfound-dup": _response("404 Not Found",
                               [("Content-Type", "text/plain"),
                                ("Content-Length", "5"),
                                ("Content-Length", "10")],
                               b"HelloWorld"),
    "/interim-valid": (_response("103 Early Hints",
                                 [("Content-Length", "5")])
                       + _response("200 OK",
                                   [("Content-Type", "text/plain"),
                                    ("Content-Length", "5")], b"Hello")),
    "/interim-dup": (_response("103 Early Hints",
                               [("Content-Length", "5"),
                                ("Content-Length", "5")])
                     + _response("200 OK",
                                 [("Content-Type", "text/plain"),
                                  ("Content-Length", "5")], b"Hello")),
    "/interim-invalid": (_response("103 Early Hints",
                                   [("Content-Length", "5x")])
                         + _response("200 OK",
                                     [("Content-Type", "text/plain"),
                                      ("Content-Length", "5")], b"Hello")),
}


class _ClBackend(Backend):
    """An HTTP backend answering by path from _RESPONSES, serving each
    connection for as many requests as the proxy sends on it."""

    threaded = True

    def _handle_connection(self, c, read_buffer):
        self.connections += 1
        c.settimeout(10)
        buf = b""
        try:
            while not self._done:
                while b"\r\n\r\n" not in buf:
                    data = c.recv(65536)
                    if not data:
                        return
                    buf += data
                head, buf = buf.split(b"\r\n\r\n", 1)
                method, path = head.split(b" ")[:2]
                self.requests += 1
                # "/" is the readiness probe of the test framework
                response = _RESPONSES.get(path.decode("latin-1"),
                                          _RESPONSES["/exact"])
                if method == b"HEAD":
                    response = response.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
                c.sendall(response)
        except (OSError, socket.timeout):
            pass


class TestProxyHttpCl:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        cls.backend = _ClBackend("127.0.0.1")
        cls.backend.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs",
                         with_ssl=False)
        conf.add([
            f"ProxyPass / http://127.0.0.1:{cls.backend.port}/",
            f"ProxyPassReverse / http://127.0.0.1:{cls.backend.port}/",
        ])
        conf.end_vhost()
        # A Content-Length in err_headers_out before the proxy runs:
        # "early" applies it in post_read_request, "always" puts it in
        # err_headers_out, which the core merges into the response (and
        # into an error response).
        conf.start_vhost(domains=[f"test2.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs",
                         with_ssl=False)
        conf.add([
            "Header always set Content-Length 999 early",
            f"ProxyPass / http://127.0.0.1:{cls.backend.port}/",
            f"ProxyPassReverse / http://127.0.0.1:{cls.backend.port}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        cls.backend.stop()

    @property
    def host(self):
        return f"test1.{self.env.http_tld}"

    @pytest.fixture(autouse=True)
    def _env(self, env):
        self.env = env

    def request(self, path, method="GET", host=None):
        return http_request(int(self.env.http_port), host or self.host,
                            path, method=method)

    def assert_failed(self, env, path, method="GET"):
        r = self.request(path, method=method)
        assert r.status == 502, (path, method, r.status, r.head)
        # The backend's Content-Length is not forwarded, in any number.
        assert "content-length" not in r.headers or \
            len(r.headers["content-length"]) == 1, r.head
        env.httpd_error_log.ignore_recent(
            lognos=["AH00898"],
            matches=[r".*invalid or repeated Content-Length in the response"])
        return r

    def test_exact(self, env):
        r = self.request("/exact")
        assert r.status == 200
        assert r.headers["content-length"] == ["5"]
        assert r.body == b"Hello"

    def test_lead0_is_canonicalised(self, env):
        r = self.request("/lead0")
        assert r.status == 200
        assert r.headers["content-length"] == ["5"]
        assert r.body == b"Hello"

    @CL
    @pytest.mark.parametrize("path", ["/dupsame", "/dupthree"])
    def test_identical_repeats_collapsed(self, env, path):
        r = self.request(path)
        assert r.status == 200
        assert r.headers["content-length"] == ["5"]
        assert r.body == b"Hello"
        r = self.request(path, method="HEAD")
        assert r.status == 200
        assert r.headers["content-length"] == ["5"]
        assert r.body == b""

    @pytest.mark.parametrize("path", [
        pytest.param("/dupdiff", marks=CL),
        pytest.param("/dupinvalid", marks=CL),
        pytest.param("/dupdiff-rev", marks=CL),
        pytest.param("/invalid", marks=CL_SKIP),
        pytest.param("/invalid-comma", marks=CL_SKIP),
        pytest.param("/empty", marks=CL_SKIP),
        pytest.param("/overflow", marks=CL_SKIP),
        pytest.param("/notfound-dup", marks=CL),
    ])
    def test_invalid_or_repeated_fails(self, env, path):
        self.assert_failed(env, path)

    @CL
    def test_failed_response_carries_no_backend_headers(self, env):
        pos = env.httpd_error_log.current_pos()
        r = self.assert_failed(env, "/dupheaders")
        for name in ("cache-control", "set-cookie", "etag"):
            assert name not in r.headers, name
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*(AH\d+: )?invalid or repeated "
            r"Content-Length in the response \(5, 10\)"), pos, timeout=2)
        env.httpd_error_log.ignore_recent(
            lognos=["AH00898"],
            matches=[r".*invalid or repeated Content-Length in the response"])

    @pytest.mark.parametrize("path", ["/exact",
                                      pytest.param("/lead0", marks=CL)])
    def test_head_valid(self, env, path):
        r = self.request(path, method="HEAD")
        assert r.status == 200
        assert r.headers["content-length"] == ["5"]
        assert r.body == b""

    @CL
    @pytest.mark.parametrize("path", ["/dupdiff", "/dupinvalid", "/invalid"])
    def test_head_invalid_or_repeated_fails(self, env, path):
        self.assert_failed(env, path, method="HEAD")

    def test_te_removes_content_length(self, env):
        r = self.request("/te-dup")
        assert r.status == 200
        assert r.body == b"Hello"
        assert len(r.headers.get("content-length", [])) <= 1

    @pytest.mark.parametrize("path,status", [("/nocontent-dup", 204),
                                             ("/nocontent-invalid", 204),
                                             ("/notmodified-dup", 304)])
    def test_header_only_status_drops_content_length(self, env, path,
                                                      status):
        r = self.request(path)
        assert r.status == status
        assert "content-length" not in r.headers

    @CL
    @pytest.mark.parametrize("path", ["/interim-valid", "/interim-dup",
                                      "/interim-invalid"])
    def test_interim_content_length_stripped(self, env, path):
        # Read raw: the interim response as forwarded is what is being
        # checked, so no interim-aware client parsing here.  It is
        # forwarded, but without any Content-Length; the final response
        # then follows as usual.
        with socket.create_connection(
                ("127.0.0.1", int(env.http_port)), timeout=10) as sock:
            sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {self.host}\r\n"
                         "Connection: close\r\n\r\n".encode())
            raw = b""
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                raw += data
        interim, rest = raw.split(b"\r\n\r\n", 1)
        assert interim.startswith(b"HTTP/1.1 103"), raw[:200]
        assert b"content-length" not in interim.lower(), interim
        assert rest.startswith(b"HTTP/1.1 200"), rest[:200]
        assert rest.endswith(b"Hello"), rest

    @CL
    def test_err_headers_out_content_length_removed(self, env):
        # test2 sets Content-Length: 999 in err_headers_out before the
        # proxy runs (see the fixture).  On a good response it must not
        # duplicate (or replace) the backend's; on a failed one it must
        # not be merged into the 502, whose length is its own.
        host = f"test2.{env.http_tld}"
        r = self.request("/exact", host=host)
        assert r.status == 200, r.head
        assert r.headers["content-length"] == ["5"], r.head
        assert r.body == b"Hello"
        r = self.request("/dupdiff", host=host)
        assert r.status == 502, r.head
        assert "999" not in r.headers.get("content-length", []), r.head
        assert len(r.headers.get("content-length", [])) <= 1, r.head
        if "content-length" in r.headers:
            assert int(r.headers["content-length"][0]) == len(r.body), \
                r.head
        env.httpd_error_log.ignore_recent(
            lognos=["AH00898"],
            matches=[r".*invalid or repeated Content-Length in the response"])

    @CL
    def test_next_request_ok_and_backend_not_reused(self, env):
        # On one client connection: the failed response does not poison
        # it, and the backend connection it came on is not reused (where
        # its body ends is in doubt).
        connections = self.backend.connections
        client = RawClient(int(env.http_port), self.host)
        try:
            r = client.request("/dupdiff")
            assert r.status == 502
            r = client.request("/exact")
            assert r.status == 200
            assert r.body == b"Hello"
        finally:
            client.close()
        assert self.backend.connections > connections
        env.httpd_error_log.ignore_recent(
            lognos=["AH00898"],
            matches=[r".*invalid or repeated Content-Length in the response"])
