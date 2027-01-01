"""Chunked request bodies, as decoded by the HTTP_IN filter (echoed back by
the h1test-echo handler)."""

import socket

import pytest

from .env import H1Conf


class TestChunkedInput:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        H1Conf(env).add_vhost_cgi().install()
        assert env.apache_restart() == 0

    def post(self, env, body):
        """POST a raw chunked body, return (status, response body, whether
        the response is complete)."""
        req = (f"POST /h1test/echo HTTP/1.1\r\n"
               f"Host: cgi.{env.http_tld}\r\n"
               f"Transfer-Encoding: chunked\r\n"
               f"Connection: close\r\n\r\n").encode() + body
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=5) as s:
            s.sendall(req)
            resp = b""
            while True:
                data = s.recv(65536)
                if not data:
                    break
                resp += data
        head, _, rest = resp.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        complete = True
        if b"transfer-encoding: chunked" in head.lower():
            out, complete = b"", False
            while rest:
                size, _, rest = rest.partition(b"\r\n")
                size = int(size.split(b";")[0], 16)
                if size == 0:
                    complete = True
                    break
                out += rest[:size]
                rest = rest[size + 2:]
            rest = out
        return status, rest, complete

    @pytest.mark.parametrize("body, expected", [
        (b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n", b"Hello World"),
        (b"5;ext=1\r\nHello\r\n0\r\n\r\n", b"Hello"),
        (b"000A\r\n0123456789\r\n0\r\n\r\n", b"0123456789"),
        (b"a\r\n0123456789\r\n0\r\n\r\n", b"0123456789"),
        (b"5\r\nHello\r\n0\r\nX-Trailer: 1\r\n\r\n", b"Hello"),
        (b"0\r\n\r\n", b""),
    ])
    def test_h1_009_01_valid(self, env, body, expected):
        status, out, complete = self.post(env, body)
        assert status == 200
        assert out == expected
        assert complete

    @pytest.mark.parametrize("body", [
        b"Z\r\nHello\r\n0\r\n\r\n",             # not a size
        b"5\nHello\r\n0\r\n\r\n",               # bare LF (strict)
        b"5\r\nHelloXX0\r\n\r\n",               # no CRLF after the data
        b"5 x\r\nHello\r\n0\r\n\r\n",           # junk after the size
        b"fffffffffffffffffff\r\nHello\r\n",    # overflow
    ])
    def test_h1_009_02_invalid(self, env, body):
        # refused, or if some of it was echoed already, not completed
        status, _, complete = self.post(env, body)
        assert status in (400, 413) or (status == 200 and not complete)
        env.httpd_error_log.ignore_recent(
            lognos=["AH01590"],
            matches=[r".*Error reading/parsing chunk.*",
                     r".*chunked.*"])

    # LimitRequestFieldSize (8190 by default) bounds a chunk-size line, with
    # its extension and CRLF
    def test_h1_009_03_line_limit(self, env):
        ext = b"x" * (8190 - len(b"5;\r\n"))
        status, out, complete = self.post(
            env, b"5;" + ext + b"\r\nHello\r\n0\r\n\r\n")
        assert status == 200
        assert out == b"Hello"
        assert complete

    @pytest.mark.parametrize("extra", [1, 800])
    def test_h1_009_04_line_over_limit(self, env, extra):
        ext = b"x" * (8190 - len(b"5;\r\n") + extra)
        status, _, _ = self.post(
            env, b"5;" + ext + b"\r\nHello\r\n0\r\n\r\n")
        assert status == 413
        env.httpd_error_log.ignore_recent(
            lognos=["AH01590"],
            matches=[r".*Error reading/parsing chunk.*",
                     r".*chunked.*"])

    # Transfer-Encoding isn't defined for HTTP/1.0, so the body could be read
    # differently by a proxy in front of us. The connection must not be used
    # for another request (RFC 9112, section 6.1).
    @pytest.mark.parametrize("framing, body, responses", [
        ("Content-Length: 5", "Hello", 2),
        ("Transfer-Encoding: chunked", "5\r\nHello\r\n0\r\n\r\n", 1),
    ])
    def test_h1_009_05_http10(self, env, framing, body, responses):
        host = f"cgi.{env.http_tld}"
        req = (f"GET /files/empty.txt HTTP/1.0\r\n"
               f"Host: {host}\r\n"
               f"Connection: keep-alive\r\n"
               f"{framing}\r\n\r\n{body}"
               f"GET /files/empty.txt HTTP/1.1\r\n"
               f"Host: {host}\r\n"
               f"Connection: close\r\n\r\n").encode()
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=5) as s:
            s.sendall(req)
            resp = b""
            while data := s.recv(65536):
                resp += data
        assert resp.count(b"HTTP/1.1 200 ") == responses, resp
