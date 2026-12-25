#
# mod-h2 test suite
# proxied responses that break off after the client got a part of them
#
import os
import shutil
import socket
import ssl
import time

import pytest

from pyhttpd.backport import not_backported

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestCutOffResponse:

    # the backend sends the header and 8192 bytes, then...
    # ...nothing more, until the proxy runs into its Timeout
    STALL = "error_delay=4s"
    # ...resets the stream, once the proxy has forwarded them
    RESET = "error_delay=500ms"

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = H2Conf(env, extras={
            "base": ["Timeout 2", "KeepAliveTimeout 30"],
        })
        conf.add_vhost_cgi(h2proxy_self=True)
        conf.install()
        assert env.apache_restart() == 0

    @staticmethod
    def path(query):
        return f"/h2proxy/h2test/error?body_error=timeout&error_bucket=0&{query}"

    # the client must be able to tell that the response is incomplete
    @pytest.mark.parametrize("query, version", [
        pytest.param(STALL, "--http1.1", id="stall-http1",
                     marks=not_backported("r1910161", "final_resp_passed")),
        pytest.param(STALL, "--http2", id="stall-http2",
                     marks=not_backported("r1910161", "final_resp_passed")),
        pytest.param(RESET, "--http1.1", id="reset-http1",
                     marks=not_backported("gh-1367", "mod_proxy_http2 broken backend")),
        pytest.param(RESET, "--http2", id="reset-http2"),
    ])
    def test_h2_119_01_incomplete(self, env, query, version):
        url = env.mkurl("https", "cgi", self.path(query))
        r = env.curl_get(url, options=[version])
        assert r.exit_code != 0, f"seen as complete: {r}"

    # a HTTP/1.1 client gets neither the end of the response nor an error
    # page after it, and is not left waiting on a connection kept alive
    @not_backported("gh-1367", "close after a cut-off response")
    @pytest.mark.parametrize("query", [
        pytest.param(STALL, id="stall"),
        pytest.param(RESET, id="reset"),
    ])
    def test_h2_119_02_http1_connection(self, env, query):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        host = f"cgi.{env.http_tld}"
        data = b""
        start = time.time()
        with socket.create_connection(("127.0.0.1", env.https_port), timeout=15) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                s.sendall((f"GET {self.path(query)} HTTP/1.1\r\n"
                           f"Host: {host}:{env.https_port}\r\n\r\n").encode())
                try:
                    while True:
                        chunk = s.recv(8192)
                        if not chunk:
                            break
                        data += chunk
                except ssl.SSLEOFError:
                    pass
        assert time.time() - start < 12, "connection kept open"
        head, _, body = data.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200 "), head
        assert body.count(b"X") == 8192
        assert b"\r\n0\r\n" not in body, "response was ended"
        assert b"<html" not in body.lower(), "error page after the response"


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestCutOffResponseCache:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        root = os.path.join(env.gen_dir, "h2-119-cache")
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        conf = H2Conf(env, extras={
            "base": [
                f'CacheRoot "{root}"',
                "CacheIgnoreNoLastMod on",
                "CacheIgnoreQueryString on",
                "CacheDefaultExpire 600",
            ],
            f"cgi.{env.http_tld}": [
                "CacheEnable disk /h2proxy/",
                "CacheHeader on",
            ],
        })
        conf.add_vhost_cgi(h2proxy_self=True)
        conf.install()
        assert env.apache_restart() == 0

    # a response that broke off is not stored, a complete one is. The query
    # is not a part of the key, so that all of them are for the same entity.
    @not_backported("gh-1367", "mod_proxy_http2 broken backend")
    def test_h2_119_03_not_cached(self, env):
        url = env.mkurl("https", "cgi", "/h2proxy/h2test/error")
        broken = f"{url}?body_error=timeout&error_bucket=0&error_delay=500ms"
        r = env.curl_get(broken, options=["--http1.1"])
        assert r.exit_code != 0, f"seen as complete: {r}"
        for cached in ["MISS", "HIT"]:
            r = env.curl_get(url, options=["--http1.1"])
            assert r.exit_code == 0, f"{r}"
            assert r.response["status"] == 200
            assert r.response["header"]["x-cache"].startswith(cached), f"{r}"
            assert len(r.response["body"]) == 3 * 8192
