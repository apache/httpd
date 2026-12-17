"""Content-Length of CGI responses over HTTP/2 (see also
http1/test_008_cgi_cl.py): by default, a valid Content-Length is kept and
the body sent matches it (an invalid or repeated one fails the response);
with the 'ap_cgilike_drop_cl' variable set, it is removed.
"""

import pytest

from .env import H2Conf, H2TestEnv


_EXCESS = r".*response body exceeds its Content-Length.*"
_SHORT = r".*response body is 5 bytes short of its Content-Length.*"
_INVALID = r".*invalid or repeated Content-Length in the response.*"
_TE_UNDECODABLE = r".*cannot decode the response's Transfer-Encoding.*"
_STRICT_HEAD = (r".*response body to a HEAD request (exceeds|is 5 bytes "
                r"short of) its Content-Length.*")

@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(),
                    reason="mod_http2 not supported here")
class TestCgiContentLength:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        H2Conf(env, extras={
            f"cgi.{env.http_tld}": [
                'SetEnvIf Request_URI "^/cl\\.py/drop/" '
                'ap_cgilike_drop_cl=1',
                'SetEnvIf Request_URI "^/cl\\.py/stricthead/" '
                'ap_cgilike_strict_head=1',
            ],
        }).add_vhost_cgi().install()
        assert env.apache_restart() == 0

    def get(self, env, path):
        return env.curl_get(env.mkurl("https", "cgi", path))

    # a matching Content-Length is kept
    def test_h2_117_01(self, env):
        r = self.get(env, "/cl.py/default/exact")
        assert r.exit_code == 0
        assert r.response["protocol"] == "HTTP/2"
        assert r.response["status"] == 200
        assert r.response["header"]["content-length"] == "5"
        assert r.response["body"] == b"Hello"

    # what exceeds the Content-Length is not sent
    def test_h2_117_02(self, env):
        r = self.get(env, "/cl.py/default/long")
        assert r.exit_code == 0
        assert r.response["status"] == 200
        assert r.response["header"]["content-length"] == "3"
        assert r.response["body"] == b"Hel"
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])

    # a body shorter than the Content-Length fails the response: a 502 if
    # none of it was sent yet, else the stream is reset (curl fails)
    def test_h2_117_03(self, env):
        r = self.get(env, "/cl.py/default/short")
        if r.exit_code == 0:
            assert r.response["status"] == 502
        else:
            assert r.response is None or r.response["body"] != b"Hello"
        env.httpd_error_log.ignore_recent(
            matches=[_SHORT])

    # drop: the length of the body sent, which is all of it
    def test_h2_117_04(self, env):
        r = self.get(env, "/cl.py/drop/long")
        assert r.exit_code == 0
        assert r.response["status"] == 200
        body = r.response["body"]
        assert body.startswith(b"Hel") and len(body) > 3
        cl = r.response["header"].get("content-length")
        assert cl in (None, str(len(body)))

    # a body found shorter than the Content-Length after a part of it was
    # sent resets the stream
    def test_h2_117_05(self, env):
        r = self.get(env, "/cl.py/default/slowshort")
        assert r.exit_code != 0
        env.httpd_error_log.ignore_recent(
            matches=[_SHORT])

    # an invalid Content-Length, or a repeated one (even with identical
    # values), fails the response with a 502
    @pytest.mark.parametrize("name", [
        "invalid", "dupsame", "dupdiff", "many3",
    ])
    def test_h2_117_06(self, env, name):
        r = self.get(env, f"/cl.py/default/{name}")
        assert r.exit_code == 0
        assert r.response["protocol"] == "HTTP/2"
        assert r.response["status"] == 502
        env.httpd_error_log.ignore_recent(
            matches=[_INVALID])

    # ap_cgilike_strict_head: a HEAD response is sent with the
    # Content-Length if the body matches it, else it fails with a 502
    @pytest.mark.parametrize("name, status", [
        ("exact", 200), ("nobody", 200), ("short", 502), ("long", 502),
    ])
    def test_h2_117_07(self, env, name, status):
        r = env.curl_get(env.mkurl("https", "cgi", f"/cl.py/stricthead/{name}"),
                         options=["-I"])
        assert r.exit_code == 0
        assert r.response["protocol"] == "HTTP/2"
        assert r.response["status"] == status
        if status == 200:
            assert r.response["header"]["content-length"] == "5"
        env.httpd_error_log.ignore_recent(
            matches=[_STRICT_HEAD])

    # a Content-Length with leading zeros is sent as its canonical number
    def test_h2_117_08(self, env):
        r = self.get(env, "/cl.py/default/lead0")
        assert r.exit_code == 0
        assert r.response["status"] == 200
        assert r.response["header"]["content-length"] == "5"
        assert r.response["body"] == b"Hello"

    # a chunked body is decoded (the stream carries its own framing)
    @pytest.mark.parametrize("name", ["chunked", "chunked-ows"])
    def test_h2_117_09(self, env, name):
        r = self.get(env, f"/cl.py/default/{name}")
        assert r.exit_code == 0
        assert r.response["protocol"] == "HTTP/2"
        assert r.response["status"] == 200
        assert r.response["body"] == b"Hello World"
        assert "transfer-encoding" not in r.response["header"]

    # a Transfer-Encoding that is not a single "chunked" fails with a 502
    @pytest.mark.parametrize("name", [
        "chunked-gzip", "chunked-twice", "chunked-lines",
    ])
    def test_h2_117_10(self, env, name):
        r = self.get(env, f"/cl.py/default/{name}")
        assert r.exit_code == 0
        assert r.response["protocol"] == "HTTP/2"
        assert r.response["status"] == 502
        env.httpd_error_log.ignore_recent(matches=[_TE_UNDECODABLE])
