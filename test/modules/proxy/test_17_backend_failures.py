"""Failures of the backends of mod_proxy (HTTP, uWSGI, FastCGI, AJP): what
the client gets of the response of a backend that fails, or whose error
ProxyErrorOverride handles.

One server configuration serves every scenario: each has its location (or
virtual host) and its fakers (see backend_fakers).
"""
from types import SimpleNamespace

import pytest

from pyhttpd.conf import HttpdConf
from .backend_fakers import (AjpBackend, FcgiAnswer, FcgiBackend, HttpBackend,
                             MODE_ANSWER, MODE_EARLY, http_request,
                             script_output)

# The response headers of a FastCGI backend that fails after sending them:
# none of them may reach the client.
_FIRST_HEADERS = (b"Content-Type: text/x-first\r\n"
                  b"Set-Cookie: first=1\r\n"
                  b"X-First: 1\r\n"
                  b"\r\n")
_ERROR_HEADERS = [("Content-Type", "text/x-first"),
                  ("Set-Cookie", "first=1"),
                  ("X-First", "1")]
_TEXT = [("Content-Type", "text/plain")]
_CHALLENGES = [("WWW-Authenticate", 'Basic realm="a"'),
               ("WWW-Authenticate", 'Digest realm="b"')]


def _error_answer(uri):
    """The FastCGI backend's answer: a 404, or a 401 with two challenges,
    along with headers that must not reach the client."""
    if uri.endswith("/401"):
        return FcgiAnswer(script_output("401 Unauthorized",
                                        _ERROR_HEADERS + _CHALLENGES,
                                        b"backend-body"), MODE_ANSWER)
    return FcgiAnswer(script_output("404 Not Found", _ERROR_HEADERS,
                                    b"backend-body"), MODE_ANSWER)


def _wait(event):
    assert event.wait(10)


def _ok(done):
    assert done


@pytest.fixture(scope="module")
def backends(env):
    """Start every faker and the server configured for all of them."""
    b = SimpleNamespace()
    fakers = []
    try:
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        b.http_401 = HttpBackend("127.0.0.1", 401, "Unauthorized",
                                 [("Content-Type", "text/plain")] + _CHALLENGES)
        fakers.append(b.http_401)
        conf.add([
            f"ProxyPass /http401/ http://127.0.0.1:{b.http_401.port}/",
            "<Location /http401/>",
            "  ProxyErrorOverride On",
            "  ErrorDocument 401 \"errdoc-401\"",
            "</Location>",
        ])
        if env.has_shared_module("proxy_ajp"):
            b.ajp_401 = AjpBackend("127.0.0.1", 401, "Unauthorized", _CHALLENGES)
            fakers.append(b.ajp_401)
            conf.add([
                f"ProxyPass /ajp401/ ajp://127.0.0.1:{b.ajp_401.port}/",
                "<Location /ajp401/>",
                "  ProxyErrorOverride On",
                "  ErrorDocument 401 \"errdoc-401\"",
                "</Location>",
            ])
        if env.has_shared_module("proxy_uwsgi"):
            b.uwsgi_401 = HttpBackend("127.0.0.1", 401, "Unauthorized",
                                      _TEXT + _CHALLENGES)
            b.uwsgi_busy = HttpBackend("127.0.0.1", 503, "Busy", _TEXT)
            b.uwsgi_ok = HttpBackend("127.0.0.1", 200, "Hello", _TEXT)
            b.uwsgi_once_busy = HttpBackend("127.0.0.1", 503, "Busy", _TEXT)
            b.uwsgi_once_ok = HttpBackend("127.0.0.1", 200, "Hello", _TEXT)
            fakers += [b.uwsgi_401, b.uwsgi_busy, b.uwsgi_ok,
                       b.uwsgi_once_busy, b.uwsgi_once_ok]
            conf.add([
                f"ProxyPass /uwsgi401/ uwsgi://127.0.0.1:{b.uwsgi_401.port}/",
                "<Location /uwsgi401/>",
                "  ProxyErrorOverride On",
                "  ErrorDocument 401 \"errdoc-401\"",
                "</Location>",
                # a balancer and members of their own for the test that counts
                # the requests of the members exactly (/uwsgi/ has the other)
                "<Proxy balancer://uwsgi-once>",
                f"  BalancerMember uwsgi://127.0.0.1:{b.uwsgi_once_busy.port}",
                f"  BalancerMember uwsgi://127.0.0.1:{b.uwsgi_once_ok.port}",
                "  ProxySet lbmethod=byrequests",
                "</Proxy>",
                "ProxyPass /uwsgi-once/ balancer://uwsgi-once/",
                "<Location /uwsgi-once/>",
                "  ProxyErrorOverride On",
                "  ErrorDocument 503 \"errdoc-503\"",
                "</Location>",
                "<Proxy balancer://uwsgi>",
                f"  BalancerMember uwsgi://127.0.0.1:{b.uwsgi_busy.port}",
                f"  BalancerMember uwsgi://127.0.0.1:{b.uwsgi_ok.port}",
                "  ProxySet lbmethod=byrequests",
                "</Proxy>",
                "ProxyPass /uwsgi/ balancer://uwsgi/",
                "<Location /uwsgi/>",
                "  ProxyErrorOverride On",
                "  ErrorDocument 503 \"errdoc-503\"",
                "</Location>",
            ])
        if env.has_shared_module("proxy_fcgi"):
            b.fcgi_error = FcgiBackend("127.0.0.1", _error_answer)
            fakers.append(b.fcgi_error)
            conf.add([
                f"ProxyPass /fcgi-error/ fcgi://127.0.0.1:{b.fcgi_error.port}/",
                "<Location /fcgi-error/>",
                "  ProxyErrorOverride On",
                "  ErrorDocument 404 \"errdoc-404\"",
                "</Location>",
            ])
        if env.has_shared_module("proxy_fcgi"):
            b.fcgi_early = FcgiBackend("127.0.0.1",
                                       FcgiAnswer(_FIRST_HEADERS, MODE_EARLY))
            fakers.append(b.fcgi_early)
            conf.add(f"ProxyPass /fcgi/ fcgi://127.0.0.1:{b.fcgi_early.port}/")
        conf.end_vhost()
        conf.install()
        for faker in fakers:
            faker.start()
        assert env.apache_restart() == 0
        yield b
    finally:
        for faker in fakers:
            faker.stop()


class TestKeepChallenges:
    """ProxyErrorOverride handles the 401 of an HTTP, uWSGI or AJP backend: the
    error response keeps every WWW-Authenticate challenge of the backend."""

    def _check(self, env, uri):
        r = http_request(env.http_port, f"test1.{env.http_tld}", uri)
        assert r.status == 401
        assert r.body == b"errdoc-401"
        assert r.headers["www-authenticate"] == ['Basic realm="a"',
                                                 'Digest realm="b"']

    def test_proxy_17_01_http(self, env, backends):
        self._check(env, "/http401/x")

    def test_proxy_17_02_ajp(self, env, backends):
        env.require(env.has_shared_module("proxy_ajp"),
                    "mod_proxy_ajp not available", dep="mod_proxy_ajp",
                    detected=f"no mod_proxy_ajp.so in {env.libexec_dir}")
        # The backend keeps its connections open for more requests: the
        # proxy reuses them, and every request gets its answer.
        for _ in range(5):
            self._check(env, "/ajp401/x")
        assert backends.ajp_401.requests == 5
        assert backends.ajp_401.connections < 5
        self._check(env, "/ajp401/x")

    def test_proxy_17_03_uwsgi(self, env, backends):
        env.require(env.has_shared_module("proxy_uwsgi"),
                    "mod_proxy_uwsgi not available", dep="mod_proxy_uwsgi",
                    detected=f"no mod_proxy_uwsgi.so in {env.libexec_dir}")
        self._check(env, "/uwsgi401/x")


class TestUwsgiErrorOverride:
    """ProxyErrorOverride handles the error status of a uWSGI member: the
    ErrorDocument is served, with no failover to another member and the
    member left out of error."""

    @pytest.fixture(autouse=True)
    def _modules(self, env):
        env.require(env.has_shared_module("proxy_uwsgi"),
                    "mod_proxy_uwsgi not available", dep="mod_proxy_uwsgi",
                    detected=f"no mod_proxy_uwsgi.so in {env.libexec_dir}")

    def test_proxy_17_04_no_failover(self, env, backends):
        r = env.curl_get(env.mkurl("http", "test1", "/uwsgi-once/x"))
        assert r.response["status"] == 503
        assert r.response["body"] == b"errdoc-503"
        assert backends.uwsgi_once_busy.requests == 1
        assert backends.uwsgi_once_ok.requests == 0

    def test_proxy_17_05_member_not_in_error(self, env, backends):
        # A member in error is skipped by the balancer: the first one, which
        # answers a 503 to every request, is still asked in turn.
        for _ in range(4):
            env.curl_get(env.mkurl("http", "test1", "/uwsgi/y"))
        assert backends.uwsgi_busy.requests >= 2
        assert backends.uwsgi_ok.requests >= 1


class TestFcgiErrorOverride:
    """ProxyErrorOverride handles the error status of a FastCGI backend: the
    error response carries none of the backend's headers, but the challenge
    of a 401."""

    @pytest.fixture(autouse=True)
    def _modules(self, env):
        env.require(env.has_shared_module("proxy_fcgi"),
                    "mod_proxy_fcgi not available", dep="mod_proxy_fcgi",
                    detected=f"no mod_proxy_fcgi.so in {env.libexec_dir}")

    def test_proxy_17_06_errordocument_no_backend_headers(self, env, backends):
        r = env.curl_get(env.mkurl("http", "test1", "/fcgi-error/404"))
        assert r.response["status"] == 404
        assert r.response["body"] == b"errdoc-404"
        assert "set-cookie" not in r.response["header"]
        assert "x-first" not in r.response["header"]

    def test_proxy_17_07_canned_challenge_only(self, env, backends):
        r = env.curl_get(env.mkurl("http", "test1", "/fcgi-error/401"))
        assert r.response["status"] == 401
        assert b"backend-body" not in r.response["body"]
        assert "set-cookie" not in r.response["header"]
        assert "x-first" not in r.response["header"]
        assert r.response["header"]["www-authenticate"] \
            == 'Basic realm="a", Digest realm="b"'


class TestFcgiFailedHeaders:
    """A request that fails (here, a malformed chunked body) after the FastCGI
    backend sent its response headers: the error response carries none of
    them."""

    @pytest.fixture(autouse=True)
    def _modules(self, env):
        env.require(env.has_shared_module("proxy_fcgi"),
                    "mod_proxy_fcgi not available", dep="mod_proxy_fcgi",
                    detected=f"no mod_proxy_fcgi.so in {env.libexec_dir}")

    def test_proxy_17_08_bad_chunk_after_headers(self, env, backends):
        # The last chunk size is invalid, sent once the backend sent its
        # headers, and after two good chunks that the proxy forwarded to the
        # backend: one of its loops, which reads the backend's headers along
        # with the body, is done by then, so that the failing read of the
        # body comes after the headers.
        early = backends.fcgi_early
        r = http_request(env.http_port, f"test1.{env.http_tld}", "/fcgi/x",
                         method="POST",
                         headers={"Transfer-Encoding": "chunked"},
                         parts=[b"5\r\nhello\r\n",
                                lambda: _wait(early.headers_sent),
                                b"5\r\nworld\r\n",
                                lambda: _ok(early.wait_stdin(10)),
                                b"5\r\nworld\r\n",
                                lambda: _ok(early.wait_stdin(15)),
                                b"zz\r\n"])
        env.httpd_error_log.ignore_recent(lognos=["AH01075"])
        assert r.status == 400
        assert "x-first" not in r.headers
        assert "set-cookie" not in r.headers
