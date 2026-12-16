"""Failures of the backends of mod_proxy (HTTP, uWSGI, FastCGI, AJP): what
the client gets of the response of a backend that fails, or whose error
ProxyErrorOverride handles.

One server configuration serves every scenario: each has its location (or
virtual host) and its fakers (see backend_fakers).
"""
from types import SimpleNamespace

import pytest

from pyhttpd.conf import HttpdConf
from .backend_fakers import AjpBackend, HttpBackend, http_request

_TEXT = [("Content-Type", "text/plain")]
_CHALLENGES = [("WWW-Authenticate", 'Basic realm="a"'),
               ("WWW-Authenticate", 'Digest realm="b"')]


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
