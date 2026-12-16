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
    """ProxyErrorOverride handles the 401 of an HTTP or AJP backend: the error
    response keeps every WWW-Authenticate challenge of the backend."""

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
