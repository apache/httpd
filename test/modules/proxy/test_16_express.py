import os

import pytest

from pyhttpd.conf import HttpdConf


def _require_express(env):
    env.require(env.has_shared_module("proxy_express"),
                "mod_proxy_express not available",
                dep="mod_proxy_express")
    env.require(os.path.isfile(os.path.join(env.bin_dir, 'httxt2dbm')),
                "httxt2dbm not available", dep="httxt2dbm")


def _make_map(env, domains):
    # a DBM file, of the default type, mapping each name to the first
    # virtual host on the http port. Returns its path.
    backend = f"http://127.0.0.1:{env.http_port}"
    map_txt = os.path.join(env.gen_dir, 'express-map.txt')
    map_dbm = os.path.join(env.gen_dir, 'express-map')
    with open(map_txt, 'w') as fd:
        for d in domains:
            fd.write(f"{d} {backend}\n")
    r = env.run([os.path.join(env.bin_dir, 'httxt2dbm'),
                 '-i', map_txt, '-o', map_dbm])
    assert r.exit_code == 0, f"{r.stdout}{r.stderr}"
    return map_dbm


def _host_seen(env, domain):
    # "test1" when the request was proxied to the backend, "generic" when
    # the virtual host served it itself
    r = env.curl_get(f"http://{domain}:{env.http_port}/alive.json", 5)
    assert r.response["status"] == 200
    return r.json['host']


class TestProxyExpressEnable:

    # ProxyExpressEnable is set in the main server and inherited by the
    # virtual hosts. All three names below are in the map; only the
    # virtual host which says "ProxyExpressEnable Off" must not be proxied.

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        _require_express(env)
        cls.d_inherit = f"inherit.{env.http_tld}"
        cls.d_on = f"on.{env.http_tld}"
        cls.d_off = f"off.{env.http_tld}"
        map_dbm = _make_map(env, [cls.d_inherit, cls.d_on, cls.d_off])

        conf = HttpdConf(env)
        conf.add([
            "ProxyExpressEnable On",
            f"ProxyExpressDBMFile {map_dbm}",
        ])
        # the backend: first, and so the default for requests by address
        conf.add_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                       doc_root='htdocs/test1')
        conf.add_vhost(domains=[cls.d_inherit], port=env.http_port)
        for domain, flag in [(cls.d_on, "On"), (cls.d_off, "Off")]:
            conf.start_vhost(domains=[domain], port=env.http_port)
            conf.add(f"ProxyExpressEnable {flag}")
            conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    # no ProxyExpressEnable in the virtual host: the main server's On applies
    def test_proxy_16_001(self, env):
        assert _host_seen(env, self.d_inherit) == "test1"

    # ProxyExpressEnable On in the virtual host
    def test_proxy_16_002(self, env):
        assert _host_seen(env, self.d_on) == "test1"

    # ProxyExpressEnable Off in the virtual host overrides the main server
    def test_proxy_16_003(self, env):
        assert _host_seen(env, self.d_off) == "generic"


class TestProxyExpressRedirect:

    # A redirect from the backend which names the backend itself. The
    # module maps the request only: the Location header reaches the client
    # as the backend sent it, unless the virtual host has a ProxyPassReverse
    # of its own for that backend.

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        _require_express(env)
        cls.backend = f"http://127.0.0.1:{env.http_port}"
        cls.d_plain = f"plain.{env.http_tld}"
        cls.d_reverse = f"reverse.{env.http_tld}"
        map_dbm = _make_map(env, [cls.d_plain, cls.d_reverse])

        conf = HttpdConf(env)
        conf.add([
            "ProxyExpressEnable On",
            f"ProxyExpressDBMFile {map_dbm}",
        ])
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port, doc_root='htdocs/test1')
        conf.add(f"Redirect 302 /express-redir {cls.backend}/alive.json")
        conf.end_vhost()
        conf.add_vhost(domains=[cls.d_plain], port=env.http_port)
        conf.start_vhost(domains=[cls.d_reverse], port=env.http_port)
        conf.add(f"ProxyPassReverse / {cls.backend}/")
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    def _location(self, env, domain):
        r = env.curl_get(f"http://{domain}:{env.http_port}/express-redir", 5)
        assert r.response["status"] == 302
        return r.response["header"]["location"]

    # no ProxyPassReverse: the backend's own address is passed on
    def test_proxy_16_030(self, env):
        assert self._location(env, self.d_plain) == \
            f"{self.backend}/alive.json"

    # ProxyPassReverse in the virtual host maps it back, every time
    def test_proxy_16_031(self, env):
        for _ in range(3):
            assert self._location(env, self.d_reverse) == \
                f"http://{self.d_reverse}:{env.http_port}/alive.json"


class TestProxyExpressDBMType:

    # ProxyExpressDBMType in the main server names a type which cannot
    # open the map, so a virtual host maps its requests only when it
    # sets a usable type of its own. One which sets another directive of
    # the module, but no type, inherits the main server's type and serves
    # the request itself.

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        _require_express(env)
        cls.d_inherit = f"inherit.{env.http_tld}"
        cls.d_own = f"own.{env.http_tld}"
        map_dbm = _make_map(env, [cls.d_inherit, cls.d_own])

        conf = HttpdConf(env)
        conf.add([
            "ProxyExpressEnable On",
            "ProxyExpressDBMType nosuchtype",
            f"ProxyExpressDBMFile {map_dbm}",
        ])
        conf.add_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                       doc_root='htdocs/test1')
        conf.start_vhost(domains=[cls.d_inherit], port=env.http_port)
        conf.add("ProxyExpressEnable On")
        conf.end_vhost()
        conf.start_vhost(domains=[cls.d_own], port=env.http_port)
        conf.add("ProxyExpressDBMType default")
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    # ProxyExpressDBMType in the virtual host overrides the main server
    def test_proxy_16_010(self, env):
        assert _host_seen(env, self.d_own) == "test1"
        # the backend is reached by address, where the main server's
        # type applies and its failure to load is logged
        env.httpd_error_log.ignore_recent(lognos=["AH10275"])

    # no ProxyExpressDBMType in the virtual host: the main server's applies
    def test_proxy_16_011(self, env):
        assert _host_seen(env, self.d_inherit) == "generic"
        env.httpd_error_log.ignore_recent(lognos=["AH10275"])
