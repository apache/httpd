import os
import re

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


DIRECTIVES = [
    "ProxyExpressEnable On",
    "ProxyExpressDBMFile express-map",
    "ProxyExpressDBMType default",
]


class TestProxyExpressContext:

    # The directives configure the server or virtual host as a whole and
    # are not accepted in a directory context.

    @pytest.mark.parametrize("directive", DIRECTIVES)
    def test_proxy_16_020(self, env, directive):
        _require_express(env)
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port, doc_root='htdocs/test1')
        conf.add([
            '<Location "/">',
            f"  {directive}",
            "</Location>",
        ])
        conf.end_vhost()
        conf.install()
        # Check the configuration with httpd -t, which reports the error
        # on stderr on every platform; the server is not restarted.
        r = env.run([os.path.join(env.bin_dir, "httpd"),
                     "-d", env.server_dir,
                     "-f", os.path.join(env.server_dir, "conf", "httpd.conf"),
                     "-t"])
        assert r.exit_code != 0, f"{directive}: accepted"
        name = directive.split()[0]
        assert f"{name} not allowed in <Location> context" in r.stderr, \
            r.stderr


class TestProxyExpressHtaccess:

    # Nor in .htaccess, whatever AllowOverride permits there.

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        _require_express(env)
        cls.ht_dir = os.path.join(env.server_dir, "htdocs", "test1",
                                  "express-ht")
        os.makedirs(cls.ht_dir, exist_ok=True)
        with open(os.path.join(cls.ht_dir, "index.html"), "w") as fd:
            fd.write("hello\n")
        conf = HttpdConf(env)
        conf.add([
            f'<Directory "{cls.ht_dir}">',
            "  AllowOverride All",
            "</Directory>",
        ])
        conf.add_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                       doc_root='htdocs/test1')
        conf.install()
        assert env.apache_restart() == 0
        yield
        os.remove(os.path.join(cls.ht_dir, ".htaccess"))

    @pytest.mark.parametrize("directive", DIRECTIVES)
    def test_proxy_16_021(self, env, directive):
        with open(os.path.join(self.ht_dir, ".htaccess"), "w") as fd:
            fd.write(f"{directive}\n")
        r = env.curl_get(
            f"http://test1.{env.http_tld}:{env.http_port}/express-ht/", 5)
        assert r.response["status"] == 500
        name = directive.split()[0]
        rejected = rf'.*{name} not allowed here.*'
        assert env.httpd_error_log.scan_recent(re.compile(rejected))
        env.httpd_error_log.ignore_recent(matches=[rejected])
