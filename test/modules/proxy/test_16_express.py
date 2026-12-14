import os
import re
import socket
import subprocess
import sys
import threading

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf


def _require_express(env):
    env.require(env.has_shared_module("proxy_express"),
                "mod_proxy_express not available",
                dep="mod_proxy_express")
    env.require(os.path.isfile(os.path.join(env.bin_dir, 'httxt2dbm')),
                "httxt2dbm not available", dep="httxt2dbm")


def _make_map(env, domains):
    # a DBM file, of the default type, mapping each name to the first
    # virtual host on the http port, or to the URL *domains* gives it.
    # Returns its path.
    backend = f"http://127.0.0.1:{env.http_port}"
    if not isinstance(domains, dict):
        domains = {d: backend for d in domains}
    map_txt = os.path.join(env.gen_dir, 'express-map.txt')
    map_dbm = os.path.join(env.gen_dir, 'express-map')
    with open(map_txt, 'w') as fd:
        for d, url in domains.items():
            fd.write(f"{d} {url}\n")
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


# What an unusable ProxyExpressDBMType logs: on each request, which of the
# two depends on the APR-util version, and once at startup.
BAD_TYPE_LOGNOS = ["AH10275", "AH10276"]
BAD_TYPE_MATCHES = [r".*ProxyExpressDBMFile .* cannot be opened.*"]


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
        env.httpd_error_log.ignore_recent(lognos=BAD_TYPE_LOGNOS,
                                          matches=BAD_TYPE_MATCHES)

    # no ProxyExpressDBMType in the virtual host: the main server's applies
    def test_proxy_16_011(self, env):
        assert _host_seen(env, self.d_inherit) == "generic"
        env.httpd_error_log.ignore_recent(lognos=BAD_TYPE_LOGNOS,
                                          matches=BAD_TYPE_MATCHES)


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


CHANGE = "gh-1232"


class TestProxyExpressReverse:

    # Redirects from the backend which name the backend itself.

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        _require_express(env)
        cls.backend = f"http://127.0.0.1:{env.http_port}"
        cls.d_map = f"map.{env.http_tld}"
        cls.d_slash = f"slash.{env.http_tld}"
        cls.d_ppr = f"ppr.{env.http_tld}"
        cls.d_np = f"noproxy.{env.http_tld}"
        map_dbm = _make_map(env, {
            cls.d_map: cls.backend,
            cls.d_slash: f"{cls.backend}/",
            cls.d_ppr: cls.backend,
            cls.d_np: cls.backend,
        })

        conf = HttpdConf(env)
        conf.add([
            "ProxyExpressEnable On",
            f"ProxyExpressDBMFile {map_dbm}",
        ])
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port, doc_root='htdocs/test1')
        conf.add([
            f"Redirect 302 /express-redir {cls.backend}/alive.json",
            '<Location "/express-redir">',
            f'  Header always set Content-Location "{cls.backend}/other"',
            '</Location>',
            'Header always set X-Express-Request "expr=%{THE_REQUEST}"',
        ])
        conf.end_vhost()
        conf.add_vhost(domains=[cls.d_map], port=env.http_port)
        conf.add_vhost(domains=[cls.d_slash], port=env.http_port)
        conf.start_vhost(domains=[cls.d_ppr], port=env.http_port)
        conf.add(f"ProxyPassReverse / {cls.backend}/")
        conf.end_vhost()
        conf.start_vhost(domains=[cls.d_np], port=env.http_port)
        conf.add('SetEnvIf Request_URI "^/alive\\.json$" no-proxy')
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    def _redirect(self, env, domain):
        r = env.curl_get(f"http://{domain}:{env.http_port}/express-redir", 5)
        assert r.response["status"] == 302
        return r.response["header"]

    # the backend's address is mapped back to the name requested
    @not_backported(CHANGE, "mod_proxy_express reverse mapping")
    def test_proxy_16_040(self, env):
        front = f"http://{self.d_map}:{env.http_port}"
        for _ in range(3):
            header = self._redirect(env, self.d_map)
            assert header["location"] == f"{front}/alive.json"
            assert header["content-location"] == f"{front}/other"

    # a map value ending in "/" sends no "//" and is mapped back too
    @not_backported(CHANGE, "mod_proxy_express reverse mapping")
    def test_proxy_16_041(self, env):
        r = env.curl_get(
            f"http://{self.d_slash}:{env.http_port}/alive.json", 5)
        assert r.response["status"] == 200
        assert r.json['host'] == "test1"
        assert r.response["header"]["x-express-request"] == \
            "GET /alive.json HTTP/1.1"
        assert self._redirect(env, self.d_slash)["location"] == \
            f"http://{self.d_slash}:{env.http_port}/alive.json"

    # a ProxyPassReverse of the virtual host's own still applies, once
    def test_proxy_16_042(self, env):
        for _ in range(3):
            assert self._redirect(env, self.d_ppr)["location"] == \
                f"http://{self.d_ppr}:{env.http_port}/alive.json"

    # "OPTIONS *" is answered by the server, not sent to the backend
    @skip_not_backported(CHANGE, "mod_proxy_express OPTIONS *")
    def test_proxy_16_043(self, env):
        r = env.curl_get(f"http://{self.d_map}:{env.http_port}/", 5,
                         options=["-X", "OPTIONS", "--request-target", "*"])
        assert r.response["status"] == 200

    # "no-proxy" keeps a request from being mapped, as for ProxyPass
    @not_backported(CHANGE, "mod_proxy_express no-proxy")
    def test_proxy_16_044(self, env):
        assert _host_seen(env, self.d_np) == "generic"
        assert self._redirect(env, self.d_np)["location"] == \
            f"http://{self.d_np}:{env.http_port}/alive.json"


def _config_test(env):
    return env.run([os.path.join(env.bin_dir, "httpd"),
                    "-d", env.server_dir,
                    "-f", os.path.join(env.server_dir, "conf", "httpd.conf"),
                    "-t"])


class TestProxyExpressMapProblems:

    # A map which cannot be used is reported when the configuration is
    # checked and on each request. Requests are then served by the virtual
    # host itself, as for a name which is not in the map.

    @pytest.mark.parametrize("lines, reported", [
        pytest.param(["ProxyExpressDBMFile express-nosuchmap"],
                     r"ProxyExpressDBMFile '.*express-nosuchmap' \(type "
                     r"'default'\) cannot be opened", id="missing"),
        pytest.param(["ProxyExpressDBMType nosuchtype",
                      "ProxyExpressDBMFile express-map"],
                     r"ProxyExpressDBMFile '.*express-map' \(type "
                     r"'nosuchtype'\) cannot be opened", id="type"),
        pytest.param([], "no ProxyExpressDBMFile is set", id="unset"),
    ])
    @not_backported(CHANGE, "mod_proxy_express map checks")
    def test_proxy_16_050(self, env, lines, reported):
        _require_express(env)
        map_dbm = _make_map(env, [f"test1.{env.http_tld}"])
        conf = HttpdConf(env)
        conf.add(["ProxyExpressEnable On"]
                 + [line.replace("express-map", map_dbm) for line in lines])
        conf.add_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                       doc_root='htdocs/test1')
        conf.install()
        r = _config_test(env)
        assert r.exit_code == 0, r.stderr
        assert re.search(reported, r.stderr), r.stderr

    @not_backported(CHANGE, "mod_proxy_express map checks")
    def test_proxy_16_051(self, env):
        _require_express(env)
        domain = f"missing.{env.http_tld}"
        conf = HttpdConf(env)
        conf.add([
            "ProxyExpressEnable On",
            "ProxyExpressDBMFile express-nosuchmap",
        ])
        conf.add_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                       doc_root='htdocs/test1')
        conf.add_vhost(domains=[domain], port=env.http_port)
        conf.install()
        assert env.apache_restart() == 0
        assert "cannot be opened" in env.apachectl_stderr
        assert _host_seen(env, domain) == "generic"
        missing = r'.*AH10276: .*express-nosuchmap.*'
        assert env.httpd_error_log.scan_recent(re.compile(missing))
        env.httpd_error_log.ignore_recent(
            matches=[missing, r'.*express-nosuchmap.* cannot be opened.*'])


class TestProxyExpressWithoutProxy:

    # The module needs mod_proxy to do anything. Without it the
    # server does not start, rather than failing each request. Where
    # the module cannot even be loaded without mod_proxy, it is that
    # which stops the server.

    def _modules(self, env):
        with open(os.path.join(env.server_dir, 'conf', 'modules.conf')) as fd:
            lines = [line.strip() for line in fd]
        loads = [line for line in lines if line.startswith("LoadModule ")]
        proxy = [line for line in loads if line.split()[1] == "proxy_module"]
        express = [line for line in loads
                   if line.split()[1] == "proxy_express_module"]
        # what links to mod_proxy cannot load without it
        others = [line for line in loads
                  if not line.split()[1].startswith(("proxy", "lbmethod_"))]
        return others, proxy, express

    def _check(self, env, loads):
        map_dbm = _make_map(env, [f"test1.{env.http_tld}"])
        conf = os.path.join(env.gen_dir, 'express-noproxy.conf')
        with open(conf, 'w') as fd:
            fd.write("\n".join(loads + [
                f'ServerRoot "{env.server_dir}"',
                "ServerName localhost",
                f'ErrorLog "{env.gen_dir}/express-noproxy-error.log"',
                "ProxyExpressEnable On",
                f'ProxyExpressDBMFile "{map_dbm}"',
            ]) + "\n")
        return env.run([os.path.join(env.bin_dir, "httpd"),
                        "-d", env.server_dir, "-f", conf, "-t"])

    def test_proxy_16_060(self, env):
        _require_express(env)
        others, proxy, express = self._modules(env)
        env.require(proxy and express, "mod_proxy or mod_proxy_express "
                    "is not a shared module")
        # the same configuration with mod_proxy is fine
        r = self._check(env, others + proxy + express)
        assert r.exit_code == 0, r.stderr
        r = self._check(env, others + express)
        assert r.exit_code != 0, r.stderr
        assert "mod_proxy_express" in r.stderr \
            or "requires mod_proxy" in r.stderr, r.stderr


# Requests per measurement. The mapping used to add to the virtual host's
# ProxyPassReverse list on each request, which grew the server by 12MB or
# more in this many.
REQUESTS = 100000
# Growth below this is noise: malloc arenas, thread pools and so on.
LIMIT_KB = 4 * 1024


class _Backend:
    # Answers any request with a short 200. Each connection ends after
    # MAX_REQUESTS: what httpd keeps for the life of a backend connection
    # is not what this test measures.

    MAX_REQUESTS = 100

    def __init__(self, port):
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(64)
        self._sock.settimeout(0.5)
        self._done = False
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def stop(self):
        self._done = True
        self._thread.join(timeout=5)
        self._sock.close()

    def _accept(self):
        while not self._done:
            try:
                c, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,),
                             daemon=True).start()

    def _serve(self, c):
        data = b""
        try:
            for n in range(1, self.MAX_REQUESTS + 1):
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(65536)
                    if not chunk:
                        return
                    data += chunk
                data = data.split(b"\r\n\r\n", 1)[1]
                close = n == self.MAX_REQUESTS
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                          + (b"Connection: close\r\n" if close else b"")
                          + b"\r\nHello")
        except OSError:
            pass
        finally:
            c.close()


@pytest.mark.skipif(sys.platform == "win32", reason="needs ps")
@pytest.mark.skipif("TEST_ASAN" in os.environ,
                    reason="RSS is not a measure of memory use under ASan")
class TestProxyExpressMemory:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        _require_express(env)
        cls.ab = os.path.join(env.bin_dir, 'ab')
        env.require(os.path.isfile(cls.ab), "ab not available", dep="ab")
        # a backend outside httpd, so that only the proxy is measured
        port = env.http_port2 + 7
        backend = _Backend(port)
        cls.backend = f"http://127.0.0.1:{port}"
        cls.domain = f"mem.{env.http_tld}"
        map_dbm = _make_map(env, {cls.domain: cls.backend})

        conf = HttpdConf(env)
        conf.add([
            "ProxyExpressEnable On",
            f"ProxyExpressDBMFile {map_dbm}",
            # reuse backend connections rather than run out of ports
            f'<Proxy "{cls.backend}">',
            '    ProxySet ttl=60',
            '</Proxy>',
            # a fixed set of children, so that all growth stays measurable
            "MaxConnectionsPerChild 0",
            '<IfModule mpm_prefork_module>',
            '    StartServers 6',
            '    MinSpareServers 1',
            '    MaxSpareServers 6',
            '    ServerLimit 6',
            '    MaxRequestWorkers 6',
            '</IfModule>',
            '<IfModule !mpm_prefork_module>',
            '    StartServers 1',
            '    ServerLimit 1',
            '<IfModule !mpm_motorz_module>',
            '    ThreadsPerChild 25',
            '    MaxRequestWorkers 25',
            '    MinSpareThreads 1',
            '    MaxSpareThreads 25',
            '</IfModule>',
            '</IfModule>',
            # the client's connections last throughout, rather than leave
            # prefork children lingering on closed ones
            "MaxKeepAliveRequests 0",
        ])
        conf.add_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                       doc_root='htdocs/test1')
        # matches the map's value exactly, as the old code needed to grow
        conf.start_vhost(domains=[cls.domain], port=env.http_port)
        conf.add(f"ProxyPassReverse / {cls.backend}")
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        backend.stop()

    def _rss_kb(self, env):
        parent = env.read_pid_file()
        assert parent
        r = subprocess.run(["ps", "-A", "-o", "ppid=,rss="],
                           capture_output=True, text=True, check=True)
        sizes = [int(rss) for ppid, rss in
                 (line.split() for line in r.stdout.splitlines())
                 if int(ppid) == parent]
        assert sizes
        return sum(sizes)

    def _load(self, env, count):
        r = env.run([self.ab, "-q", "-k", "-n", str(count), "-c", "4",
                     "-H", f"Host: {self.domain}:{env.http_port}",
                     f"http://127.0.0.1:{env.http_port}/"])
        assert r.exit_code == 0, r.stderr
        assert re.search(rf"Complete requests:\s+{count}\b", r.stdout)
        assert re.search(r"Failed requests:\s+0\b", r.stdout), r.stdout
        assert re.search(r"Non-2xx responses", r.stdout) is None, r.stdout

    # without the change, the threads of a child add to one array unlocked
    @skip_not_backported(CHANGE, "mod_proxy_express reverse mapping")
    def test_proxy_16_070(self, env):
        # each run of ab may bring in children not used before
        for _ in range(3):
            self._load(env, 5000)
        before = self._rss_kb(env)
        self._load(env, REQUESTS)
        growth = self._rss_kb(env) - before
        assert growth < LIMIT_KB, \
            f"{REQUESTS} requests grew the children by {growth}kB"
