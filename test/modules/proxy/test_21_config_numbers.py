"""The numbers in ProxyPass/BalancerMember/ProxySet parameters and in the
mod_proxy directives have to be read as a whole, and ttl and ProxyTimeout
follow the documented time-interval syntax.
"""

import socket
import time

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf

from .env import TCPFaker

STRICT = not_backported("gh-PRNUM", "strict parsing of mod_proxy numbers")

INT32_MAX = 2 ** 31 - 1
INT32_MIN = -2 ** 31

BACKEND = "http://127.0.0.1:18081/"


def worker(param):
    return [f'ProxyPass "/a/" "{BACKEND}" {param}={{}}']


def balancer(param):
    return ['<Proxy "balancer://b">',
            f'    BalancerMember "{BACKEND}"',
            f'    ProxySet {param}={{}}',
            '</Proxy>']


# name: (config, an ordinary value, values accepted, values just refused)
INTEGERS = {
    "min": (worker("min"), 1, [0, INT32_MAX], [-1, INT32_MAX + 1]),
    "max": (worker("max"), 20, [0, INT32_MAX], [-1, INT32_MAX + 1]),
    "smax": (worker("smax"), 5, [0, INT32_MAX], [-1, INT32_MAX + 1]),
    "iobuffersize": (worker("iobuffersize"), 8192,
                     [0, 512, INT32_MAX], [-1, 511, INT32_MAX + 1]),
    "receivebuffersize": (worker("receivebuffersize"), 8192,
                          [0, 512, INT32_MAX], [-1, 511, INT32_MAX + 1]),
    "responsefieldsize": (worker("responsefieldsize"), 8192,
                          [0, INT32_MAX], [-1, INT32_MAX + 1]),
    "lbset": (worker("lbset"), 1, [0, 99], [-1, 100]),
    "failonstatus": (balancer("failonstatus"), 503, [100, 599], [99, 600]),
    "maxattempts": (balancer("maxattempts"), 3,
                    [0, INT32_MAX], [-1, INT32_MAX + 1]),
    "growth": (balancer("growth"), 5, [1, 100], [0, 101]),
    "ProxyReceiveBufferSize": (["ProxyReceiveBufferSize {}"], 8192,
                               [0, 512, INT32_MAX], [-1, 511, INT32_MAX + 1]),
    "ProxyIOBufferSize": (["ProxyIOBufferSize {}"], 8192,
                          [0, 512, INT32_MAX], [-1, 511, INT32_MAX + 1]),
    "ProxyMaxForwards": (["ProxyMaxForwards {}"], 15,
                         [INT32_MIN, -1, 0, INT32_MAX],
                         [INT32_MIN - 1, INT32_MAX + 1]),
    "BalancerGrowth": (["BalancerGrowth {}"], 5, [0, 1000], [-1, 1001]),
    "ProxyErrorOverride": (["ProxyErrorOverride On {}"], 503,
                           [400, 599], [399, 600]),
}

# the values just outside the limits which are accepted without the change
RANGE_UNCHECKED = [
    ("iobuffersize", INT32_MAX + 1),
    ("responsefieldsize", INT32_MAX + 1),
    ("ProxyIOBufferSize", INT32_MAX + 1),
    ("ProxyMaxForwards", INT32_MIN - 1),
    ("ProxyMaxForwards", INT32_MAX + 1),
]
# settings for which 0, what a value without digits reads as, is refused
NO_ZERO = ["failonstatus", "growth", "ProxyErrorOverride"]
TIMES = {
    "ttl": worker("ttl"),
    "ProxyTimeout": ["ProxyTimeout {}"],
}


def case(name, value, lacks):
    return pytest.param(name, value, marks=STRICT if lacks else (),
                        id=f"{name}-{value}")


def lines(name, value):
    config = TIMES[name] if name in TIMES else INTEGERS[name][0]
    return [line.replace("{}", str(value)) for line in config]


class TestProxyConfigNumbers:

    @pytest.mark.parametrize("name, value", [
        case(name, value, False)
        for name, (_, usual, valid, _) in INTEGERS.items()
        for value in [usual, f"00{usual}"] + valid
        # a status code has to start with a digit
        + ([] if name == "ProxyErrorOverride" else [f"+{usual}"])
    ] + [
        case(name, value, False)
        for name in TIMES
        for value in [1, 120, "120s", "2000ms", "5min", "1h"]
    ])
    def test_proxy_21_001_valid(self, env, name, value):
        r = env.configtest(lines(name, value))
        assert r.exit_code == 0, r.stderr

    # not a whole number: without the change, the number at the start is used
    # and a value without one is taken as 0
    @pytest.mark.parametrize("name, value", [
        case(name, value, value != "abc" or name not in NO_ZERO)
        for name, (_, usual, _, _) in INTEGERS.items()
        for value in [f"{usual}abc", f"{usual}k", f"{usual}.5", "abc"]
    ] + [
        case(name, value, value != "abc")
        for name in TIMES
        for value in ["120abc", "120k", "1.5", "abc"]
    ])
    def test_proxy_21_002_not_a_number(self, env, name, value):
        r = env.configtest(lines(name, value))
        assert r.exit_code != 0, f"{value} was accepted"

    # 2^32 + n must not mean n
    @pytest.mark.parametrize("name, value", [
        case(name, 2 ** 32 + usual, True)
        for name, (_, usual, _, _) in INTEGERS.items()
    ] + [
        case(name, 10 ** 20, False) for name in TIMES
    ])
    def test_proxy_21_003_too_large(self, env, name, value):
        r = env.configtest(lines(name, value))
        assert r.exit_code != 0, f"{value} was accepted"

    @pytest.mark.parametrize("name, value", [
        case(name, value, (name, value) in RANGE_UNCHECKED)
        for name, (_, _, _, invalid) in INTEGERS.items()
        for value in invalid
    ] + [
        case(name, value, value == "500ms")
        for name in TIMES
        for value in [0, -1, "500ms"]
    ])
    def test_proxy_21_004_out_of_range(self, env, name, value):
        r = env.configtest(lines(name, value))
        assert r.exit_code != 0, f"{value} was accepted"

    # loadfactor is the one which takes a fraction
    @pytest.mark.parametrize("value, valid", [
        ("1", True), ("1.5", True), ("50.25", True), ("100", True),
        ("0", False), ("0.5", False), ("101", False), ("-1", False),
        ("nan", False), ("inf", False), ("abc", False),
        pytest.param("50abc", False, marks=STRICT),
        pytest.param("1,5", False, marks=STRICT),
    ])
    def test_proxy_21_005_loadfactor(self, env, value, valid):
        r = env.configtest([f'ProxyPass "/a/" "{BACKEND}" loadfactor={value}'])
        if valid:
            assert r.exit_code == 0, r.stderr
        else:
            assert r.exit_code != 0, f"{value} was accepted"


class _KeepAliveBackend(TCPFaker):
    """Serves any number of requests on each connection, counting the
    connections; a path with "sleep" is answered after 3 seconds."""

    threaded = True
    connections = 0

    def _handle_connection(self, c, read_buffer):
        self.connections += 1
        c.settimeout(0.5)
        data = b""
        while not self._done:
            try:
                chunk = c.recv(read_buffer)
            except socket.timeout:
                continue
            except OSError:
                return
            if not chunk:
                return
            data += chunk
            if b"\r\n\r\n" not in data:
                continue
            if b"sleep" in data.split(b"\r\n", 1)[0]:
                time.sleep(3)
            data = b""
            try:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHello")
            except OSError:
                return


class TestProxyConfigTimes:
    """The unit of a time-interval is not dropped: "1min" is a minute, not a
    second."""

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        cls.backend = _KeepAliveBackend("127.0.0.1", 0)
        cls.backend.start()
        conf = HttpdConf(env)
        # one child, so that both requests use the same connection pool
        conf.add([
            '<IfModule !mpm_prefork_module>',
            '<IfModule !mpm_winnt_module>',
            '    StartServers 1',
            '    ServerLimit 1',
            '    ThreadsPerChild 25',
            '    MaxRequestWorkers 25',
            '    MinSpareThreads 1',
            '    MaxSpareThreads 25',
            '</IfModule>',
            '</IfModule>',
            'ProxyTimeout 1min',
            f'ProxyPass "/ttl/" "http://127.0.0.1:{cls.backend.port}/" '
            f'smax=0 ttl=1min',
        ])
        conf.install()
        assert env.apache_restart() == 0
        yield
        cls.backend.stop()

    def url(self, env, path):
        return f"http://127.0.0.1:{env.http_port}{path}"

    # skipped without the change: the timeout would be in the error log
    @skip_not_backported("gh-PRNUM", "units in ProxyTimeout")
    def test_proxy_21_006_proxy_timeout_unit(self, env):
        r = env.curl_get(self.url(env, "/ttl/sleep"),
                         options=['--max-time', '20'])
        assert r.response["status"] == 200, "timed out before ProxyTimeout"

    @STRICT
    def test_proxy_21_007_ttl_unit(self, env):
        if env.mpm_module == "mpm_prefork":
            pytest.skip("no shared connection pool with prefork")
        assert env.curl_get(self.url(env, "/ttl/")).response["status"] == 200
        connections = self.backend.connections
        # an idle connection older than ttl is not used again
        time.sleep(2)
        assert env.curl_get(self.url(env, "/ttl/")).response["status"] == 200
        assert self.backend.connections == connections
