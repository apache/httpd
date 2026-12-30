"""Watchdog callbacks must not allocate from pconf or the process pool at
run time: other threads of the child use them too, without a common lock
(balancers' workers arrays grow in pconf from mod_proxy_beacon and the
balancer-manager), and children crashed on the corrupted pool.

mod_aptest's aptest-pool-probe tells how many bytes something else took from
either pool in its child since child_init.

Nor must mod_proxy_hcheck's own pool grow when health checks are changed
through the balancer-manager: the probe tells about that pool too.
"""

import http.client
import re
import time
import urllib.parse

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf
from pyhttpd.depends import needs_dependency

from .env import ProxyTestEnv

# One child where the MPM has threads, so that the probes reach the
# watchdog's; a few under prefork, which must not reach MaxRequestWorkers.
# mpm_winnt has one child already and none of these directives.
CONFIG = [
    'Define APTEST_POOL_PROBE',
    '<IfModule mpm_prefork_module>',
    '    StartServers 2',
    '    MinSpareServers 1',
    '    MaxSpareServers 4',
    '    MaxRequestWorkers 4',
    '</IfModule>',
    '<IfModule !mpm_prefork_module>',
    '<IfModule !mpm_winnt_module>',
    '    StartServers 1',
    '    ServerLimit 1',
    '<IfModule !mpm_motorz_module>',
    '    ThreadsPerChild 25',
    '    MaxRequestWorkers 25',
    '    MinSpareThreads 1',
    '    MaxSpareThreads 25',
    '</IfModule>',
    '</IfModule>',
    '</IfModule>',
    '<Location "/pool-probe">',
    '    SetHandler aptest-pool-probe',
    '</Location>',
]


def start(env, lines):
    conf = HttpdConf(env)
    conf.add(CONFIG)
    conf.add(lines)
    conf.install()
    pos = env.httpd_error_log.current_pos()
    assert env.apache_restart() == 0
    return pos


def log_lines(env, pos):
    with open(env.httpd_error_log.path, errors="replace") as fd:
        fd.seek(pos)
        return fd.readlines()


def wait_pids(env, pos, pattern, count, timeout=15):
    """The pids of the first count lines matching pattern."""
    rx = re.compile(r'.*\[pid (\d+)[:\]].*' + pattern)
    deadline = time.time() + timeout
    while time.time() < deadline:
        pids = [m.group(1) for m in map(rx.match, log_lines(env, pos)) if m]
        if len(pids) >= count:
            return pids[:count]
        time.sleep(0.2)
    return None


def probe_all(env, pos, pid):
    """{pool: bytes} something else took from each pool the probe watches in
    child pid ("pconf", "process", and "hcheck" with mod_proxy_hcheck).  Any
    value but 0 means something did: a negative or very large one means the
    pool moved to another block because of it."""
    rx = re.compile(r'.*\[pid ' + pid + r'[:\]].*aptest-pool-probe: (.*)')
    for _ in range(50):
        r = env.curl_get(env.mkurl("http", "test1", "/pool-probe"))
        if r.response and r.response["status"] == 501:
            pytest.skip("APR pool debugging: allocations are not contiguous")
        assert r.response and r.response["status"] == 200, r
        for line in log_lines(env, pos):
            m = rx.match(line)
            if m:
                return {k: int(v) for k, v
                        in re.findall(r'(\w+)=(-?\d+)', m.group(1))}
    pytest.fail(f"no probe reached the watchdog's child, pid {pid}")


def probe(env, pos, pid):
    """(pconf, process) of probe_all()."""
    deltas = probe_all(env, pos, pid)
    return deltas["pconf"], deltas["process"]


def measure(env, lines, pattern, count):
    """Pool deltas in the child that logged pattern count times."""
    if env.mpm_module == "mpm_prefork":
        # A prefork child with watchdog threads (mod_proxy_hcheck's is always
        # there) can crash in its exit cleanup on stop: often enough to make
        # these tests noise.
        pytest.skip("prefork children with watchdog threads can crash on stop")
    pos = start(env, lines)
    pids = wait_pids(env, pos, pattern, count)
    assert pids, f"never logged {count} times: {pattern}"
    assert len(set(pids)) == 1, pids
    return probe(env, pos, pids[0])


HCHECK_MEMBERS = 20    # past the 16 buckets a hash starts with: it grows


@needs_dependency("mod_proxy_hcheck", ProxyTestEnv.has_shared_module("proxy_hcheck"),
                  reason="mod_proxy_hcheck not available")
class TestHcheckPools:

    @not_backported("9faada15d6", "mod_proxy_hcheck allocating from pconf at run time",
                    backported_in="2.4.73")
    def test_proxy_14_01_hcheck(self, env):
        lines = ['LogLevel proxy_hcheck:debug', '<Proxy "balancer://hcpool">']
        lines += [f'    BalancerMember "http://127.0.0.1:{env.http_port}/m{i:02d}/" '
                  'hcmethod=TCP hcinterval=1' for i in range(HCHECK_MEMBERS)]
        lines += ['</Proxy>']
        pconf, process = measure(env, lines, r'AH03248: Creating hc worker',
                                 HCHECK_MEMBERS)
        assert (pconf, process) == (0, 0), \
            f"pconf {pconf}, process pool {process} bytes taken by the health checks"

    def _manager(self, env, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", env.http_port, timeout=10)
        try:
            headers = {"Host": f"127.0.0.1:{env.http_port}",
                       "Referer": f"http://127.0.0.1:{env.http_port}/balancer-manager"}
            if body is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request("GET" if body is None else "POST", "/balancer-manager",
                         body=body, headers=headers)
            r = conn.getresponse()
            return r.status, r.read().decode(errors="replace")
        finally:
            conn.close()

    @not_backported("gh-1133", "mod_proxy_hcheck growing its pool at each health check change",
                    backported_in="2.4.73")
    def test_proxy_14_03_hcheck_changes(self, env):
        # mod_proxy_hcheck's pool does not grow when the health check method
        # or URI of a worker changes through the balancer-manager: the
        # request rebuilt for each change goes to a pool of the worker's own.
        if env.mpm_module == "mpm_prefork":
            pytest.skip("prefork children with watchdog threads can crash on stop")
        members = 4
        changes = 2 * members  # the first change of a worker, then the next
        checking = r'Checking balancer://hcchange worker'
        worker = f"http://127.0.0.1:{env.http_port}/c%d/"
        lines = ['LogLevel proxy_hcheck:trace3', '<Proxy "balancer://hcchange">']
        lines += [f'    BalancerMember "{worker % i}" '
                  'hcmethod=GET hcuri=/hcc hcinterval=100ms'
                  for i in range(members)]
        lines += [
            '</Proxy>',
            '<Location /balancer-manager>',
            '    SetHandler balancer-manager',
            '    Require all granted',
            '</Location>',
        ]
        pos = start(env, lines)
        pids = wait_pids(env, pos, r'AH03248: Creating hc worker', members)
        assert pids, "the hc workers were not all created"
        assert len(set(pids)) == 1, pids
        pid = pids[0]
        # The watchdog logs the next check once the last hc worker is done.
        assert wait_pids(env, env.httpd_error_log.current_pos(), checking, 1)
        pos = env.httpd_error_log.current_pos()
        if "hcheck" not in probe_all(env, pos, pid):
            pytest.fail("mod_aptest's probe found no mod_proxy_hcheck pool")

        # Checks alone take nothing.
        assert wait_pids(env, env.httpd_error_log.current_pos(), checking,
                         2 * members)
        hcheck = probe_all(env, env.httpd_error_log.current_pos(), pid)["hcheck"]
        assert hcheck == 0, f"{hcheck} bytes taken by the health checks"

        for i in range(changes):
            # Each change flips the worker's method too (to HEAD at its first
            # change, back to GET at its second): 2.4.x rebuilds the request
            # on a method change only.
            method = 'GET' if (i // members) % 2 else 'HEAD'
            status, page = self._manager(env)
            assert status == 200
            m = re.search(r"b=hcchange&[^\"]*?nonce=([0-9a-fA-F-]+)", page)
            assert m, "no nonce for balancer://hcchange"
            w = urllib.parse.quote(worker % (i % members), safe='')
            body = (f"b=hcchange&w={w}&nonce={m.group(1)}&w_hu=/hcc-{i}"
                    f"&w_hm={method}")
            pos = env.httpd_error_log.current_pos()
            status, _ = self._manager(env, body)
            assert status == 200
            # Each change rebuilt on its own, not along with the next one.
            assert wait_pids(env, pos, r'AH03311: Updating hc worker', 1), \
                f"change {i} of the health check not applied"
        # The watchdog logs the next check once the last rebuild is done.
        assert wait_pids(env, env.httpd_error_log.current_pos(), checking, 1)
        hcheck = probe_all(env, env.httpd_error_log.current_pos(), pid)["hcheck"]
        assert hcheck == 0, \
            f"{hcheck} bytes taken by {changes} changes of the health checks"


@needs_dependency("mod_proxy_beacon", ProxyTestEnv.has_shared_module("proxy_beacon"),
                  reason="mod_proxy_beacon not available")
class TestBeaconPools:

    @not_backported("6e5c70b9d8", "mod_proxy_beacon allocating from the process pool",
                    backported_in="2.4.73")
    def test_proxy_14_02_beacon_inherited_listen(self, env):
        # No address: it is taken from the server's listener.
        lines = [
            'ProxyBeaconListen',
            'ProxyBeaconBalancer bpool',
            'ProxyBeaconSecret test-pools-shared-secret',
            '<Proxy "balancer://bpool">',
            '    ProxySet growth=5',
            '</Proxy>',
        ]
        pconf, process = measure(env, lines, r'AH10570: mod_proxy_beacon: listening', 1)
        assert (pconf, process) == (0, 0), \
            f"pconf {pconf}, process pool {process} bytes taken by the beacon"


@needs_dependency("mod_proxy_hcheck", ProxyTestEnv.has_shared_module("proxy_hcheck"),
                  reason="mod_proxy_hcheck not available")
@needs_dependency("mod_info", ProxyTestEnv.has_shared_module("info"),
                  reason="mod_info not available")
class TestWatchdogChildInit:

    @not_backported("039706610c", "mod_watchdog's child_init running before mod_proxy_balancer's",
                    backported_in="2.4.72")
    def test_proxy_14_04_balancers_before_watchdogs(self, env):
        # mod_watchdog's child_init starts the watchdog threads, whose
        # callbacks (mod_proxy_hcheck's, mod_proxy_beacon's) walk the
        # balancers, hcheck's as soon as it starts: the balancers' child_init
        # must have run first.
        conf = HttpdConf(env)
        conf.add([
            '<Location "/server-info">',
            '    SetHandler server-info',
            '    Require local',
            '</Location>',
            '<Proxy "balancer://wdorder">',
            f'    BalancerMember "http://127.0.0.1:{env.http_port}/" '
            'hcmethod=TCP hcinterval=5',
            '</Proxy>',
        ])
        conf.install()
        assert env.apache_restart() == 0
        r = env.curl_get(f"http://127.0.0.1:{env.http_port}/server-info?hooks")
        assert r.response and r.response["status"] == 200, r
        body = r.response["body"].decode("latin-1")
        m = re.search(r"<strong>Child Init:</strong>(.*?)</tt>", body, re.S)
        assert m, "no Child Init hooks in /server-info?hooks"
        order = re.findall(r'href="\?([^"]+\.c)"', m.group(1))
        assert "mod_watchdog.c" in order and "mod_proxy_balancer.c" in order, order
        assert order.index("mod_proxy_balancer.c") < order.index("mod_watchdog.c"), \
            f"watchdogs start before the balancers are initialized: {order}"
