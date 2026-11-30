"""mod_proxy_hcheck's log messages never include the configured hcuri,
only the worker's base scheme://host:port -- so a health check configured
with e.g. "hcuri=/support" cannot be told apart from one with no hcuri at
all in the logs (PR 66042).
"""

import http.client
import os
import re
import time
import urllib.parse

import pytest

from pyhttpd.conf import HttpdConf
from pyhttpd.depends import needs_dependency

from .env import ProxyTestEnv


@needs_dependency("mod_proxy_hcheck", ProxyTestEnv.has_shared_module("proxy_hcheck"),
                  reason="mod_proxy_hcheck not available")
class TestHcheckLogUri:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env)
        conf.add([
            '<Proxy "balancer://hcheckuri">',
            f'    BalancerMember "http://127.0.0.1:{env.proxy_port}" '
            'hcmethod=GET hcuri=/hcheck-uri-marker hcinterval=1 hcfails=1',
            '</Proxy>',
            'ProxyPass "/hcu/" "balancer://hcheckuri/"',
        ])
        conf.install()
        # capture the log position *before* the restart: the health check
        # watchdog starts almost immediately and only ever logs the
        # DISABLING transition once, so reading current_pos() after the
        # restart can race past it and leave wait_for() waiting for a line
        # that already went by.
        TestHcheckLogUri.start_pos = env.httpd_error_log.current_pos()
        assert env.apache_restart() == 0

    def test_proxy_09_01_hcuri_is_logged(self, env):
        assert env.httpd_error_log.wait_for(
            re.compile(r'.*Health check DISABLING .*uri=/hcheck-uri-marker.*'),
            self.start_pos, timeout=10), \
            "expected a 'Health check DISABLING' log line naming the " \
            "configured hcuri (/hcheck-uri-marker), not just the worker's " \
            "base URL"
        # the health check's own (expected, deliberately provoked) connect
        # failures against the unused backend port
        env.httpd_error_log.ignore_recent(lognos=["AH00957"])


@needs_dependency("mod_proxy_hcheck", ProxyTestEnv.has_shared_module("proxy_hcheck"),
                  reason="mod_proxy_hcheck not available")
class TestHcheckMethodChange:
    """The health check request of a worker is rebuilt when its method is
    changed through the balancer-manager (in a pool cleared each time, not
    growing): each new method is the one used from then on.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env)
        conf.add([
            '<Proxy "balancer://hcuchange">',
            f'    BalancerMember "http://127.0.0.1:{env.http_port}" '
            'hcmethod=GET hcuri=/hcu-change hcinterval=1',
            '</Proxy>',
            'ProxyPass "/hcc/" "balancer://hcuchange/"',
            '<Location /balancer-manager>',
            '    SetHandler balancer-manager',
            '    Require all granted',
            '</Location>',
        ])
        conf.install()
        assert env.apache_restart() == 0

    def _request(self, env, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", env.http_port, timeout=10)
        try:
            headers = {"Host": f"127.0.0.1:{env.http_port}",
                       "Referer": f"http://127.0.0.1:{env.http_port}/balancer-manager"}
            if body is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            return r.status, r.read().decode(errors="replace")
        finally:
            conn.close()

    def _wait_requested(self, env, method, timeout=10):
        """Whether a health check with method is logged after the current
        end of the access log, within timeout.
        """
        log = os.path.join(env.server_logs_dir, "access_log")
        line = re.compile(rf'"{method} /+hcu-change HTTP/1\.0"')
        start = os.path.getsize(log) if os.path.isfile(log) else 0
        end = time.time() + timeout
        while time.time() < end:
            if os.path.isfile(log):
                with open(log) as f:
                    f.seek(start)
                    if line.search(f.read()):
                        return True
            time.sleep(0.2)
        return False

    def test_proxy_09_02_hcmethod_change(self, env):
        assert self._wait_requested(env, "GET"), \
            "the configured hcmethod was not used"
        worker = f"http://127.0.0.1:{env.http_port}"
        for method in ("HEAD", "GET", "HEAD"):
            status, page = self._request(env, "GET", "/balancer-manager")
            assert status == 200
            m = re.search(r"b=hcuchange&[^\"]*?nonce=([0-9a-fA-F-]+)", page)
            assert m, "no nonce for balancer://hcuchange"
            body = (f"b=hcuchange&w={urllib.parse.quote(worker, safe='')}"
                    f"&nonce={m.group(1)}&w_hm={method}")
            status, _ = self._request(env, "POST", "/balancer-manager", body)
            assert status == 200
            assert self._wait_requested(env, method), \
                f"the health check did not use the new hcmethod {method}"
