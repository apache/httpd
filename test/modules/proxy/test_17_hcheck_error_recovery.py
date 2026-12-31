"""A worker driven into PROXY_WORKER_IN_ERROR by an ordinary failed proxy
request (not by a failing health check) must still recover once its health
check starts passing again, instead of staying stuck until something else
retries it (BZ 66302).
"""

import re

import pytest

from pyhttpd.conf import HttpdConf
from pyhttpd.depends import needs_dependency

from .env import ProxyTestEnv, TCPFaker


@needs_dependency("mod_proxy_hcheck", ProxyTestEnv.has_shared_module("proxy_hcheck"),
                  reason="mod_proxy_hcheck not available")
class TestHcheckErrorRecovery:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        cls.faker = TCPFaker(env.http_addr, env.http_port2)
        cls.faker.start()
        conf = HttpdConf(env)
        conf.add([
            '<Proxy "balancer://hcrecover">',
            f'    BalancerMember "http://{env.http_addr}:{env.http_port2}" '
            'hcmethod=GET hcinterval=1 hcfails=100 hcpasses=2 retry=3600',
            '    ProxySet forcerecovery=Off',
            '</Proxy>',
            'ProxyPass "/hcr/" "balancer://hcrecover/"',
        ])
        conf.install()
        assert env.apache_restart() == 0
        yield
        cls.faker.stop()

    def _get(self, env):
        return env.curl_get(f"http://{env.http_addr}:{env.http_port}/hcr/x")

    def test_proxy_17_01_worker_recovers_after_traffic_error_once_hcheck_passes(self, env):
        # retry=3600 and forcerecovery=Off rule out the other two recovery
        # paths; hcfails=100 keeps the health check's own probe from ever
        # reaching HC_FAILED. Only a passing health check (hcpasses=2) can
        # recover the worker here.
        r = self._get(env)
        assert r.response['status'] == 200

        self.faker.stop()
        r = self._get(env)
        assert r.response['status'] in [502, 503]

        start_pos = env.httpd_error_log.current_pos()
        self.faker = TCPFaker(env.http_addr, env.http_port2)
        self.faker.start()
        assert env.httpd_error_log.wait_for(
            re.compile(r'.*Health check ENABLING.*'),
            start_pos, timeout=10), \
            "health check never reported the worker healthy again"

        r = self._get(env)
        assert r.response['status'] == 200, \
            "worker did not recover after its health check started " \
            "passing again"
        env.httpd_error_log.ignore_recent(
            lognos=["AH00957", "AH00959", "AH01114"])
