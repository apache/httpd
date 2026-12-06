import os
import re

import pytest

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
@pytest.mark.skipif(condition='STRESS_TEST' not in os.environ,
                    reason="STRESS_TEST not set in env")
@H2TestEnv.needs_h2load("1.41.0", reason="h2load misses --connect-to option")
class TestLoadReqHost:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        conf = H2Conf(env)
        # Concentrate every stream into a single child with many worker
        # threads, so they share one transaction-pool allocator.
        conf.add([
            '<IfModule mpm_event_module>',
            '  StartServers 1',
            '  ServerLimit 1',
            '  ThreadLimit 128',
            '  ThreadsPerChild 128',
            '  MaxRequestWorkers 128',
            '  MaxConnectionsPerChild 0',
            '</IfModule>',
            '<IfModule mpm_worker_module>',
            '  StartServers 1',
            '  ServerLimit 1',
            '  ThreadLimit 128',
            '  ThreadsPerChild 128',
            '  MaxRequestWorkers 128',
            '  MaxConnectionsPerChild 0',
            '</IfModule>',
        ])
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.https_port, doc_root="htdocs/test1")
        conf.add([
            '<Location "/">',
            '  Require host localhost',
            '</Location>',
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    # Many concurrent streams on few connections, each of which needs the
    # client's host name resolved for its access check. All requests must
    # be answered and no child process may terminate abnormally.
    @pytest.mark.parametrize("round", range(5))
    def test_h2_713_01(self, env, round):
        assert env.is_live()
        n = 200000
        child_exit = "exit " + "signal"
        log_pos = env.httpd_error_log.current_pos()
        args = [env.h2load, "-n", f"{n}", "-c", "8", "-m", "100",
                f"--connect-to=localhost:{env.https_port}",
                env.mkurl("https", "test1", "/001.html")]
        r = env.run(args)
        assert 0 == r.exit_code, f'{r}'
        r = env.h2load_status(r)
        with open(env.httpd_error_log.path) as fd:
            fd.seek(log_pos)
            recent = fd.read()
        # the client either is, or is not, 'localhost' in this setup; the
        # access check needs the name lookup in both cases.
        answered = r.results["h2load"]["status"]["2xx"] + \
            r.results["h2load"]["status"]["4xx"]
        assert not re.search(child_exit, recent), \
            [l for l in recent.splitlines() if child_exit in l]
        assert n == r.results["h2load"]["requests"]["done"], f'{r.results}'
        assert n == answered, f'{r.results}'
        assert 0 == r.results["h2load"]["status"]["5xx"], f'{r.results}'
