import os
import re

import pytest

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
@pytest.mark.skipif(condition='STRESS_TEST' not in os.environ,
                    reason="STRESS_TEST not set in env")
@H2TestEnv.needs_h2load("1.41.0", reason="h2load misses --connect-to option")
class TestLoadSsiMmap:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docs = os.path.join(env.server_docs_dir, "cgi", "ssi")
        os.makedirs(docs, exist_ok=True)
        with open(os.path.join(docs, "frag.inc"), "w") as fd:
            fd.write("fragment " * 30 + "\n")
        with open(os.path.join(docs, "many.html"), "w") as fd:
            fd.write("<html><body>\n")
            for i in range(10):
                fd.write("paragraph %d %s\n" % (i, "lorem ipsum " * 170))
                fd.write('<!--#include virtual="./frag.inc"-->\n')
            fd.write("</body></html>\n")
        conf = H2Conf(env, extras={
            f'cgi.{env.http_tld}': [
                'EnableMMAP on',
                'H2CopyFiles off',
                'AddOutputFilter INCLUDES .html',
                '<Location "/ssi">',
                '  Options +Includes',
                '</Location>',
            ],
        })
        # Concentrate every stream into a single child with many worker
        # threads.
        conf.add([
            '<IfModule mpm_event_module>',
            '  StartServers 1',
            '  ServerLimit 1',
            '  ThreadLimit 256',
            '  ThreadsPerChild 256',
            '  MaxRequestWorkers 256',
            '  MaxConnectionsPerChild 0',
            '</IfModule>',
            '<IfModule mpm_worker_module>',
            '  StartServers 1',
            '  ServerLimit 1',
            '  ThreadLimit 256',
            '  ThreadsPerChild 256',
            '  MaxRequestWorkers 256',
            '  MaxConnectionsPerChild 0',
            '</IfModule>',
        ])
        conf.add_vhost_cgi().install()
        assert env.apache_restart() == 0

    # A long run of requests for a filtered, memory-mapped page over a single
    # connection. Every request must be answered and neither the connection
    # nor a child process may be terminated abnormally.
    @pytest.mark.parametrize("round", range(2))
    def test_h2_714_01(self, env, round):
        assert env.is_live()
        n = 60000
        child_exit = "exit " + "signal"
        log_pos = env.httpd_error_log.current_pos()
        args = [env.h2load, "-n", f"{n}", "-c", "1", "-m", "1",
                f"--connect-to=localhost:{env.http_port}",
                env.mkurl("http", "cgi", "/ssi/many.html")]
        r = env.run(args)
        r = env.h2load_status(r)
        with open(env.httpd_error_log.path) as fd:
            fd.seek(log_pos)
            recent = fd.read()
        assert not re.search(child_exit, recent), \
            [l for l in recent.splitlines() if child_exit in l]
        assert 0 == r.exit_code, f'{r}'
        assert n == r.results["h2load"]["requests"]["done"], f'{r.results}'
        assert n == r.results["h2load"]["status"]["2xx"], f'{r.results}'
        assert n == r.results["h2load"]["requests"]["succeeded"], f'{r.results}'
