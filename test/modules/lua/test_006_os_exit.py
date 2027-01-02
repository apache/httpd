import textwrap
import time
from threading import Thread

import pytest

from pyhttpd.conf import HttpdConf


# os.exit() in a script would end the child process, and with it every
# other request the child is serving. It raises a Lua error instead.
class TestOsExit:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        env.require(env.has_shared_module("lua"), "mod_lua not built",
                    dep="mod_lua")
        # a single child, so that all requests share the process
        threads = """
            StartServers            1
            ServerLimit             1
            ThreadsPerChild         8
            MinSpareThreads         1
            MaxSpareThreads         8
            MaxRequestWorkers       8
        """
        conf = HttpdConf(env, extras={
            'base': textwrap.dedent(f"""
            <IfModule mpm_event_module>
            {threads}
            </IfModule>
            <IfModule mpm_worker_module>
            {threads}
            </IfModule>
            <Directory "{env.server_docs_dir}/test1/lua">
                SetHandler lua-script
            </Directory>
            """),
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def test_lua_006_01_os_exit_is_an_error(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/lua/exit.lua"))
        assert r.response, r
        assert r.response["status"] == 500, r.response
        assert b"os.exit()" in r.response["body"]
        r = env.curl_get(env.mkurl("http", "test1", "/lua/slow.lua"))
        assert r.response["status"] == 200, r.response
        env.httpd_error_log.ignore_recent(lognos=["AH01471"])

    def test_lua_006_02_other_requests_survive(self, env):
        results = []

        def slow():
            results.append(env.curl_get(env.mkurl("http", "test1",
                                                  "/lua/slow.lua")))

        workers = [Thread(target=slow) for _ in range(3)]
        for t in workers:
            t.start()
        time.sleep(0.3)
        r = env.curl_get(env.mkurl("http", "test1", "/lua/exit.lua"))
        assert r.response, r
        assert r.response["status"] == 500, r.response
        for t in workers:
            t.join()
        assert len(results) == 3
        for r in results:
            assert r.exit_code == 0, r
            assert r.response["status"] == 200, r.response
            assert r.response["body"].decode().endswith("done\n")
        env.httpd_error_log.ignore_recent(lognos=["AH01471"])
