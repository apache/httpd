import sys
import time

import pytest

from pyhttpd.conf import HttpdConf

from .test_002_restarts import ChildDynamics


@pytest.mark.skipif(sys.platform == "win32",
                    reason="graceful child reclaim is a unix-MPM path")
class TestPrivsepChildReclaim:
    """A graceful reload reclaims the previous generation's children.

    The parent decides which child to reclaim from its own private table
    rather than the child-writable scoreboard; this is the behaviour that
    protects.  The test cannot tamper with the scoreboard, so it checks the
    observable result: every generation-0 child the parent started is also
    stopped once the reload has drained, the next generation takes over, and
    the server keeps serving.  The started/stopped records are read from
    mpm_event's log, so the test runs on that MPM; the reclaim and reap code
    it exercises is shared by the unix MPMs.
    """

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        if env.mpm_module != "mpm_event":
            pytest.skip("needs mpm_event's child lifecycle log")
        conf = HttpdConf(env, extras={"base": """
            StartServers            2
            ServerLimit             4
            ThreadLimit             8
            ThreadsPerChild         8
            MinSpareThreads         1
            MaxSpareThreads         100
            MaxRequestWorkers       32
            MaxConnectionsPerChild  0
            LogLevel mpm_event:trace6
        """})
        conf.add_vhost_test1()
        conf.install()
        env.httpd_error_log.add_ignored_lognos(["AH01239", "AH01243"])
        env.httpd_error_log.clear_log()
        assert env.apache_restart() == 0

    def get(self, env, when):
        r = env.curl_get(env.mkurl("http", "test1", "/"),
                         options=["--max-time", "10"])
        assert r.exit_code == 0, f"no answer {when}: {r.stderr}"
        assert r.response["status"] == 200, f"bad status {when}"

    def _gen_pids(self, env, gen, action):
        cd = ChildDynamics(env)
        return {c["pid"] for c in cd.changes
                if c["gen"] == gen and c["action"] == action}

    def test_core_020_01_graceful_reclaim(self, env):
        self.get(env, "before the reload")
        assert env.apache_reload() == 0
        # the previous generation drains and is reclaimed; wait for it
        started = stopped = set()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            started = self._gen_pids(env, 0, "started")
            stopped = self._gen_pids(env, 0, "stopped")
            if started and started == stopped:
                break
            time.sleep(0.2)
        assert started, "no generation-0 children were started"
        assert started == stopped, \
            f"generation-0 not reclaimed: started {started}, stopped {stopped}"
        # the next generation has taken over the slots and the server serves
        assert self._gen_pids(env, 1, "started"), \
            "the new generation started no children"
        self.get(env, "after the graceful reload")
        env.apache_stop()
