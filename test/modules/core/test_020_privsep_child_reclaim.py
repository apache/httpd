import sys
import time

import pytest

from pyhttpd.conf import HttpdConf

from .test_002_restarts import ChildDynamics


@pytest.mark.skipif(sys.platform == "win32",
                    reason="graceful child reclaim is a unix-MPM path")
class TestPrivsepChildReclaim:
    """A graceful reload reclaims the previous generation and reuses its slots.

    The parent picks which child to reclaim from its own private table, not the
    child-writable scoreboard; that is the protecting behaviour.  Unable to
    tamper with the scoreboard, the test checks the observable result: every
    generation-0 child started is also stopped once the reload drains, and the
    slots they held are taken over by generation 1 (ServerLimit == StartServers
    leaves no spare slot).  Records come from mpm_event's log, so the test runs
    there; the reclaim/reap code it exercises is shared across the unix MPMs.
    """

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        if env.mpm_module != "mpm_event":
            pytest.skip("needs mpm_event's child lifecycle log")
        # ServerLimit == StartServers leaves no spare slot, so the next
        # generation can only start in a slot the previous one has vacated.
        conf = HttpdConf(env, extras={"base": """
            StartServers            2
            ServerLimit             2
            ThreadLimit             8
            ThreadsPerChild         8
            MinSpareThreads         1
            MaxSpareThreads         100
            MaxRequestWorkers       16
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

    def _changes(self, env, gen, action):
        cd = ChildDynamics(env)
        return [c for c in cd.changes
                if c["gen"] == gen and c["action"] == action]

    def test_core_020_01_graceful_reclaim(self, env):
        self.get(env, "before the reload")
        assert env.apache_reload() == 0
        # Wait for generation 0 to drain and generation 1 to take over.
        g0_started, g0_stopped, g1_started = [], [], []
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            g0_started = self._changes(env, 0, "started")
            g0_stopped = self._changes(env, 0, "stopped")
            g1_started = self._changes(env, 1, "started")
            if (g0_started
                    and {c["pid"] for c in g0_started} == {c["pid"] for c in g0_stopped}
                    and g1_started):
                break
            time.sleep(0.2)
        # every generation-0 child the parent started was reclaimed
        assert g0_started, "no generation-0 children were started"
        assert {c["pid"] for c in g0_started} == {c["pid"] for c in g0_stopped}, \
            "generation-0 was not fully reclaimed"
        # the next generation reuses a slot the previous one vacated
        assert g1_started, "the new generation started no children"
        g0_slots = {c["child_no"] for c in g0_started}
        g1_slots = {c["child_no"] for c in g1_started}
        assert g1_slots <= g0_slots, \
            f"new generation used a slot the old one never held: g0 {g0_slots}, g1 {g1_slots}"
        assert g0_slots & g1_slots, \
            f"no slot was reclaimed and reused across generations: g0 {g0_slots}, g1 {g1_slots}"
        self.get(env, "after the graceful reload")
        env.apache_stop()
