import os

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf

FIX = not_backported("gh-1317", "mod_ratelimit overflow checks")

SIZE = 16 * 1024


class TestRatelimit:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("ratelimit"),
                    "mod_ratelimit not available", dep="mod_ratelimit",
                    detected=f"no mod_ratelimit.so in {env.libexec_dir}")
        path = os.path.join(env.server_dir, "htdocs", "test1", "ratelimit.txt")
        with open(path, "w", newline="") as fd:
            fd.write("x" * SIZE)

    def get(self, env, rate, burst=None):
        lines = ["SetOutputFilter RATE_LIMIT", f"SetEnv rate-limit {rate}"]
        if burst is not None:
            lines.append(f"SetEnv rate-initial-burst {burst}")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": "\n".join(
                ['<Location "/ratelimit.txt">'] + lines + ["</Location>"]),
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        r = env.curl_get(env.mkurl("http", "test1", "/ratelimit.txt"))
        assert r.exit_code == 0, f"{r.stderr}"
        assert r.response["status"] == 200
        assert len(r.response["body"]) == SIZE
        return r.duration.total_seconds()

    # 16 KiB at 8 KiB/s
    def test_filters_014_01(self, env):
        assert self.get(env, 8) > 1

    # A burst covers the whole response
    def test_filters_014_02(self, env):
        assert self.get(env, 8, burst=512) < 1

    # The number of bytes does not fit in an int: no limit, instead of 8 KiB/s
    @pytest.mark.parametrize("rate", [
        "2097152",
        pytest.param("4194312", marks=FIX),
        pytest.param("4294967304", marks=FIX),
    ])
    def test_filters_014_03(self, env, rate):
        assert self.get(env, rate) < 1

    # The burst alone fits in an int, but not the burst and the first chunk
    @skip_not_backported("gh-1317", "mod_ratelimit overflow checks")
    def test_filters_014_04(self, env):
        assert self.get(env, 400, burst=2097151) < 1

    # The burst does not fit in an int: no burst, instead of 1 MiB
    @FIX
    def test_filters_014_05(self, env):
        assert self.get(env, 8, burst=4195328) > 1
