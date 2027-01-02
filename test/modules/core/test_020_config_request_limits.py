import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


SIZE_LIMITS = ["LimitRequestLine", "LimitRequestFieldSize"]
REQUEST_LIMITS = SIZE_LIMITS + ["LimitRequestFields"]
RANGE_LIMITS = ["MaxRanges", "MaxRangeOverlaps", "MaxRangeReversals"]
# Exercise each argument of LimitInternalRecursion.
POSITIVE_LIMITS = RANGE_LIMITS + ["LimitInternalRecursion", "LimitInternalRecursion 10"]
COUNT_LIMITS = ["LimitRequestFields"] + POSITIVE_LIMITS
DIRECTIVES = SIZE_LIMITS + COUNT_LIMITS
STRICT = not_backported("gh-1286", "strict parsing of request limits")


class TestConfigRequestLimits:

    def check_config(self, env, directive, value):
        conf = HttpdConf(env)
        conf.add(f"{directive} {value}")
        conf.add_vhost_test1()
        conf.install()
        return env.run([os.path.join(env.bin_dir, 'httpd'),
                        "-t", "-d", env.server_dir,
                        "-f", os.path.join(env.server_dir, 'conf', 'httpd.conf')])

    @pytest.mark.parametrize("directive, value", [
        (d, v) for d in DIRECTIVES for v in ["1", "123", "00123", "+10"]
    ] + [
        (d, "2147483647") for d in COUNT_LIMITS
    ] + [
        (d, v) for d in SIZE_LIMITS for v in ["512b", "512B", "8k", "8K",
                                             "2m", "2M", "1g", "1G",
                                             "2147483645", "2147483645b"]
    ])
    def test_core_020_001(self, env, directive, value):
        r = self.check_config(env, directive, value)
        assert r.exit_code == 0, f"{r.stderr}"

    @pytest.mark.parametrize("directive, value", [
        (d, v) for d in REQUEST_LIMITS for v in ["0", "-0"]
    ] + [
        (d, "0k") for d in SIZE_LIMITS
    ])
    def test_core_020_002(self, env, directive, value):
        r = self.check_config(env, directive, value)
        assert r.exit_code == 0, f"{r.stderr}"

    @pytest.mark.parametrize("directive", RANGE_LIMITS)
    @pytest.mark.parametrize("value", ["none", "default", "unlimited", "NoNe",
                                       "DEFAULT", "Unlimited"])
    def test_core_020_003(self, env, directive, value):
        r = self.check_config(env, directive, value)
        assert r.exit_code == 0, f"{r.stderr}"

    # These values were already rejected by atoi() followed by the range check.
    @pytest.mark.parametrize("directive, value", [
        (d, "-1") for d in DIRECTIVES
    ] + [
        (d, v) for d in POSITIVE_LIMITS
        for v in ["0", "-0", "abc", "abc123", "0x10", "+", "-", "k"]
    ])
    def test_core_020_004(self, env, directive, value):
        r = self.check_config(env, directive, value)
        assert r.exit_code != 0, f"{value} was accepted"
        if directive.startswith("LimitInternalRecursion"):
            # Older servers did not name the directive in this message.
            assert "recursion limit" in r.stderr, f"{r.stderr}"
        else:
            assert directive.lower() in r.stderr.lower(), f"{r.stderr}"

    # atoi() ignored trailing characters (including suffixes) and returned
    # zero for non-numbers.
    # The large decimal values typically wrap to zero or one (or saturate at
    # INT_MAX on some platforms); a libc that rejects them already may XPASS.
    @pytest.mark.parametrize("directive, value", [
        pytest.param(d, v, marks=STRICT) for d in DIRECTIVES
        for v in ["1OO", "123abc", "12.3", "1kb", '"10 "',
                  "4294967297", "2g", "8589934593g"]
    ] + [
        pytest.param(d, v, marks=STRICT) for d in REQUEST_LIMITS
        for v in ["abc", "abc123", "0x10", "+", "-", "k", "4294967296"]
    ] + [
        pytest.param(d, v, marks=STRICT) for d in COUNT_LIMITS
        for v in ["1b", "1B", "1k", "1K", "1m", "1M", "1g", "1G"]
    ])
    def test_core_020_005(self, env, directive, value):
        r = self.check_config(env, directive, value)
        assert r.exit_code != 0, f"{value} was accepted"
        assert directive.split()[0].lower() in r.stderr.lower(), f"{r.stderr}"

    @STRICT
    def test_core_020_006(self, env):
        conf = HttpdConf(env)
        conf.add("LimitRequestFieldSize 8k")
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

        url = env.mkurl("http", "test1", "/006/006.css")
        r = env.curl_get(url, options=["--http1.1", "-H", "x: " + "a" * 8189])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200, f"{r}"
        r = env.curl_get(url, options=["--http1.1", "-H", "x: " + "a" * 8191])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 400, f"{r}"

    # atoi() accepted these values above the new size limit.
    @STRICT
    @pytest.mark.parametrize("directive", SIZE_LIMITS)
    @pytest.mark.parametrize("value", ["2147483646", "2147483647",
                                       "2147483646b", "+02147483647B"])
    def test_core_020_007(self, env, directive, value):
        r = self.check_config(env, directive, value)
        assert r.exit_code != 0, f"{value} was accepted"
        assert directive in r.stderr, f"{r.stderr}"
        assert "2147483645 bytes" in r.stderr, f"{r.stderr}"
