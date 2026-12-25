import os

import pytest

from pyhttpd.conf import HttpdConf


class TestBufferedLogs:

    @pytest.mark.parametrize("buffered", ["Off", "On"])
    def test_core_022_01_entries(self, env, buffered):
        log_file = os.path.join(env.gen_dir, f"access_{buffered.lower()}.log")
        if os.path.isfile(log_file):
            os.remove(log_file)
        conf = HttpdConf(env)
        conf.add([
            f"BufferedLogs {buffered}",
            f'CustomLog "{log_file}" "%q"',
        ])
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

        # short ones, and one which is larger than the buffer
        queries = [f"?entry={i}" for i in range(20)] + ["?" + "x" * 5000]
        for q in queries:
            r = env.curl_get(env.mkurl("https", "test1", f"/index.html{q}"))
            assert r.response["status"] == 200, f"{r}"
        assert env.apache_stop() == 0

        with open(log_file) as fd:
            entries = fd.read().splitlines()
        # each child process has its own buffer
        assert sorted(e for e in entries if e) == sorted(queries)
