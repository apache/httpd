import json
import os

import pytest

from pyhttpd.conf import HttpdConf


class TestLogJson:

    LOG = "json_log"

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("log_json"), "mod_log_json not built",
                    dep="mod_log_json")
        conf = HttpdConf(env)
        conf.add(f"CustomLog logs/{cls.LOG} %^JS")
        conf.install()
        assert env.apache_restart() == 0

    def log_path(self, env):
        return os.path.join(env.server_logs_dir, self.LOG)

    def get(self, env, path, options=None):
        """A request and its line in the log."""
        r = env.curl_get(f"http://127.0.0.1:{env.http_port}{path}",
                         options=options)
        assert r.exit_code == 0, f"{r}"
        # the line is written after the response
        assert env.apache_stop() == 0
        with open(self.log_path(env), "rb") as fd:
            line = fd.read().splitlines()[-1]
        assert env.apache_restart() == 0
        return r, json.loads(line)

    def test_core_020_01_fields(self, env):
        r, entry = self.get(env, "/index.html")
        assert entry["uri"] == "/index.html"
        assert entry["status"] == str(r.response["status"])

    def test_core_020_02_not_utf8(self, env):
        # the fields are escaped and not left out
        _, entry = self.get(env, "/a%ffb", options=["-A", "agent \udcff"])
        assert entry["uri"] == "/a\\xffb"
        assert entry["hdrs"]["user-agent"] == "agent \\xff"
