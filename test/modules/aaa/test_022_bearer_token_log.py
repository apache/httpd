"""A bearer token is a credential and does not belong into the error log."""

import re

import pytest

from pyhttpd.conf import HttpdConf


class TestBearerTokenLog:

    TOKEN = "eyJhbGciOiJub25lIn0"

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("auth_bearer"),
                    "mod_auth_bearer not built", dep="mod_auth_bearer")
        conf = HttpdConf(env)
        conf.add([
            "LogLevel auth_bearer:trace8",
            '<Location "/">',
            f'  AuthBearerProxy "{cls.TOKEN}"',
            "</Location>",
        ])
        conf.install()
        assert env.apache_restart() == 0

    def test_aaa_022_01_proxy(self, env):
        pos = env.httpd_error_log.current_pos()
        r = env.curl_get(f"http://127.0.0.1:{env.http_port}/")
        assert r.exit_code == 0, f"{r}"
        assert env.httpd_error_log.wait_for(re.compile(r'.*AH10431: .*'), pos)
        with open(env.httpd_error_log.path) as fd:
            fd.seek(pos)
            assert self.TOKEN not in fd.read()
