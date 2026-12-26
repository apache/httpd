import os

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf

# 2.4.x has no %{:function(...):} either
CHANGE = ("gh-1354", "checking the arguments of expression functions")


class TestExprFuncArgs:

    # have httpd parse the configuration, like "httpd -t" does
    def check_config(self, env, expr):
        conf = HttpdConf(env)
        conf.add(f'Header always set X-Expr "expr={expr}"')
        conf.add_vhost_test1()
        conf.install()
        return env.run([os.path.join(env.bin_dir, 'httpd'),
                        "-t", "-d", env.server_dir,
                        "-f", os.path.join(env.server_dir, 'conf', 'httpd.conf')])

    @not_backported(*CHANGE)
    @pytest.mark.parametrize("expr", [
        "%{:md5('a', 'b'):}",
        "%{:tolower(%{REQUEST_URI}, 'b'):}",
        "%{:replace('a'):}",
        "%{:replace(%{REQUEST_URI}, 'a'):}",
        "%{:replace(%{REQUEST_URI}, 'a', 'b', 'c'):}",
        "%{replace:abc}",
    ])
    def test_core_023_01_wrong_number(self, env, expr):
        r = self.check_config(env, expr)
        assert r.exit_code != 0, f"{expr} was accepted"
        assert "function needs exactly" in r.stderr

    @pytest.mark.parametrize("expr", [
        pytest.param("%{:md5('a'):}", marks=not_backported(*CHANGE)),
        "%{md5:a}",
        pytest.param("%{:replace(%{REQUEST_URI}, 'a', 'b'):}",
                     marks=not_backported(*CHANGE)),
    ])
    def test_core_023_02_right_number(self, env, expr):
        r = self.check_config(env, expr)
        assert r.exit_code == 0, f"{r.stderr}"

    @pytest.fixture(scope='class')
    @classmethod
    def replace_server(cls, env):
        conf = HttpdConf(env)
        for name, args in {
            "Literal": "%{HTTP:X-In}, 'ab', '-'",
            "All": "'abcab', 'ab', '-'",
            # the literal string is not the one to be replaced
            "From": "%{HTTP:X-In}, %{HTTP:X-From}, 'ab'",
            "None": "%{HTTP:X-In}, %{HTTP:X-From}, %{HTTP:X-To}",
        }.items():
            conf.add(f'Header always set X-{name} "expr=%{{:replace({args}):}}"')
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    @skip_not_backported(*CHANGE)
    @pytest.mark.parametrize("value, search, to, literal, by_search", [
        ["abcab", "c", "+", "-c-", "ab+ab"],
        ["abcab", "abc", "", "-c-", "ab"],
        # longer than the value and than the literal string
        ["xabx", "b" * 200, "+", "x-x", "xabx"],
        ["xabx", "", "+", "x-x", "xabx"],
    ])
    def test_core_023_03_replace(self, env, replace_server, value, search, to,
                                 literal, by_search):
        r = env.curl_get(env.mkurl("https", "test1", "/index.html"), options=[
            "-H", f"X-In: {value}",
            "-H", f"X-From: {search}" if search else "X-From;",
            "-H", f"X-To: {to}" if to else "X-To;",
        ])
        assert r.response, f"no response: {r.stderr}"
        headers = r.response["header"]
        assert headers["x-literal"] == literal
        assert headers["x-all"] == "-c-"
        assert headers["x-none"] == by_search
        assert headers["x-from"] == (value.replace(search, "ab") if search
                                     else value)
