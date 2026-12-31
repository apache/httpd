import os
import re

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


class TestRewriteRedirect:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env)
        # VirtualHost that strips "www." prefix and redirects
        conf.start_vhost(
            domains=[f"www.rewrite.{env.http_tld}"],
            port=env.http_port,
            doc_root="htdocs",
            with_ssl=False,
        )
        conf.add([
            "RewriteEngine On",
            r"RewriteCond %{HTTP_HOST} ^www\.(.+)",
            r"RewriteRule ^ http://%1%{REQUEST_URI} [R=301,L]",
        ])
        conf.end_vhost()
        # VirtualHost that prepends "www." and redirects
        conf.start_vhost(
            domains=[f"rewrite.{env.http_tld}"],
            port=env.http_port,
            doc_root="htdocs",
            with_ssl=False,
        )
        conf.add([
            "RewriteEngine On",
            r"RewriteCond %{HTTP_HOST} !^www\.",
            r"RewriteRule ^ http://www.%{HTTP_HOST}%{REQUEST_URI} [R=301,L]",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield

    # Redirect www.domain -> non-www domain
    def test_rewrite_001_01_domain_to_non_domain(self, env):
        url = f"http://www.rewrite.{env.http_tld}:{env.http_port}/"
        r = env.curl_raw(url, options=[])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 301
        location = r.response["header"]["location"]
        expected = f"http://rewrite.{env.http_tld}:{env.http_port}/"
        assert location == expected, (
            f"expected redirect to '{expected}', got '{location}'"
        )

    # Redirect non-www domain -> www.domain
    def test_rewrite_001_02_non_domain_to_domain(self, env):
        url = f"http://rewrite.{env.http_tld}:{env.http_port}/"
        r = env.curl_raw(url, options=[])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 301
        location = r.response["header"]["location"]
        expected = f"http://www.rewrite.{env.http_tld}:{env.http_port}/"
        assert location == expected, (
            f"expected redirect to '{expected}', "
            f"got '{location}'"
        )

class TestRewriteOpenRedirect:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1")
        rhts_dir = os.path.join(doc_dir, "rhts")
        os.makedirs(rhts_dir, exist_ok=True)
        with open(os.path.join(rhts_dir, "index.html"), "w") as f:
            f.write("test content\n")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        <Directory "{rhts_dir}">
            RewriteEngine On
            RewriteRule (.*)$ https://localhost$1
        </Directory>
        LogLevel rewrite:trace6
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def test_rewrite_002_01_redirect_bad(self, env):
        url = env.mkurl("http", "test1", "/rhts/%0a.evilwebsite.com")
        r = env.curl_raw(url, options=['-v', '--max-redirs', '0'])
        if r.response is not None:
            assert r.response["status"] != 301 and \
                r.response["status"] != 302, \
                f"Should not redirect, got {r.response['status']}"
            if "location" in r.response.get("header", {}):
                loc = r.response["header"]["location"]
                assert "evilwebsite" not in loc, \
                    f"Redirect target contains attacker domain: {loc}"
        env.httpd_error_log.ignore_recent(
            matches=[r'.*rewrite:error.*', r'.*:error\].*',
                     r'.*:warn\].*'])


class TestRewriteEscapeSequences:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1")
        rhts_dir = os.path.join(doc_dir, "rhts2")
        os.makedirs(rhts_dir, exist_ok=True)
        with open(os.path.join(rhts_dir, "index.html"), "w") as f:
            f.write("test content\n")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        <Directory "{rhts_dir}">
            RewriteEngine On
            RewriteRule "^path(.*)" "http://localhost:{env.http_port}/\\ttest/"
        </Directory>
        LogLevel rewrite:trace8
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def test_rewrite_002_02_escape_directs(self, env):
        start_pos = env.httpd_error_log.current_pos()
        url = env.mkurl("http", "test1", "/rhts2/path")
        env.curl_raw(url, options=['-v', '--max-redirs', '0'])
        found = env.httpd_error_log.wait_for(
            re.compile(r'.*escaping.*for redirect'),
            start_pos, timeout=5)
        env.httpd_error_log.ignore_recent(
            matches=[r'.*rewrite:error.*', r'.*:error\].*',
                     r'.*:warn\].*', r'.*:trace\d\].*'])
        assert found, \
            "Log should show 'escaping ... for redirect' for tab in target"


class TestRewriteCondIntegerCompare:

    # CondPattern for each directory; a request whose X-Num header meets
    # the condition is refused, any other gets the file
    DIRS = {
        "gt": "-gt 1000",
        "ge": "-ge 1000",
        "lt": "-lt 1000",
        "le": "-le 1000",
        "eq": "-eq 1000",
        "ne": "-ne 1000",
        "notne": "!-ne 1000",
        "zero": "-eq 0",
        "neg": "-lt -5",
        "big": "-lt 5000000000",
        "huge": "-gt 9223372036854775808",
        "hugeeq": "-eq 9223372036854775808",
        "hugeneg": "-lt -9223372036854775809",
    }

    # TestString and CondPattern both given in the configuration, as a
    # header value cannot carry leading whitespace; the third value says
    # whether the condition is met
    LITERALS = [
        ["  42abc", "-eq 42xyz", True],
        ["", "-eq 0", True],
        ["   ", "-eq 0", True],
        ["- 5", "-eq 0", True],
        ["+-5", "-eq 0", True],
        ["-0", "-ge 0", True],
        ["-0", "-lt 0", False],
        ["-000", "-eq 0", True],
        ["7", "-eq +7", True],
        ["5abc", "-eq 6", False],
        ["-2", "-lt -1", True],
        ["-10", "-lt -2", True],
        ["-2", "-gt -10", True],
    ]

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1")
        conds = [[f"int_{name}", "%{HTTP:X-Num}", pattern]
                 for name, pattern in cls.DIRS.items()]
        conds += [[f"int_lit{i}", test, pattern]
                  for i, (test, pattern, _) in enumerate(cls.LITERALS)]
        sections = []
        for name, test, pattern in conds:
            int_dir = os.path.join(doc_dir, name)
            os.makedirs(int_dir, exist_ok=True)
            with open(os.path.join(int_dir, "index.html"), "w") as f:
                f.write("test content\n")
            sections.append(f"""
        <Directory "{int_dir}">
            RewriteEngine On
            RewriteCond "{test}" "{pattern}"
            RewriteRule ^ - [F]
        </Directory>""")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": "\n".join(sections),
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _status(self, env, name, value=None):
        url = env.mkurl("http", "test1", f"/int_{name}/index.html")
        options = [] if value is None else ['-H', f'X-Num: {value}']
        r = env.curl_raw(url, options=options)
        assert r.exit_code == 0, f"curl failed: {r}"
        return r.response["status"]

    # values an int can hold, read the way atoi() reads them
    @pytest.mark.parametrize(["name", "value", "status"], [
        ["gt", "1000", 200],
        ["gt", "1001", 403],
        ["gt", "+1001", 403],
        ["gt", "0001001", 403],
        ["gt", "1001abc", 403],
        ["gt", "abc", 200],
        ["gt", "-5", 200],
        ["gt", "2147483647", 403],
        ["ge", "999", 200],
        ["ge", "1000", 403],
        ["lt", "999", 403],
        ["lt", "1000", 200],
        ["lt", "-1", 403],
        ["lt", "-2147483648", 403],
        ["le", "1000", 403],
        ["le", "1001", 200],
        ["eq", "1000", 403],
        ["eq", "01000", 403],
        ["eq", "1001", 200],
        ["eq", "-1000", 200],
        ["ne", "1000", 200],
        ["ne", "1001", 403],
        ["notne", "1000", 403],
        ["notne", "1001", 200],
        ["zero", None, 403],
        ["zero", "abc", 403],
        ["zero", "+", 403],
        ["zero", "-", 403],
        ["zero", "+-5", 403],
        ["zero", "-0", 403],
        ["zero", "-000", 403],
        ["zero", "1", 200],
        ["zero", "-1", 200],
        ["neg", "-10", 403],
        ["neg", "-6", 403],
        ["neg", "-5", 200],
        ["neg", "-2", 200],
        ["neg", "3", 200],
    ])
    def test_rewrite_003_01_int_compare(self, env, name, value, status):
        assert self._status(env, name, value) == status

    @pytest.mark.parametrize(["index", "met"], [
        [i, met] for i, (_, _, met) in enumerate(LITERALS)])
    def test_rewrite_003_02_int_compare_literal(self, env, index, met):
        assert self._status(env, f"lit{index}") == (403 if met else 200)

    # a value an int cannot hold, on either side, is compared by its true
    # magnitude
    @pytest.mark.parametrize(["name", "value", "status"], [
        pytest.param(name, value, status, marks=not_backported(
            "gh-1196", "RewriteCond integer comparison of large values"))
        for name, value, status in [
            ["gt", "2147483648", 403],
            ["gt", "4294967297", 403],
            ["gt", "9223372036854775808", 403],
            ["gt", "99999999999999999999999", 403],
            ["gt", "-2147483649", 200],
            ["ge", "2147483648", 403],
            ["lt", "2147483648", 200],
            ["lt", "-2147483649", 403],
            ["le", "4294967297", 200],
            ["eq", "4294968296", 200],
            ["ne", "4294968296", 403],
            ["big", "705032705", 403],
            ["huge", "9223372036854775809", 403],
            ["huge", "10000000000000000000", 403],
            ["hugeeq", "9223372036854775809", 200],
            ["hugeeq", "9223372036854775807", 200],
            ["hugeneg", "-9223372036854775810", 403],
            ["hugeneg", "-99", 200],
        ]])
    def test_rewrite_003_03_int_compare_large(self, env, name, value, status):
        assert self._status(env, name, value) == status
