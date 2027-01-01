import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

MERGE = not_backported("gh-1328", "mod_sed config merging")


class TestSedMerge:
    """mod_sed had no dir-config merger, so a nested section setting
    one of InputSed/OutputSed dropped the other inherited from the
    enclosing section: a child location adding an InputSed silently
    lost the parent's OutputSed redaction.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docdir = os.path.join(env.server_dir, "htdocs", "test1", "nested")
        os.makedirs(docdir, exist_ok=True)
        with open(os.path.join(docdir, "merge.html"), "w") as f:
            f.write("the secret word\n")

    def _configure(self, env, parent_lines, nested_path, nested_lines):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            <Location "/">
                AddOutputFilterByType SED text/html
                AddInputFilter SED py
                AddHandler cgi-script .py
                Options +ExecCGI
{parent_lines}
            </Location>
            <Location "{nested_path}">
                AddOutputFilterByType SED text/html
                AddInputFilter SED py
{nested_lines}
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    # Nested InputSed keeps the parent OutputSed.
    @MERGE
    def test_filters_015_01_output_kept_with_nested_input(self, env):
        self._configure(env,
                        '                OutputSed "s/secret/REDACTED/g"',
                        "/nested",
                        '                InputSed "s/monday/MON/g"')
        r = env.curl_get(env.mkurl("http", "test1", "/nested/merge.html"))
        assert r.response, "no response"
        assert r.response["status"] == 200, r.response["status"]
        assert r.response["body"] == b"the REDACTED word\n", \
            r.response["body"]

    # Nested OutputSed keeps the parent InputSed: the request body
    # is rewritten monday -> MON on the way in, echoed, then
    # rewritten MON -> TUE on the way out.
    @MERGE
    def test_filters_015_02_input_kept_with_nested_output(self, env):
        self._configure(env,
                        '                InputSed "s/monday/MON/g"',
                        "/cgi",
                        # echo.py is not text/html, so name the filter
                        # outright rather than by type.
                        '                SetOutputFilter SED\n'
                        '                OutputSed "s/MON/TUE/g"')
        r = env.curl_post_data(env.mkurl("http", "test1", "/cgi/echo.py"),
                               data="monday\n")
        assert r.response, "no response"
        assert r.response["status"] == 200, r.response["status"]
        assert r.response["body"] == b"TUE\n", r.response["body"]

    # Control: a nested OutputSed replaces the parent OutputSed for
    # that direction, rather than running both.
    def test_filters_015_03_nested_output_replaces_parent(self, env):
        self._configure(env,
                        '                OutputSed "s/secret/PARENT/g"',
                        "/nested",
                        '                OutputSed "s/secret/CHILD/g"')
        r = env.curl_get(env.mkurl("http", "test1", "/nested/merge.html"))
        assert r.response, "no response"
        assert r.response["status"] == 200, r.response["status"]
        assert r.response["body"] == b"the CHILD word\n", r.response["body"]

    # OutputSed none drops the inherited OutputSed.
    @MERGE
    def test_filters_015_04_output_none_drops_inherited(self, env):
        self._configure(env,
                        '                OutputSed "s/secret/REDACTED/g"',
                        "/nested",
                        '                OutputSed none')
        r = env.curl_get(env.mkurl("http", "test1", "/nested/merge.html"))
        assert r.response["status"] == 200, r.response["status"]
        assert r.response["body"] == b"the secret word\n", \
            r.response["body"]

    # InputSed none drops the inherited InputSed, while a nested
    # OutputSed still runs.
    @MERGE
    def test_filters_015_05_input_none_drops_inherited(self, env):
        self._configure(env,
                        '                InputSed "s/monday/MON/g"',
                        "/cgi",
                        '                SetOutputFilter SED\n'
                        '                InputSed none\n'
                        '                OutputSed "s/monday/TUE/g"')
        r = env.curl_post_data(env.mkurl("http", "test1", "/cgi/echo.py"),
                               data="monday\n")
        assert r.response["status"] == 200, r.response["status"]
        assert r.response["body"] == b"TUE\n", r.response["body"]
