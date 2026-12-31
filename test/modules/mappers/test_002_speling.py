import os
import re

import pytest

from pyhttpd.conf import HttpdConf


class TestSpelingCheckBasename:
    """mod_speling's CheckBasenameMatch: a request for a bare basename
    (/test-cgi), where files with that basename but different extensions
    exist (test-cgi.bat, test-cgi.sh), is a multiple choice when it is
    On and a 404 when it is Off.  On is the default since 2.4.50."""

    SPELLING_DIR = "speling"

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        env.require(env.has_shared_module("speling"),
                    "need mod_speling for this",
                    dep="mod_speling",
                    detected=f"no mod_speling.so in {env.libexec_dir}")
        # Two files sharing a basename but differing in extension.
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1",
                               self.SPELLING_DIR)
        os.makedirs(doc_dir, exist_ok=True)
        for fname in ("test-cgi.bat", "test-cgi.sh"):
            with open(os.path.join(doc_dir, fname), "w") as f:
                f.write(f"placeholder for {fname}\n")

    def _configure(self, env, directives):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": ["CheckSpelling On"] + directives,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    @pytest.mark.parametrize(["basename", "case_only", "expected"], [
        ["On", "On", 300],
        ["On", "Off", 300],
        ["Off", "On", 404],
        ["Off", "Off", 404],
    ])
    def test_speling_002_01_basename_match(self, env, basename, case_only,
                                           expected):
        self._configure(env, [f"CheckBasenameMatch {basename}",
                              f"CheckCaseOnly {case_only}"])
        url = env.mkurl("http", "test1", f"/{self.SPELLING_DIR}/test-cgi")
        r = env.curl_get(url, options=["--max-redirs", "0"])
        assert r.response["status"] == expected

    # The 300 response lists both files the basename could mean.
    def test_speling_002_02_300_lists_alternatives(self, env):
        self._configure(env, ["CheckBasenameMatch On", "CheckCaseOnly On"])
        url = env.mkurl("http", "test1", f"/{self.SPELLING_DIR}/test-cgi")
        r = env.curl_get(url, options=["--max-redirs", "0"])
        assert r.response["status"] == 300
        body = r.response["body"].decode("utf-8")
        matches = re.compile(r"test-cgi\.(bat|sh)").findall(body)
        assert set(matches) == {"bat", "sh"}, \
            f"Expected both .bat and .sh suggestions in body, found: {matches}"

    # The 404 response does not leak the files as suggestions.
    def test_speling_002_03_404_no_suggestions(self, env):
        self._configure(env, ["CheckBasenameMatch Off", "CheckCaseOnly Off"])
        url = env.mkurl("http", "test1", f"/{self.SPELLING_DIR}/test-cgi")
        r = env.curl_get(url, options=["--max-redirs", "0"])
        assert r.response["status"] == 404
        body = r.response["body"].decode("utf-8")
        assert not re.compile(r"test-cgi\.(bat|sh)").search(body), \
            "Response body should not contain file suggestions with " \
            "CheckBasenameMatch Off"
