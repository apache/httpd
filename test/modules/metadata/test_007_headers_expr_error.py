import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

EXPR_ERROR = not_backported("gh-1326",
                            "mod_headers expression error skips the action",
                            backported_in="2.4.73")


class TestHeadersExprError:
    """A Header/RequestHeader condition expression which fails to
    evaluate must not apply the action: do_headers_fixup() logged
    "Failed to evaluate expression ... - ignoring" but then fell
    through and applied it anyway, because only a false result
    skipped and the error result is truthy.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("headers"),
                    "need mod_headers for this",
                    dep="mod_headers",
                    detected=f"no mod_headers.so in {env.libexec_dir}")
        docdir = os.path.join(env.server_dir, "htdocs", "test1")
        os.makedirs(docdir, exist_ok=True)
        with open(os.path.join(docdir, "headers-expr.html"), "w") as f:
            f.write("headers expr\n")
        # A file which is not there, so %{file:...} fails to evaluate
        # at request time rather than merely comparing unequal.
        cls.missing = os.path.join(env.server_dir, "no-such-allowlist")

    def _configure(self, env, lines):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": lines,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _get(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/headers-expr.html"))
        assert r.response, "no response"
        assert r.response["status"] == 200, r.response["status"]
        return r.response["header"]

    # The conditional set is skipped when the expression errors, so
    # a header meant to be sent only for allowlisted requests is not
    # sent unconditionally when the allowlist cannot be read.
    @EXPR_ERROR
    def test_metadata_007_01_set_skipped_on_expr_error(self, env):
        env.httpd_error_log.add_ignored_lognos(["AH01501", "AH03299"])
        # 2.4.x logs the evaluation error without a log number
        env.httpd_error_log.add_ignored_matches([
            r".*Evaluation of expression from .* failed: .*"])
        self._configure(env, [
            f'Header set X-Test yes "expr=%{{file:{self.missing}}} == \'x\'"',
        ])
        headers = self._get(env)
        assert "x-test" not in headers, headers

    # Symmetrically, a conditional unset is skipped on error: the
    # header set just before it stays.
    @EXPR_ERROR
    def test_metadata_007_02_unset_skipped_on_expr_error(self, env):
        env.httpd_error_log.add_ignored_lognos(["AH01501", "AH03299"])
        # 2.4.x logs the evaluation error without a log number
        env.httpd_error_log.add_ignored_matches([
            r".*Evaluation of expression from .* failed: .*"])
        self._configure(env, [
            "Header set X-Keep present",
            f'Header unset X-Keep "expr=%{{file:{self.missing}}} == \'x\'"',
        ])
        headers = self._get(env)
        assert headers.get("x-keep") == "present", headers

    # Controls: a condition which evaluates true applies the action
    # and one which evaluates false does not, as before.
    def test_metadata_007_03_expr_true_and_false(self, env):
        self._configure(env, [
            'Header set X-True yes "expr=%{REQUEST_URI} == '
            '\'/headers-expr.html\'"',
            'Header set X-False yes "expr=%{REQUEST_URI} == \'/other\'"',
        ])
        headers = self._get(env)
        assert headers.get("x-true") == "yes", headers
        assert "x-false" not in headers, headers
