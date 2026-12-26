import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


# A Header rule whose expr= condition fails to evaluate at runtime must
# not be applied: the error is logged as "ignoring", so the rule is
# skipped, like a condition that evaluated to false.
class TestHeadersExprError:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            Header set X-Expr-True yes "expr=1 == 1"
            Header set X-Expr-False yes "expr=1 == 2"
            Header set X-Expr-Error yes \\
                "expr=file('/nonexistent-xyz') == 'x'"
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        # The failing expression logs AH03299 (evaluation) and
        # AH01501 (mod_headers) on purpose; declare them expected.
        env.httpd_error_log.add_ignored_lognos(["AH01501", "AH03299"])
        assert env.apache_restart() == 0

    @not_backported("gh-1371", "mod_headers expr error fallthrough")
    def test_metadata_007_01_expr_error(self, env):
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.response, f"no response: {r.stderr}"
        assert r.response["status"] == 200
        h = r.response["header"]
        assert h["x-expr-true"] == "yes"
        assert "x-expr-false" not in h
        assert "x-expr-error" not in h
