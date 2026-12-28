import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

EXPR_ERROR = not_backported(
    "gh-1330", "mod_proxy_html expression error skips the rule")

DOC = '<html><body><a href="/Zed/x">link</a></body></html>'


class TestProxyHTMLExprError:
    """A ProxyHTMLURLMap condition which fails to evaluate must not
    apply the rule: fixup_rules() logged the error but then fell
    through and applied it anyway, because only a false result
    skipped the rule and the error result (-1) is not false.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_html"),
                    "mod_proxy_html not available", dep="mod_proxy_html",
                    detected=f"no mod_proxy_html.so in {env.libexec_dir}")
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1", "phtml")
        os.makedirs(doc_dir, exist_ok=True)
        with open(os.path.join(doc_dir, "doc.html"), "w") as f:
            f.write(DOC)
        # A file which is not there, so %{file:...} fails to evaluate
        # at request time rather than merely comparing unequal.
        missing = os.path.join(env.server_dir, "no-such-allowlist")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            <Location "/phtml">
                SetEnv PROXY_HTML_FORCE 1
                ProxyHTMLEnable On
                ProxyHTMLLinks a href
                ProxyHTMLInterp On
            </Location>
            <Location "/phtml/exprerr">
                ProxyHTMLURLMap "/Zed/" "/X/" - \
                    "%{{file:{missing}}} == 'x'"
            </Location>
            <Location "/phtml/exprtrue">
                ProxyHTMLURLMap "/Zed/" "/X/" - \
                    "%{{REQUEST_METHOD}} == 'GET'"
            </Location>
            <Location "/phtml/exprfalse">
                ProxyHTMLURLMap "/Zed/" "/X/" - \
                    "%{{REQUEST_METHOD}} == 'POST'"
            </Location>
            Alias /phtml/exprerr {doc_dir}
            Alias /phtml/exprtrue {doc_dir}
            Alias /phtml/exprfalse {doc_dir}
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        env.httpd_error_log.add_ignored_lognos(["AH01421", "AH03299"])
        assert env.apache_restart() == 0

    def get(self, env, path):
        r = env.curl_get(env.mkurl("http", "test1", path))
        assert r.response, "no response"
        assert r.response["status"] == 200, r.response["status"]
        return r.response["body"].decode()

    # The conditional rewrite is skipped when the condition errors,
    # so a rule meant to apply only for allowlisted requests does
    # not apply unconditionally when the allowlist cannot be read.
    @EXPR_ERROR
    def test_filters_016_01_rule_skipped_on_expr_error(self, env):
        body = self.get(env, "/phtml/exprerr/doc.html")
        assert 'href="/Zed/x"' in body, body

    # Controls: a condition which evaluates true applies the rule
    # and one which evaluates false does not, as before.
    def test_filters_016_02_expr_true_and_false(self, env):
        body = self.get(env, "/phtml/exprtrue/doc.html")
        assert 'href="/X/x"' in body, body
        body = self.get(env, "/phtml/exprfalse/doc.html")
        assert 'href="/Zed/x"' in body, body
