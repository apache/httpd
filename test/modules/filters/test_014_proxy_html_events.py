import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

# A literal (not 'R') ProxyHTMLURLMap rule applied to an event attribute
# with ProxyHTMLExtended replaces every match in the attribute value.
DOC = '<html><body><a href="/x" onclick="%s">link</a></body></html>'

# More text after each substitution than the buffer held: with
# ProxyHTMLBufSize this small it has to grow while matches remain.
LONGER = " ".join(["QQ"] * 10)

FIX = not_backported("gh-1162", "literal ProxyHTMLURLMap on event attributes")


class TestProxyHTMLEvents:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_html"),
                    "mod_proxy_html not available", dep="mod_proxy_html",
                    detected=f"no mod_proxy_html.so in {env.libexec_dir}")
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1", "phtml")
        os.makedirs(doc_dir, exist_ok=True)
        for name, value in [("longer.html", LONGER), ("shorter.html", "abab!")]:
            with open(os.path.join(doc_dir, name), "w") as f:
                f.write(DOC % value)
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            <Location "/phtml">
                SetEnv PROXY_HTML_FORCE 1
                ProxyHTMLEnable On
                ProxyHTMLExtended On
                ProxyHTMLLinks a href
                ProxyHTMLEvents onclick
            </Location>
            <Location "/phtml/longer.html">
                ProxyHTMLBufSize 16
                ProxyHTMLURLMap QQ QQQQQQQQ
            </Location>
            <Location "/phtml/shorter.html">
                ProxyHTMLURLMap ab X
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def get(self, env, name):
        r = env.curl_get(env.mkurl("http", "test1", f"/phtml/{name}"))
        assert r.response["status"] == 200
        return r.response["body"].decode()

    @FIX
    def test_filters_014_01_longer_replacement(self, env):
        expected = " ".join(["QQQQQQQQ"] * 10)
        assert f'onclick="{expected}"' in self.get(env, "longer.html")

    @FIX
    def test_filters_014_02_shorter_replacement(self, env):
        assert 'onclick="XX!"' in self.get(env, "shorter.html")
