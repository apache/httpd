import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


class TestErrorColorScheme:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": [
                "Redirect 403 /v403",
                "Redirect 404 /v404",
                "Redirect 500 /v500",
                "Redirect 503 /v503",
            ],
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    # The default error pages declare support for both color schemes, so
    # that browsers can follow the preference of the user.
    @not_backported("gh-1388", "color-scheme in default error pages")
    @pytest.mark.parametrize("status", [403, 404, 500, 503])
    def test_core_020_01_color_scheme(self, env, status):
        url = env.mkurl("http", "test1", f"/v{status}")
        r = env.curl_get(url)
        assert r.response["status"] == status
        body = r.response["body"].decode()
        assert '<meta name="color-scheme" content="light dark">' in body, body
