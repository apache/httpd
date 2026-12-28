import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

NOT_BACKPORTED = not_backported("gh-1399", "get_htaccess_config hook")


class TestGetHtaccessConfig:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docdir = os.path.join(env.server_docs_dir, "test1", "gethtaccess")
        os.makedirs(docdir, exist_ok=True)
        with open(os.path.join(docdir, "file"), "w", newline="") as fd:
            fd.write("ok\n")
        with open(os.path.join(docdir, ".htaccess"), "w", newline="") as fd:
            fd.write("Header set X-Via-Static on\n")

        conf = HttpdConf(env, extras={
            'base': f"""
            <Directory "/">
                AllowOverride None
            </Directory>
            <Directory "{docdir}">
                AllowOverride All
            </Directory>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    # Make request optionally with "AP-Test-Htaccess" header.
    # See: aptest_get_htaccess_config() in mod_aptest.c
    def get(self, env, ap_test_htaccess_value=None):
        options = []
        if ap_test_htaccess_value is not None:
            options = ["-H", f"AP-Test-Htaccess: {ap_test_htaccess_value}"]
        url = env.mkurl("http", "test1", "/gethtaccess/file")
        r = env.curl_get(url, options=options)
        assert r.response, f"no response: {r.stderr}"
        return r.response

    # AP-Test-Htaccess: (unset) -> expect static htaccess (X-Via-Static: on)
    def test_core_020_01_declined(self, env):
        response = self.get(env)
        assert response["status"] == 200
        assert response["header"]["x-via-static"] == "on"
        assert "x-via-hook" not in response["header"]

    # AP-Test-Htaccess: empty -> expect empty htaccess
    @NOT_BACKPORTED
    def test_core_020_02_empty_config(self, env):
        response = self.get(env, "empty")
        assert response["status"] == 200
        assert "x-via-static" not in response["header"]
        assert "x-via-hook" not in response["header"]

    # AP-Test-Htaccess: valid -> expect htaccess from hook (X-Via-Hook: on)
    @NOT_BACKPORTED
    def test_core_020_03_config(self, env):
        response = self.get(env, "valid")
        assert response["status"] == 200
        assert response["header"]["x-via-hook"] == "on"
        assert "x-via-static" not in response["header"]

    # AP-Test-Htaccess: invalid -> expect APR_EGENERAL
    @NOT_BACKPORTED
    def test_core_020_04_errmsg(self, env):
        response = self.get(env, "invalid")
        assert response["status"] == 500

    # AP-Test-Htaccess: (else) -> expect APR_EACCES
    @NOT_BACKPORTED
    def test_core_020_05_error(self, env):
        response = self.get(env, "error")
        assert response["status"] == 403
