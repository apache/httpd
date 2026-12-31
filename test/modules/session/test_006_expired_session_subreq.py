import os

import pytest

from pyhttpd.conf import HttpdConf


class TestExpiredSessionSubrequest:
    """An expired session first met in a subrequest stays usable once
    that subrequest is gone."""

    ENTRIES = 20

    @staticmethod
    def _name(i):
        # names of growing length, so no two subrequests allocate alike
        return f"entry{i:02d}{'x' * (i * 10)}.txt"

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("autoindex"),
                    "mod_autoindex is not built", dep="mod_autoindex")
        listing = os.path.join(env.server_dir, "htdocs", "test1", "listing")
        os.makedirs(listing, exist_ok=True)
        for i in range(cls.ENTRIES):
            with open(os.path.join(listing, cls._name(i)), "w") as fd:
                fd.write("ok\n")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        <Directory "{listing}">
            Options +Indexes
            # the session is loaded by the entry subrequests only
            <Files "*.txt">
                Session On
                SessionEnv On
                SessionMaxAge 3600
                SessionCookieName session path=/
            </Files>
        </Directory>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def test_session_006_01_expired_session_in_subrequests(self, env):
        url = env.mkurl("http", "test1", "/listing/")
        # expiry is in microseconds, 1 is long past
        r = env.curl_get(url, options=["-b", "session=key1=foo&expiry=1"])
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200
        body = r.response["body"].decode()
        for i in range(self.ENTRIES):
            assert self._name(i) in body
