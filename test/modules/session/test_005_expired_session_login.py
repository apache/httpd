import base64
import hashlib
import os
import re

import pytest

from pyhttpd.conf import HttpdConf


class TestExpiredSessionLogin:
    """A login through mod_auth_form is saved to a new session when the
    request carries a session cookie that can no longer be used."""

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        for mod in ("auth_form", "request"):
            env.require(env.has_shared_module(mod), f"mod_{mod} is not built",
                        dep=f"mod_{mod}")
        docs = os.path.join(env.server_dir, "htdocs", "test1")
        for d in ("form-plain", "form-crypto"):
            os.makedirs(os.path.join(docs, d), exist_ok=True)
            with open(os.path.join(docs, d, "index.html"), "w") as fd:
                fd.write("ok\n")
        passwd = os.path.join(env.server_dir, "form.passwd")
        sha = base64.b64encode(hashlib.sha1(b"secret").digest()).decode()
        with open(passwd, "w") as fd:
            fd.write(f"user:{{SHA}}{sha}\n")
        form = f"""
            AuthType form
            AuthName form
            AuthFormProvider file
            AuthUserFile {passwd}
            AuthFormLoginSuccessLocation /index.html
            Require valid-user
            Session On
            SessionCookieName session path=/
"""
        crypto = ""
        if env.has_shared_module("session_crypto"):
            crypto = f"""
        <Location /form-crypto>{form}
            SessionCryptoPassphrase secret
        </Location>
"""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        <Location /form-plain>{form}
        </Location>
        {crypto}
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _login(self, env, path, cookie):
        url = env.mkurl("http", "test1", path)
        r = env.curl_raw(url, options=[
            "--cookie", f"session={cookie}",
            "--data", "httpd_username=user&httpd_password=secret",
        ])
        assert r.exit_code == 0
        assert r.response["status"] == 302, f"{r.stdout}"
        return [v for k, v in r.response["header"].items()
                if k.lower() == "set-cookie"]

    def test_session_005_01_login_with_expired_session(self, env):
        # expiry is in microseconds, 1 is long past (PR 56052)
        cookies = self._login(env, "/form-plain/", "key1=foo&expiry=1")
        assert any(re.match(r"session=.*form-user=user", c)
                   for c in cookies), f"login not saved: {cookies}"
        assert not any("key1=foo" in c for c in cookies), \
            f"expired session data kept: {cookies}"

    def test_session_005_02_login_with_undecodable_session(self, env):
        env.require(env.has_shared_module("session_crypto"),
                    "mod_session_crypto is not built",
                    dep="mod_session_crypto")
        # the login is saved encrypted, so only a cookie can be expected
        cookies = self._login(env, "/form-crypto/", "garbage")
        assert any(re.match(r"session=[^;]", c) for c in cookies), \
            f"login not saved: {cookies}"
        env.httpd_error_log.ignore_recent(
            lognos=["AH01817"], matches=[r".*session_crypto.*"])
