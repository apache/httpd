import base64
import hashlib
import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


class TestAuthFormFieldCrlf:
    """A line break in a mod_auth_form login form field is refused with a
    400, instead of being carried as far as the response headers, where the
    core response header check turns the request into a 500."""

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        for mod in ("auth_form", "request"):
            env.require(env.has_shared_module(mod), f"mod_{mod} is not built",
                        dep=f"mod_{mod}")
        docs = os.path.join(env.server_dir, "htdocs", "test1")
        os.makedirs(os.path.join(docs, "form-crlf"), exist_ok=True)
        with open(os.path.join(docs, "form-crlf", "index.html"), "w") as fd:
            fd.write("ok\n")
        passwd = os.path.join(env.server_dir, "form-crlf.passwd")
        sha = base64.b64encode(hashlib.sha1(b"secret").digest()).decode()
        with open(passwd, "w") as fd:
            fd.write(f"user:{{SHA}}{sha}\n")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        <Location /form-crlf>
            AuthType form
            AuthName form
            AuthFormProvider file
            AuthUserFile {passwd}
            Require valid-user
            Session On
            SessionCookieName session path=/
        </Location>
""",
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _login(self, env, fields):
        url = env.mkurl("http", "test1", "/form-crlf/")
        r = env.curl_raw(url, options=["--data", fields])
        assert r.exit_code == 0
        return r

    def test_session_007_01_plain_location(self, env):
        r = self._login(env, "httpd_username=user&httpd_password=secret"
                             "&httpd_location=/index.html")
        assert r.response["status"] == 302, f"{r.stdout}"
        assert r.response["header"]["location"] == "/index.html"

    @not_backported("gh-1282", "line breaks refused in mod_auth_form fields")
    def test_session_007_02_crlf_location(self, env):
        r = self._login(env, "httpd_username=user&httpd_password=secret"
                             "&httpd_location=/index.html"
                             "%0d%0aX-Injected:%20yes")
        assert "x-injected" not in r.response["header"], f"{r.stdout}"
        assert r.response["status"] == 400, f"{r.stdout}"

    @not_backported("gh-1282", "line breaks refused in mod_auth_form fields")
    def test_session_007_03_crlf_location_no_credentials(self, env):
        # the fields are taken from the form before the credentials are
        # checked, so the 400 comes back in place of the 401 a login
        # failure would otherwise get
        r = self._login(env, "httpd_location=/index.html"
                             "%0d%0aX-Injected:%20yes")
        assert "x-injected" not in r.response["header"], f"{r.stdout}"
        assert r.response["status"] == 400, f"{r.stdout}"
