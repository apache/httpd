import base64
import hashlib
import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

# The AuthFormLocation value is the name of the form field carrying the
# URL to redirect to on successful login, not a URL itself.  A field
# name containing a colon must not turn up as a Location header when
# login fails, and every failed-login response must carry the
# Cache-Control: no-store header the inline login path already sends,
# unless AuthFormDisableNoStore is On.
MERGE = not_backported("gh-1319",
                       "no-store on failed mod_auth_form logins")


class TestAuthFormNoStore:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        for mod in ("auth_form", "request"):
            env.require(env.has_shared_module(mod), f"mod_{mod} is not built",
                        dep=f"mod_{mod}")
        docs = os.path.join(env.server_dir, "htdocs", "test1")
        for d in ("form-inline", "form-required", "form-handler",
                  "form-handler-required", "form-handler-nostore-off",
                  "form-authz"):
            os.makedirs(os.path.join(docs, d), exist_ok=True)
            with open(os.path.join(docs, d, "index.html"), "w") as fd:
                fd.write("ok\n")
        passwd = os.path.join(env.server_dir, "form-no-store.passwd")
        sha = base64.b64encode(hashlib.sha1(b"secret").digest()).decode()
        with open(passwd, "w") as fd:
            fd.write(f"user:{{SHA}}{sha}\n")
        form = f"""
            AuthType form
            AuthName form
            AuthFormProvider file
            AuthUserFile {passwd}
            AuthFormLocation form:location
            Session On
            SessionCookieName session path=/
"""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        <Location /form-inline>{form}
            Require valid-user
        </Location>
        <Location /form-required>{form}
            Require valid-user
            AuthFormLoginRequiredLocation /login.html
        </Location>
        <Location /form-handler>{form}
            Require all granted
            SetHandler form-login-handler
        </Location>
        <Location /form-handler-required>{form}
            Require all granted
            SetHandler form-login-handler
            AuthFormLoginRequiredLocation /login.html
        </Location>
        <Location /form-handler-nostore-off>{form}
            Require all granted
            SetHandler form-login-handler
            AuthFormDisableNoStore On
        </Location>
        <Location /form-authz>{form}
            Require user other
        </Location>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _request(self, env, path, data=None, cookie=None):
        url = env.mkurl("http", "test1", path)
        options = []
        if cookie:
            options += ["--cookie", cookie]
        if data is not None:
            options += ["--data", data]
        r = env.curl_raw(url, options=options)
        assert r.exit_code == 0
        return r

    @staticmethod
    def _header(r, name):
        values = [v for k, v in r.response["header"].items()
                  if k.lower() == name]
        return ", ".join(values) if values else None

    def _assert_no_store(self, r):
        cache_control = self._header(r, "cache-control")
        assert cache_control is not None and "no-store" in cache_control, \
            f"no Cache-Control: no-store: {r.response['header']}"

    @MERGE
    def test_session_009_01_handler_wrong_password(self, env):
        r = self._request(env, "/form-handler/",
                          "httpd_username=user&httpd_password=wrong")
        env.httpd_error_log.ignore_recent(lognos=["AH01807"])
        assert r.response["status"] == 401, f"{r.stdout}"
        self._assert_no_store(r)
        assert self._header(r, "location") is None, \
            f"field name sent as Location: {r.response['header']}"

    @MERGE
    def test_session_009_02_handler_missing_password(self, env):
        r = self._request(env, "/form-handler/", "httpd_username=user")
        assert r.response["status"] == 401, f"{r.stdout}"
        self._assert_no_store(r)
        assert self._header(r, "location") is None, \
            f"field name sent as Location: {r.response['header']}"

    @MERGE
    def test_session_009_03_handler_login_required(self, env):
        r = self._request(env, "/form-handler-required/",
                          "httpd_username=user&httpd_password=wrong")
        env.httpd_error_log.ignore_recent(lognos=["AH01807"])
        assert r.response["status"] == 302, f"{r.stdout}"
        assert self._header(r, "location") == "/login.html", \
            f"{r.response['header']}"
        self._assert_no_store(r)

    @MERGE
    def test_session_009_04_inline_wrong_password(self, env):
        r = self._request(env, "/form-inline/",
                          "httpd_username=user&httpd_password=wrong")
        env.httpd_error_log.ignore_recent(lognos=["AH01807"])
        assert r.response["status"] == 401, f"{r.stdout}"
        self._assert_no_store(r)
        assert self._header(r, "location") is None, \
            f"field name sent as Location: {r.response['header']}"

    @MERGE
    def test_session_009_05_inline_login_required(self, env):
        r = self._request(env, "/form-required/")
        assert r.response["status"] == 302, f"{r.stdout}"
        assert self._header(r, "location") == "/login.html", \
            f"{r.response['header']}"
        self._assert_no_store(r)

    @MERGE
    def test_session_009_06_authz_denied(self, env):
        # Log in, then ask for a location this user is not authorized
        # for: the resulting 401 is a failed-login response too.
        r = self._request(
            env, "/form-handler/",
            "httpd_username=user&httpd_password=secret"
            "&form%3Alocation=/index.html")
        assert r.response["status"] == 302, f"{r.stdout}"
        cookie = self._header(r, "set-cookie")
        assert cookie is not None and cookie.startswith("session="), \
            f"no session cookie: {r.response['header']}"
        r = self._request(env, "/form-authz/",
                          cookie=cookie.split(";", 1)[0])
        env.httpd_error_log.ignore_recent(lognos=["AH01631"])
        assert r.response["status"] == 401, f"{r.stdout}"
        self._assert_no_store(r)
        assert self._header(r, "location") is None, \
            f"field name sent as Location: {r.response['header']}"

    def test_session_009_07_disable_no_store(self, env):
        r = self._request(env, "/form-handler-nostore-off/",
                          "httpd_username=user&httpd_password=wrong")
        env.httpd_error_log.ignore_recent(lognos=["AH01807"])
        assert r.response["status"] == 401, f"{r.stdout}"
        cache_control = self._header(r, "cache-control")
        assert cache_control is None or "no-store" not in cache_control, \
            f"no-store sent despite AuthFormDisableNoStore: {cache_control}"

    def test_session_009_08_handler_success_redirect(self, env):
        # The colon field name still carries the success redirect.
        r = self._request(
            env, "/form-handler/",
            "httpd_username=user&httpd_password=secret"
            "&form%3Alocation=/index.html")
        assert r.response["status"] == 302, f"{r.stdout}"
        assert self._header(r, "location") == "/index.html", \
            f"{r.response['header']}"
