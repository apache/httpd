import base64
import hashlib
import os
import re

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf
from pyhttpd.depends import needs_dependency

from .env import SessionTestEnv
from .test_007_session_crypto_mac_kdf import _siphash24


@skip_not_backported("gh-XXXX", "SessionCryptoIterations")
@needs_dependency("mod_session_crypto",
                  SessionTestEnv.has_shared_module("session_crypto"),
                  reason="mod_session_crypto not available")
class TestSessionCryptoIterations:
    """SessionCryptoIterations sets the PBKDF2 cost of the session keys."""

    PASSPHRASE = "CorrectHorseBatteryStaple"
    ITERATIONS = 20000
    BODY = "OMG, OMG I got cookie! motto=This+is+the+end"

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        cgi_dir = os.path.join(env.server_dir, "htdocs", "test1", "cgi")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        <Directory "{cgi_dir}">
            Options +ExecCGI
            AddHandler cgi-script .py
        </Directory>
        <Location />
            Session On
            SessionEnv On
            SessionCookieName session path=/
            SessionHeader X-Replace-Session
            SessionCryptoPassphrase {cls.PASSPHRASE}
        </Location>
        <Location /cgi>
            SessionCryptoIterations {cls.ITERATIONS}
        </Location>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _request(self, env, options):
        url = env.mkurl("http", "test1", "/cgi/session_crypto.py")
        r = env.curl_get(url, options=options)
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200
        return r

    def _issue_cookie(self, env):
        r = self._request(env, ["-c", "-"])
        set_cookie = r.response["header"].get("set-cookie", "")
        m = re.match(r'session=([^;]+)', set_cookie)
        assert m, f"Expected a 'session' Set-Cookie header, got: {set_cookie!r}"
        return m.group(1)

    def _accepts(self, env, cookie):
        r = self._request(env, ["-b", f"session={cookie}"])
        return self.BODY in r.response["body"].decode()

    def _mac(self, iterations, payload):
        salt = payload[:16] + b"mod_session_crypto MAC key"
        key = hashlib.pbkdf2_hmac("md5", self.PASSPHRASE.encode(), salt,
                                  iterations, 16)
        return _siphash24(key, payload)

    def test_session_008_01_configured_count_used(self, env):
        cookie = self._issue_cookie(env)
        decoded = base64.b64decode(cookie)
        assert decoded[:8] == self._mac(self.ITERATIONS, decoded[8:])
        assert self._accepts(env, cookie)

    def test_session_008_02_other_count_rejected(self, env):
        payload = base64.b64decode(self._issue_cookie(env))[8:]
        cookie = base64.b64encode(self._mac(4096, payload) + payload).decode()
        assert not self._accepts(env, cookie)
        env.httpd_error_log.ignore_recent(
            matches=[r".*session_crypto.*"])
