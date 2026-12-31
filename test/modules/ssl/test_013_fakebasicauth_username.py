import base64
import hashlib
import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.certs import CertificateSpec
from pyhttpd.conf import HttpdConf

# "SSLOptions +FakeBasicAuth" logs a client in as the user named by its
# certificate, by faking an Authorization header with the password
# "password".  With SSLUserName the name is a variable of the certificate
# instead of its subject DN.
#
# The certificate is optional, so that ordinary Basic logins work next to
# it.  A client must not get the login of a certificate user by sending the
# faked header itself, whether it has no certificate or one without the
# variable in it.
NOT_BACKPORTED = not_backported("gh-1391",
                                "FakeBasicAuth checks with SSLUserName")

CERT_CN = "ssl013-client"
CERT_EMAIL = "alice@example.org"
BASIC_USER = "bob"
BASIC_PASSWORD = "bobs-secret"

# The locations, by their SSLUserName.  The certificate has a CN, and no
# email address.
LOCATIONS = {
    "cn": "SSLUserName SSL_CLIENT_S_DN_CN",
    "email": "SSLUserName SSL_CLIENT_S_DN_Email",
    "dn": "",
}


def sha(password):
    digest = hashlib.sha1(password.encode()).digest()
    return "{SHA}" + base64.b64encode(digest).decode()


class TestFakeBasicAuthUserName:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("authn_file"),
                    "mod_authn_file is not built", dep="mod_authn_file")
        users = os.path.join(env.gen_dir, "ssl013-users")
        with open(users, "w") as f:
            for user in (CERT_CN, CERT_EMAIL):
                f.write(f"{user}:{sha('password')}\n")
            f.write(f"{BASIC_USER}:{sha(BASIC_PASSWORD)}\n")
        locations = ""
        for name, user_name in LOCATIONS.items():
            doc_dir = os.path.join(env.server_dir, "htdocs", "test1", name)
            os.makedirs(doc_dir, exist_ok=True)
            with open(os.path.join(doc_dir, "index.html"), "w") as f:
                f.write("secret\n")
            locations += f"""
            <Location "/{name}">
                SSLOptions +FakeBasicAuth
                {user_name}
                AuthType Basic
                AuthName ssl013
                AuthBasicProvider file
                AuthUserFile "{users}"
                Require valid-user
            </Location>"""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            SSLCACertificateFile "{env.ca.cert_file}"
            SSLVerifyClient optional
            {locations}
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        # The refusals under test, and the failed logins of mod_auth_basic.
        env.httpd_error_log.add_ignored_lognos(
            ["AH02035", "AH02434", "AH01617", "AH01618"])

    @staticmethod
    def get(env, location, with_cert=False, login=None):
        options = ["--http1.1"]
        if with_cert:
            creds = env.ca.issue_cert(
                CertificateSpec(name=CERT_CN, client=True))
            options.extend(["--cert", creds.cert_file,
                            "--key", creds.pkey_file])
        if login:
            value = base64.b64encode(":".join(login).encode()).decode()
            options.extend(["-H", f"Authorization: Basic {value}"])
        r = env.curl_get(env.mkurl("https", "test1", f"/{location}/index.html"),
                         options=options)
        assert r.exit_code == 0, f"curl failed: {r.stderr}"
        return r.response["status"]

    # The certificate names a user, who is logged in.
    @not_backported("r1432322", "SSLUserName used by FakeBasicAuth")
    def test_ssl_013_01(self, env):
        assert self.get(env, "cn", with_cert=True) == 200

    # The faked header sent by the client itself is refused, without a
    # certificate and with one that has no user name in it.
    @NOT_BACKPORTED
    @pytest.mark.parametrize("location, user, with_cert", [
        ("cn", CERT_CN, False),
        ("email", CERT_EMAIL, False),
        ("email", CERT_EMAIL, True),
    ], ids=["cn-no-cert", "email-no-cert", "email-not-in-cert"])
    def test_ssl_013_02(self, env, location, user, with_cert):
        assert self.get(env, location, with_cert, (user, "password")) == 403

    # A certificate without the user name is refused on its own too.
    @NOT_BACKPORTED
    def test_ssl_013_03(self, env):
        assert self.get(env, "email", with_cert=True) == 403

    # Without a certificate, an ordinary Basic login still works, and other
    # requests are asked for one.
    @pytest.mark.parametrize("login, status", [
        ((BASIC_USER, BASIC_PASSWORD), 200),
        ((BASIC_USER, "wrong"), 401),
        (None, 401),
    ], ids=["login", "wrong-password", "no-login"])
    def test_ssl_013_04(self, env, login, status):
        assert self.get(env, "email", login=login) == status

    # Without SSLUserName the user names are DNs, and the faked header is
    # refused for those only.
    @pytest.mark.parametrize("user, status", [
        (f"/CN={CERT_CN}", 403),
        (CERT_EMAIL, 200),
    ], ids=["dn", "other"])
    def test_ssl_013_05(self, env, user, status):
        assert self.get(env, "dn", login=(user, "password")) == status
