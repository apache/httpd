"""mod_auth_basic with AuthBasicUseDigestAlgorithm MD5.

The password file holds the htdigest hash, md5(user:realm:password),
and the password sent by the client is hashed the same way and
compared against it.  That comparison had no test coverage.
"""

import os

import pytest

from pyhttpd.conf import HttpdConf
from .env import AAATestEnv

BODY = "auth-basic-digest-secret\n"

# What mod_auth_basic logs for a wrong password and for an unknown user.
AUTH_FAILURES = ["AH01617", "AH01618"]


# Class scoped, to outlast the error log check made after each test.
@pytest.fixture(scope='class')
def _expect_auth_failures(env):
    env.httpd_error_log.add_ignored_lognos(AUTH_FAILURES)
    yield
    env.httpd_error_log.remove_ignored_lognos(AUTH_FAILURES)


@pytest.mark.usefixtures("_expect_auth_failures")
class TestAuthBasicDigest:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docdir = os.path.join(env.server_docs_dir, "basic-digest")
        os.makedirs(docdir, exist_ok=True)
        with open(os.path.join(docdir, "secret.txt"), "w", newline='') as fd:
            fd.write(BODY)
        conf = HttpdConf(env)
        conf.add([
            f'<Directory "{docdir}">',
            '    AuthType Basic',
            f'    AuthName "{AAATestEnv.REALM}"',
            '    AuthBasicProvider file',
            '    AuthBasicUseDigestAlgorithm MD5',
            f'    AuthUserFile "{env.digest_pwfile}"',
            '    Require valid-user',
            '</Directory>',
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            yield

    def basic(self, env, user=None, password=None):
        options = []
        if user is not None:
            options = ["-u", f"{user}:{password}"]
        r = env.curl_get(env.mkurl("http", "aaa",
                                   "/basic-digest/secret.txt"),
                         options=options)
        assert r.exit_code == 0, r.stderr
        if r.response["status"] == 200:
            assert r.response["body"].decode() == BODY
        return r.response["status"]

    def test_aaa_210_correct_password(self, env):
        assert self.basic(env, AAATestEnv.DIGEST_USER,
                          AAATestEnv.DIGEST_PASSWORD) == 200

    def test_aaa_211_wrong_password(self, env):
        assert self.basic(env, AAATestEnv.DIGEST_USER, "wrong") == 401

    def test_aaa_212_other_users_password(self, env):
        # DIGEST_USER2's password hashes to a different value for
        # DIGEST_USER, since the user name is part of the hash.
        assert self.basic(env, AAATestEnv.DIGEST_USER,
                          AAATestEnv.DIGEST_PASSWORD2) == 401

    def test_aaa_213_unknown_user(self, env):
        assert self.basic(env, "nosuchuser",
                          AAATestEnv.DIGEST_PASSWORD) == 401

    def test_aaa_214_no_credentials(self, env):
        assert self.basic(env) == 401
