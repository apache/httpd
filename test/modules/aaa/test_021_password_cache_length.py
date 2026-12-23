"""BZ 70423: ap_password_validate()'s per-connection cache compared a new
password against the cached one with strncmp() over the CACHED password's
length, not the new one's, so a later password sharing the cached one as a
byte prefix (or an empty password cached first) got the stale result
instead of a fresh apr_password_validate(). The cache lives in
r->connection->notes, so this crosses requests on the same kept-alive
connection, not just repeated checks within one request.
"""

import base64
import http.client
import os

import pytest

from pyhttpd.conf import HttpdConf
from .env import AAATestEnv

USER = "pwcacheuser"
PASSWORD = "pwcachepass2617"
BODY = "pwcache-secret\n"

# mod_auth_basic logs this for every failed attempt these tests make on
# purpose.
AUTH_FAILURES = ["AH01617"]


def _authorization(user, password):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Basic {token}"


@pytest.fixture(scope='class')
def _expect_auth_failures(env):
    env.httpd_error_log.add_ignored_lognos(AUTH_FAILURES)
    yield
    env.httpd_error_log.remove_ignored_lognos(AUTH_FAILURES)


@pytest.mark.usefixtures("_expect_auth_failures")
class TestPasswordCacheLength:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docdir = os.path.join(env.server_docs_dir, "pwcache")
        os.makedirs(docdir, exist_ok=True)
        with open(os.path.join(docdir, "secret.txt"), 'w') as fd:
            fd.write(BODY)
        pwfile = os.path.join(env.server_dir, "pwcache.passwd")
        AAATestEnv.write_basic_pwfile(pwfile, {USER: PASSWORD})
        conf = HttpdConf(env)
        conf.add([
            f'<Directory "{docdir}">',
            '    AuthType Basic',
            '    AuthName "PW Cache Realm"',
            '    AuthBasicProvider file',
            f'    AuthUserFile "{pwfile}"',
            '    Require valid-user',
            '</Directory>',
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            yield

    def _status(self, conn, user, password):
        conn.request("GET", "/pwcache/secret.txt", headers={
            "Authorization": _authorization(user, password),
        })
        r = conn.getresponse()
        r.read()
        return r.status

    def test_pwcache_021_01_longer_password_sharing_prefix_is_rejected(self, env):
        """A wrong password that merely starts with the correct one, sent
        right after the correct one on the same connection, must still be
        rejected: it is a different password, not a cache hit."""
        conn = http.client.HTTPConnection(env.http_addr, env.http_port)
        try:
            assert self._status(conn, USER, PASSWORD) == 200
            assert self._status(conn, USER, PASSWORD + "-extra") == 401
        finally:
            conn.close()

    def test_pwcache_021_02_empty_password_failure_is_not_reused(self, env):
        """The correct password, sent right after an empty one failed on
        the same connection, must still be accepted."""
        conn = http.client.HTTPConnection(env.http_addr, env.http_port)
        try:
            assert self._status(conn, USER, "") == 401
            assert self._status(conn, USER, PASSWORD) == 200
        finally:
            conn.close()

    def test_pwcache_021_03_fresh_connections_are_unaffected(self, env):
        """Control: the same two checks, each on its own new connection,
        must pass regardless of the cache (isolates the bug to connection
        reuse rather than the password file/config)."""
        for password, expected in [(PASSWORD, 200),
                                   (PASSWORD + "-extra", 401),
                                   ("", 401),
                                   (PASSWORD, 200)]:
            conn = http.client.HTTPConnection(env.http_addr, env.http_port)
            try:
                assert self._status(conn, USER, password) == expected
            finally:
                conn.close()
