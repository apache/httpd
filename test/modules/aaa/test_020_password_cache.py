"""The per-connection password cache must not answer for another password.

ap_password_validate() (server/util.c) remembers the password, the hash and
the outcome of the last apr_password_validate() call on the connection, so
that a client repeating its credentials on a keep-alive connection is not
hashed again. The cached password is stored without a terminating NUL, with
the hash right behind it, and the lookup compared only its own length with
strncmp(), so any password starting with the cached one hit the cache. On
one connection the right password cached a success which then authenticated
that password plus any suffix, and a rejected password cached a failure
which then rejected every longer password, the right one included.
"""

import base64
import http.client
import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

from .env import AAATestEnv

USER = "pwcacheuser"
PASSWORD = "pwcachepass2617"

BODY = "pw-cache-secret\n"

PATH = "/pwcache/secret.txt"

# What mod_auth_basic logs for a password that is not accepted.
AUTH_FAILURES = ["AH01617", "AH01618"]


def _basic(user, password):
    creds = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Basic {creds}"


class TestPasswordCache:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.httpd_error_log.add_ignored_lognos(AUTH_FAILURES)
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
            '    AuthName "AAA Password Cache Realm"',
            '    AuthBasicProvider file',
            f'    AuthUserFile "{pwfile}"',
            '    Require valid-user',
            '</Directory>',
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            yield
        env.httpd_error_log.remove_ignored_lognos(AUTH_FAILURES)

    def statuses(self, env, passwords):
        """The status of a GET for each of `passwords` in turn, all of them
        on one keep-alive connection, which is what the cache is tied to."""
        conn = http.client.HTTPConnection(env.http_addr, env.http_port,
                                          timeout=10)
        statuses = []
        try:
            for i, password in enumerate(passwords):
                conn.request('GET', PATH, headers={
                    'Host': f"aaa.{env.http_tld}",
                    'Authorization': _basic(USER, password),
                })
                sock = conn.sock
                resp = conn.getresponse()
                body = resp.read().decode()
                if resp.status == 200:
                    assert body == BODY, f"body: {body!r}"
                statuses.append(resp.status)
                if i + 1 < len(passwords):
                    assert conn.sock is sock, \
                        f"the server closed the connection after request" \
                        f" {i + 1} ({resp.status}), so the cache is not reached"
        finally:
            conn.close()
        return statuses

    # The right password fills the cache with a success. The same password
    # with a suffix appended is a different, wrong password, and is denied
    # however much of the cached one it begins with.
    @not_backported("gh-1215", "whole password compared with the cached one")
    def test_pw_cache_020_longer_password_denied(self, env):
        assert self.statuses(env, [PASSWORD, PASSWORD + "X"]) == [200, 401]

    # The other way round: a wrong password which the right one begins with
    # fills the cache with a failure, which must not be the answer for the
    # right password that follows it.
    @not_backported("gh-1215", "whole password compared with the cached one")
    def test_pw_cache_020_longer_right_password_granted(self, env):
        assert self.statuses(env, [PASSWORD[:4], PASSWORD]) == [401, 200]

    # The case the cache exists for: the same credentials over and over on
    # one connection.
    def test_pw_cache_020_repeated_password(self, env):
        assert self.statuses(env, [PASSWORD] * 3) == [200, 200, 200]

    # Each on a connection of its own, where no cache is involved.
    def test_pw_cache_020_single_requests(self, env):
        for password, expected in [(PASSWORD, 200), (PASSWORD + "X", 401),
                                   (PASSWORD[:4], 401)]:
            assert self.statuses(env, [password]) == [expected], \
                f"password {password!r}"
