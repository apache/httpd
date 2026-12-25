"""Nested sections: a section which sets one of the AuthDigest* directives
keeps the others of the enclosing section.
"""

import pytest

from . import digest_client as dc
from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf
from .env import AAATestEnv

CHANGE = ("gh-1290", "merging of the AuthDigest* directives")
MERGE = not_backported(*CHANGE, backported_in="2.4.73")


class TestDigestNestedSections:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docs = env.server_docs_dir.replace('\\', '/')

        def section(path, *lines):
            return [f'<Location "/nested{path}">', *lines, '</Location>']

        conf = HttpdConf(env)
        conf.add([
            f'AliasMatch "^/nested/" "{docs}/digest/default/secret.txt"',
            *section("",
                     'AuthType Digest',
                     f'AuthName "{AAATestEnv.REALM}"',
                     'Require valid-user'),
            *section("/file", f'AuthUserFile "{env.digest_pwfile}"'),

            *section("/file/nccheck", 'AuthDigestNcCheck On'),
            *section("/file/nccheck/none", 'SetEnv unrelated 1'),
            *section("/file/nccheck/other", 'AuthDigestProvider file'),
            *section("/file/nccheck/off", 'AuthDigestNcCheck Off'),

            *section("/file/onetime", 'AuthDigestNonceLifetime 0'),
            *section("/file/onetime/none", 'SetEnv unrelated 1'),
            *section("/file/onetime/other", 'AuthDigestProvider file'),
            *section("/file/onetime/default", 'AuthDigestNonceLifetime 300'),

            *section("/file/domain", 'AuthDigestDomain "/nested/" "/more/"'),
            *section("/file/domain/other", 'AuthDigestProvider file'),
            *section("/file/domain/own", 'AuthDigestDomain "/own/"'),

            # a provider with the password file, which the default provider
            # would not find
            '<AuthnProviderAlias file nested-file>',
            f'    AuthUserFile "{env.digest_pwfile}"',
            '</AuthnProviderAlias>',
            *section("/provider", 'AuthDigestProvider nested-file'),
            *section("/provider/other", 'AuthDigestNcCheck On'),
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            yield

    def get(self, env, path, challenge=None):
        uri = f"/nested{path}"
        options = []
        if challenge:
            auth = dc.build_authorization(
                AAATestEnv.DIGEST_USER, challenge, AAATestEnv.DIGEST_PASSWORD,
                method="GET", uri=uri)
            options = ["-H", f"Authorization: {auth}"]
        return env.curl_get(env.mkurl("http", "aaa", uri), options=options)

    def challenge(self, env, path):
        r = self.get(env, path)
        assert r.response["status"] == 401
        challenge = dc.DigestChallenge.parse(
            r.response["header"]["www-authenticate"])
        assert challenge.realm == AAATestEnv.REALM
        assert challenge.algorithm == "MD5"
        return challenge

    def send_twice(self, env, path):
        """The status of two requests with the same Authorization header."""
        challenge = self.challenge(env, path)
        return [self.get(env, path, challenge).response["status"]
                for _ in range(2)]

    # AuthDigestNcCheck On in the enclosing section
    @pytest.mark.parametrize("path, second", [
        ("/file/nccheck/", 401),
        ("/file/nccheck/none", 401),
        pytest.param("/file/nccheck/other", 401, marks=MERGE),
        ("/file/nccheck/off", 200),
    ])
    def test_digest_180_nccheck(self, env, path, second):
        assert self.send_twice(env, path) == [200, second]

    # AuthDigestNonceLifetime 0 in the enclosing section
    @pytest.mark.parametrize("path, second", [
        ("/file/onetime/", 401),
        ("/file/onetime/none", 401),
        pytest.param("/file/onetime/other", 401, marks=MERGE),
        ("/file/onetime/default", 200),
    ])
    def test_digest_181_nonce_lifetime(self, env, path, second):
        assert self.send_twice(env, path) == [200, second]

    # AuthDigestDomain in the enclosing section: replaced, not added to
    @pytest.mark.parametrize("path, domain", [
        ("/file/domain/", "/nested/ /more/"),
        pytest.param("/file/domain/other", "/nested/ /more/", marks=MERGE),
        ("/file/domain/own", "/own/"),
    ])
    def test_digest_182_domain(self, env, path, domain):
        assert self.challenge(env, path).domain == domain

    # AuthDigestProvider in the enclosing section. Without it the file
    # provider logs an error for the missing AuthUserFile.
    @pytest.mark.parametrize("path, second", [
        ("/provider/", 200),
        pytest.param("/provider/other", 401,
                     marks=skip_not_backported(*CHANGE,
                                               backported_in="2.4.73")),
    ])
    def test_digest_183_provider(self, env, path, second):
        assert self.send_twice(env, path) == [200, second]
