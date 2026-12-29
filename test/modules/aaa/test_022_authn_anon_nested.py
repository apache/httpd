"""Nested sections: a section which sets one of the Anonymous*
directives keeps the others of the enclosing section.  A section which
sets Anonymous itself replaces the enclosing user list, it does not add
to it.
"""

import base64
import time

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

CHANGE = ("gh-1405", "merging of the Anonymous* directives")
MERGE = not_backported(*CHANGE)

EMAIL = "guest@example.org"
BAD_EMAIL = "not-an-email"


def _basic(user, password):
    creds = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Basic {creds}"


class TestAuthnAnonNestedSections:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("authn_anon"),
                    "mod_authn_anon not available",
                    dep="mod_authn_anon",
                    detected=f"no mod_authn_anon.so in {env.libexec_dir}")
        # What mod_auth_basic logs for a user/password that is not accepted.
        env.httpd_error_log.add_ignored_lognos(["AH01617", "AH01618"])
        docs = env.server_docs_dir.replace('\\', '/')

        def section(path, *lines):
            return [f'<Location "{path}">', *lines, '</Location>']

        def parent(path, *lines):
            return section(path,
                           'AuthType Basic',
                           'AuthName "AAA Anon Realm"',
                           'AuthBasicProvider anon',
                           'Require valid-user',
                           *lines)

        conf = HttpdConf(env)
        conf.add([
            # Anonymous_LogEmail logs at info level.
            'LogLevel authn_anon:info',
            f'AliasMatch "^/anon" "{docs}/digest/default/secret.txt"',

            # A named user list, with email verification.
            *parent("/anon",
                    'Anonymous guest',
                    'Anonymous_VerifyEmail On'),
            *section("/anon/none", 'SetEnv unrelated 1'),
            *section("/anon/flagonly", 'Anonymous_LogEmail Off'),
            *section("/anon/ownlist", 'Anonymous bob'),

            # Any user ID, with email verification.
            *parent("/anonany",
                    'Anonymous *',
                    'Anonymous_VerifyEmail On'),
            *section("/anonany/flagonly", 'Anonymous_LogEmail Off'),
            *section("/anonany/ownlist", 'Anonymous bob'),

            # Blank passwords and blank user IDs allowed.
            *parent("/anonflags",
                    'Anonymous guest',
                    'Anonymous_MustGiveEmail Off',
                    'Anonymous_NoUserId On'),
            *section("/anonflags/flagonly", 'Anonymous_VerifyEmail On'),
            *section("/anonflags/ownlist", 'Anonymous bob'),

            # The entered email is not logged here...
            *parent("/anonlog",
                    'Anonymous guest',
                    'Anonymous_LogEmail Off'),
            *section("/anonlog/ownlist", 'Anonymous bob'),
            # ...but it is here, as a control for the log check below.
            *parent("/anonlogon",
                    'Anonymous guest',
                    'Anonymous_LogEmail On'),
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            yield
        env.httpd_error_log.remove_ignored_lognos(["AH01617", "AH01618"])

    def status(self, env, path, user, password):
        r = env.curl_get(env.mkurl("http", "aaa", path),
                         options=["-H",
                                  f"Authorization: {_basic(user, password)}"])
        return r.response["status"]

    # The enclosing section, and one which sets no Anonymous* directive.
    @pytest.mark.parametrize("path, user, password, status", [
        ("/anon/", "guest", EMAIL, 200),
        ("/anon/", "guest", BAD_EMAIL, 401),
        ("/anon/", "bob", EMAIL, 401),
        ("/anon/none", "guest", EMAIL, 200),
        ("/anon/none", "guest", BAD_EMAIL, 401),
        ("/anonany/", "someone", EMAIL, 200),
        ("/anonany/", "someone", BAD_EMAIL, 401),
        ("/anonflags/", "guest", "", 200),
        ("/anonflags/", "", EMAIL, 200),
        ("/anonflags/", "bob", EMAIL, 401),
    ])
    def test_anon_220_enclosing(self, env, path, user, password, status):
        assert self.status(env, path, user, password) == status

    # A section setting only a flag keeps the enclosing user list (or
    # "Anonymous *") and the other flags.
    @pytest.mark.parametrize("path, user, password, status", [
        pytest.param("/anon/flagonly", "guest", EMAIL, 200, marks=MERGE),
        ("/anon/flagonly", "guest", BAD_EMAIL, 401),
        ("/anon/flagonly", "bob", EMAIL, 401),
        pytest.param("/anonany/flagonly", "someone", EMAIL, 200,
                     marks=MERGE),
        ("/anonany/flagonly", "someone", BAD_EMAIL, 401),
        pytest.param("/anonflags/flagonly", "guest", EMAIL, 200,
                     marks=MERGE),
        pytest.param("/anonflags/flagonly", "", EMAIL, 200, marks=MERGE),
        ("/anonflags/flagonly", "guest", "", 401),
    ])
    def test_anon_221_flag_only_section(self, env, path, user, password,
                                        status):
        assert self.status(env, path, user, password) == status

    # A section setting Anonymous replaces the enclosing user list --
    # including "Anonymous *" -- but keeps the enclosing flags.
    @pytest.mark.parametrize("path, user, password, status", [
        ("/anon/ownlist", "bob", EMAIL, 200),
        pytest.param("/anon/ownlist", "bob", BAD_EMAIL, 401, marks=MERGE),
        ("/anon/ownlist", "guest", EMAIL, 401),
        ("/anonany/ownlist", "bob", EMAIL, 200),
        pytest.param("/anonany/ownlist", "bob", BAD_EMAIL, 401,
                     marks=MERGE),
        ("/anonany/ownlist", "someone", EMAIL, 401),
        pytest.param("/anonflags/ownlist", "bob", "", 200, marks=MERGE),
        pytest.param("/anonflags/ownlist", "", EMAIL, 200, marks=MERGE),
        ("/anonflags/ownlist", "guest", EMAIL, 401),
    ])
    def test_anon_222_own_user_list(self, env, path, user, password, status):
        assert self.status(env, path, user, password) == status

    # Anonymous_LogEmail Off in the enclosing section is kept by a
    # section which sets its own user list: the entered email is not
    # written to the error log.
    @MERGE
    def test_anon_223_log_email_kept(self, env):
        marker = "anonlog-marker@example.org"
        control = "anonlog-control@example.org"
        assert self.status(env, "/anonlog/ownlist", "bob", marker) == 200
        # A login which is logged, after the one which must not be: once
        # this reaches the log, the earlier one would have too.
        assert self.status(env, "/anonlogon/", "guest", control) == 200
        deadline = time.time() + 10
        log = ""
        while time.time() < deadline:
            with open(env.httpd_error_log.path, errors='replace') as fd:
                log = fd.read()
            if control in log:
                break
            time.sleep(0.1)
        assert control in log, "control login was not logged"
        assert marker not in log, \
            "email logged despite Anonymous_LogEmail Off in enclosing section"
