import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

MERGE = not_backported("gh-1325", "mod_userdir enabled/disabled user merging")


class TestUserdirMerge:
    """A virtual host which sets UserDir must not lose the users the
    main server disabled (or enabled) with UserDir disabled/enabled
    <users>: merge_userdir_config() used to take both lists from the
    virtual host only, so /~blocked/ was served there.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("userdir"),
                    "need mod_userdir for this",
                    dep="mod_userdir",
                    detected=f"no mod_userdir.so in {env.libexec_dir}")
        cls.base = os.path.join(env.server_dir, "htdocs", "userdir-merge")
        for user in ("blocked", "alice", "carol"):
            docdir = os.path.join(cls.base, user, "public_html")
            os.makedirs(docdir, exist_ok=True)
            with open(os.path.join(docdir, "index.html"), "w") as f:
                f.write(f"userdir {user}\n")

    def _configure(self, env, main_lines, vhost_lines):
        pattern = os.path.join(self.base, "*", "public_html")
        conf = HttpdConf(env, extras={
            "base": [f'UserDir "{pattern}"'] + main_lines + [
                f'<Directory "{self.base}">',
                "    Require all granted",
                "</Directory>",
            ],
            f"test1.{env.http_tld}": vhost_lines,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        return pattern

    def _get(self, env, user):
        return env.curl_get(env.mkurl("http", "test1",
                                      f"/~{user}/index.html"))

    # The main server disables one user; the virtual host only repeats
    # the UserDir path.  The disabled user stays disabled there, and
    # other users are still served.
    @MERGE
    def test_mappers_003_01_disabled_user_inherited(self, env):
        # Repeat the path in the vhost, as an admin copying the main
        # server setting would: that alone used to drop the list.
        pattern = os.path.join(self.base, "*", "public_html")
        self._configure(env, ["UserDir disabled blocked"],
                        [f'UserDir "{pattern}"'])
        r = self._get(env, "blocked")
        assert r.response["status"] == 404, r.response["status"]
        r = self._get(env, "alice")
        assert r.response["status"] == 200, r.response["status"]
        assert r.response["body"] == b"userdir alice\n"

    # The mirror image: the main server disables UserDir for everyone
    # except alice; a virtual host setting only the path must keep
    # both the global disable and the enabled exception.
    @MERGE
    def test_mappers_003_02_enabled_user_inherited(self, env):
        pattern = os.path.join(self.base, "*", "public_html")
        self._configure(env,
                        ["UserDir disabled", "UserDir enabled alice"],
                        [f'UserDir "{pattern}"'])
        r = self._get(env, "alice")
        assert r.response["status"] == 200, r.response["status"]
        assert r.response["body"] == b"userdir alice\n"
        r = self._get(env, "carol")
        assert r.response["status"] == 404, r.response["status"]

    # A list set in the virtual host replaces the main server's
    # list rather than merging with it: the virtual host disabling
    # carol means the main server's disabled list (blocked) no
    # longer applies there.
    @MERGE
    def test_mappers_003_03_vhost_lists_replace_main_lists(self, env):
        pattern = os.path.join(self.base, "*", "public_html")
        self._configure(env, ["UserDir disabled blocked"],
                        [f'UserDir "{pattern}"',
                         "UserDir disabled carol",
                         "UserDir enabled blocked"])
        r = self._get(env, "carol")
        assert r.response["status"] == 404, r.response["status"]
        for user in ("blocked", "alice"):
            r = self._get(env, user)
            assert r.response["status"] == 200, (user, r.response["status"])
            assert r.response["body"] == f"userdir {user}\n".encode()

    # A bare "UserDir disabled" in the virtual host disables
    # everyone there: the main server's enabled exceptions are
    # not inherited into it.
    @MERGE
    def test_mappers_003_04_bare_disable_inherits_no_exceptions(self, env):
        pattern = os.path.join(self.base, "*", "public_html")
        self._configure(env,
                        ["UserDir disabled", "UserDir enabled alice"],
                        [f'UserDir "{pattern}"', "UserDir disabled"])
        for user in ("alice", "carol"):
            r = self._get(env, user)
            assert r.response["status"] == 404, (user, r.response["status"])

    # A bare "UserDir enabled" in the virtual host still keeps
    # the main server's disabled list.
    @MERGE
    def test_mappers_003_05_bare_enable_keeps_disabled(self, env):
        pattern = os.path.join(self.base, "*", "public_html")
        self._configure(env, ["UserDir disabled blocked"],
                        [f'UserDir "{pattern}"', "UserDir enabled"])
        r = self._get(env, "blocked")
        assert r.response["status"] == 404, r.response["status"]
        r = self._get(env, "alice")
        assert r.response["status"] == 200, r.response["status"]
