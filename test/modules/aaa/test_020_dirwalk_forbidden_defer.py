"""BZ 70190: a directory-walk filesystem failure (a broken symlink, a
directory search permissions deny) must not leak past authentication as
a 403; an unauthenticated client has to see the same 401 as any other
request under an AuthType-protected tree, not learn about the
filesystem state underneath it.
"""

import base64
import os
import sys

import pytest

from pyhttpd.conf import HttpdConf
from .env import AAATestEnv

USER = "dirwalkuser"
PASSWORD = "dirwalkpass2617"

# What ap_directory_walk() logs for the deliberately broken symlink and
# the denied directory in this test, on every request to them. On
# Windows a dangling symlink isn't caught by the walk at all; it only
# fails later when the handler opens it (AH00132).
DIRWALK_ERRORS = ["AH00037", "AH00035", "AH00529", "AH00132"]


def _docdir(env):
    return os.path.join(env.server_docs_dir, "dirwalk")


class TestDirwalkForbiddenDefer:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.httpd_error_log.add_ignored_lognos(DIRWALK_ERRORS)
        d = _docdir(env)
        os.makedirs(os.path.join(d, "auth", "ok"), exist_ok=True)
        os.makedirs(os.path.join(d, "auth", "broken"), exist_ok=True)
        os.makedirs(os.path.join(d, "auth", "denied"), exist_ok=True)
        os.makedirs(os.path.join(d, "noauth", "broken"), exist_ok=True)

        with open(os.path.join(d, "auth", "ok", "ok"), "w", newline='') as fd:
            fd.write("ok\n")
        os.symlink("not_there", os.path.join(d, "auth", "broken", "broken"))
        os.symlink("not_there", os.path.join(d, "noauth", "broken", "broken"))

        pwfile = os.path.join(env.server_dir, "dirwalk.passwd")
        AAATestEnv.write_basic_pwfile(pwfile, {USER: PASSWORD})

        conf = HttpdConf(env)
        conf.add([
            f'<Directory "{d}/auth">',
            '    AuthType Basic',
            '    AuthName "Dirwalk Realm"',
            f'    AuthUserFile "{pwfile}"',
            '    Require valid-user',
            '</Directory>',
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            # A denied directory is set up after the restart, to keep the
            # permission change out of the (root-run) install/restart path.
            os.chmod(os.path.join(d, "auth", "denied"), 0)
            yield
            os.chmod(os.path.join(d, "auth", "denied"), 0o755)
        env.httpd_error_log.remove_ignored_lognos(DIRWALK_ERRORS)

    def _get(self, env, path, auth=None):
        url = env.mkurl("http", "aaa", f"/dirwalk/{path}")
        options = ["-u", f"{auth[0]}:{auth[1]}"] if auth else []
        return env.curl_get(url, options=options)

    def test_dirwalk_200_unauthenticated_broken_symlink_is_401(self, env):
        r = self._get(env, "auth/broken/broken")
        assert r.response["status"] == 401

    def test_dirwalk_201_unauthenticated_denied_dir_is_401(self, env):
        r = self._get(env, "auth/denied/denied")
        assert r.response["status"] == 401

    def test_dirwalk_202_authenticated_broken_symlink_still_403(self, env):
        r = self._get(env, "auth/broken/broken", auth=(USER, PASSWORD))
        assert r.response["status"] == 403

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="chmod does not deny directory search on Windows")
    def test_dirwalk_203_authenticated_denied_dir_still_403(self, env):
        r = self._get(env, "auth/denied/denied", auth=(USER, PASSWORD))
        assert r.response["status"] == 403

    def test_dirwalk_204_authenticated_ok_file_is_served(self, env):
        r = self._get(env, "auth/ok/ok", auth=(USER, PASSWORD))
        assert r.response["status"] == 200
        assert r.response["body"].decode() == "ok\n"

    def test_dirwalk_205_no_authtype_tree_is_still_403_directly(self, env):
        r = self._get(env, "noauth/broken/broken")
        assert r.response["status"] == 403


class TestDirwalkForbiddenDeferOtherScopes:
    """AuthType reaching a dirwalk failure only through Location,
    DirectoryMatch, Files or If, none of which are known until after
    ap_directory_walk() itself has already returned.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.httpd_error_log.add_ignored_lognos(DIRWALK_ERRORS)
        # DirectoryMatch is matched against r->filename, which httpd has
        # already resolved to a canonical, forward-slash path, so the
        # pattern needs one too, even on Windows.
        d = os.path.join(os.path.realpath(env.server_docs_dir), "dwscopes")
        d_re = d.replace(os.sep, '/')
        for sub in ("loc", "dm", "files", "iff"):
            os.makedirs(os.path.join(d, sub, "broken"), exist_ok=True)
            os.symlink("not_there", os.path.join(d, sub, "broken", "broken"))

        pwfile = os.path.join(env.server_dir, "dwscopes.passwd")
        AAATestEnv.write_basic_pwfile(pwfile, {USER: PASSWORD})

        def _auth_block(*extra):
            return [
                '    AuthType Basic',
                '    AuthName "Dwscopes Realm"',
                f'    AuthUserFile "{pwfile}"',
                '    Require valid-user',
                *extra,
            ]

        conf = HttpdConf(env)
        conf.add([
            '<Location "/dwscopes/loc">',
            *_auth_block(),
            '</Location>',
            f'<DirectoryMatch "^{d_re}/dm(/.*)?$">',
            *_auth_block(),
            '</DirectoryMatch>',
            f'<Directory "{d}/files">',
            '    <Files "broken">',
            *_auth_block(),
            '    </Files>',
            '</Directory>',
            f'<Directory "{d}/iff">',
            '    <If "true">',
            *_auth_block(),
            '    </If>',
            '</Directory>',
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            yield
        env.httpd_error_log.remove_ignored_lognos(DIRWALK_ERRORS)

    def _get(self, env, path, auth=None):
        url = env.mkurl("http", "aaa", f"/dwscopes/{path}")
        options = ["-u", f"{auth[0]}:{auth[1]}"] if auth else []
        return env.curl_get(url, options=options)

    @pytest.mark.parametrize("scope", ["loc", "dm", "files", "iff"])
    def test_dirwalk_210_unauthenticated_is_401(self, env, scope):
        r = self._get(env, f"{scope}/broken/broken")
        assert r.response["status"] == 401

    @pytest.mark.parametrize("scope", ["loc", "dm", "files", "iff"])
    def test_dirwalk_211_authenticated_still_403(self, env, scope):
        r = self._get(env, f"{scope}/broken/broken", auth=(USER, PASSWORD))
        assert r.response["status"] == 403


class TestDirwalkForbiddenDeferRegressions:
    """A deferred Forbidden must still look like ap_directory_walk()'s own
    403: no directory directive applied twice, and no later phase (content
    negotiation) getting a chance to answer before the Forbidden does.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.httpd_error_log.add_ignored_lognos(DIRWALK_ERRORS)
        d = os.path.join(os.path.realpath(env.server_docs_dir), "dwregress")
        d_re = d.replace(os.sep, '/')
        os.makedirs(os.path.join(d, "dup", "broken"), exist_ok=True)
        os.symlink("not_there", os.path.join(d, "dup", "broken", "broken"))
        os.makedirs(os.path.join(d, "mv"), exist_ok=True)
        os.symlink("not_there", os.path.join(d, "mv", "broken"))
        with open(os.path.join(d, "mv", "broken.html"), "w") as fd:
            fd.write("alternate\n")
        os.makedirs(os.path.join(d, "htaccess", "secret"), exist_ok=True)
        with open(os.path.join(d, "htaccess", "secret", "file"), "w",
                  newline='') as fd:
            fd.write("ok\n")
        with open(os.path.join(d, "htaccess", "secret", ".htaccess"), "w",
                  newline='') as fd:
            fd.write("Require all granted\n")

        pwfile = os.path.join(env.server_dir, "dwregress.passwd")
        AAATestEnv.write_basic_pwfile(pwfile, {USER: PASSWORD})

        conf = HttpdConf(env)
        conf.add([
            f'LoadModule negotiation_module "{env.libexec_dir}/mod_negotiation.so"',
            f'<Directory "{d}/dup">',
            '    Header always add X-Dup-Test one',
            '    AuthType Basic',
            '    AuthName "Dwregress Realm"',
            f'    AuthUserFile "{pwfile}"',
            '    Require valid-user',
            '</Directory>',
            f'<Directory "{d}/mv">',
            '    Options FollowSymLinks MultiViews',
            '    AuthType Basic',
            '    AuthName "Dwregress Realm"',
            f'    AuthUserFile "{pwfile}"',
            '    Require valid-user',
            '</Directory>',
            f'<Directory "{d}/htaccess">',
            '    AllowOverride AuthConfig',
            '</Directory>',
            f'<DirectoryMatch "^{d_re}/htaccess/secret$">',
            '    AuthType Basic',
            '    AuthName "Dwregress Realm"',
            f'    AuthUserFile "{pwfile}"',
            '    Require valid-user',
            '</DirectoryMatch>',
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            # The unreadable .htaccess is set up after the restart, to keep
            # the permission change out of the (root-run) install/restart
            # path (same reasoning as "auth/denied" above).
            os.chmod(os.path.join(d, "htaccess", "secret", ".htaccess"), 0)
            yield
            os.chmod(os.path.join(d, "htaccess", "secret", ".htaccess"),
                     0o644)
        env.httpd_error_log.remove_ignored_lognos(DIRWALK_ERRORS)

    def _get(self, env, path, auth=None):
        url = env.mkurl("http", "aaa", f"/dwregress/{path}")
        options = ["-u", f"{auth[0]}:{auth[1]}"] if auth else []
        return env.curl_get(url, options=options)

    def _raw_get(self, env, path, auth=None):
        host = f"aaa.{env.http_tld}:{env.http_port}"
        authline = ""
        if auth:
            b64 = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
            authline = f"Authorization: Basic {b64}\r\n"
        req = (f"GET /dwregress/{path} HTTP/1.1\r\n"
               f"Host: {host}\r\n{authline}Connection: close\r\n\r\n")
        return env.raw_request(req).decode(errors="replace")

    def test_dirwalk_220_header_not_applied_twice(self, env):
        resp = self._raw_get(env, "dup/broken/broken")
        assert resp.count("X-Dup-Test:") == 1
        resp = self._raw_get(env, "dup/broken/broken", auth=(USER, PASSWORD))
        assert resp.count("X-Dup-Test:") == 1

    def test_dirwalk_221_multiviews_does_not_preempt_forbidden(self, env):
        r = self._get(env, "mv/broken", auth=(USER, PASSWORD))
        assert r.response["status"] == 403
        assert "content-location" not in r.response["header"]

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="chmod does not deny .htaccess reads on Windows")
    def test_dirwalk_222_htaccess_forbidden_leaves_no_trailing_slash(self, env):
        """An unreadable .htaccess bails out of the walk mid-directory; the
        temporary trailing slash used while probing that directory must not
        survive into the later <DirectoryMatch> regex pass, or an
        exact-match pattern providing AuthType silently stops matching and
        the deferred Forbidden is exposed unauthenticated again.
        """
        r = self._get(env, "htaccess/secret/file")
        assert r.response["status"] == 401
