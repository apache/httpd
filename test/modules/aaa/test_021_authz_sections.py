"""Require directives before, inside and after a nested <RequireAny> in an
.htaccess file. The nested section is merged into the implicit <RequireAny>
around it, which appends all of its children at once; the directives after it
must then follow the last of them, not replace any.
"""

import os

import pytest

from pyhttpd.conf import HttpdConf

# AH01630: client denied by server configuration
DENIED = ["AH01630"]

HTACCESS = """\
Require expr "%{HTTP:X-Test} == 'before-1'"
Require expr "%{HTTP:X-Test} == 'before-2'"
<RequireAny>
    Require expr "%{HTTP:X-Test} == 'inside-1'"
    Require expr "%{HTTP:X-Test} == 'inside-2'"
    Require expr "%{HTTP:X-Test} == 'inside-3'"
</RequireAny>
Require expr "%{HTTP:X-Test} == 'after-1'"
Require expr "%{HTTP:X-Test} == 'after-2'"
"""


class TestAuthzSections:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.httpd_error_log.add_ignored_lognos(DENIED)
        d = os.path.join(env.server_docs_dir, "authzsections")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "file"), "w", newline='') as fd:
            fd.write("ok\n")
        with open(os.path.join(d, ".htaccess"), "w", newline='') as fd:
            fd.write(HTACCESS)

        conf = HttpdConf(env)
        conf.add([
            f'<Directory "{d}">',
            '    AllowOverride AuthConfig',
            '</Directory>',
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            yield
        env.httpd_error_log.remove_ignored_lognos(DENIED)

    def _status(self, env, value):
        url = env.mkurl("http", "aaa", "/authzsections/file")
        r = env.curl_get(url, options=["-H", f"X-Test: {value}"])
        return r.response["status"]

    @pytest.mark.parametrize("value", [
        "before-1", "before-2",
        "inside-1", "inside-2", "inside-3",
        "after-1", "after-2",
    ])
    def test_authz_sections_230_each_require_applies(self, env, value):
        assert self._status(env, value) == 200

    def test_authz_sections_231_no_match_is_denied(self, env):
        assert self._status(env, "other") == 403
