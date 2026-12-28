import os
import sys

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf

NOT_BACKPORTED = skip_not_backported("gh-NNNN", "failed alias is an error")


class TestAliasMapping:
    """A URL which matches an alias but cannot be mapped to a file gets an
    error response; it is not handled as a request for another path."""

    ALIAS_DIR = "alias-target"

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        target = os.path.join(env.server_dir, self.ALIAS_DIR).replace("\\", "/")
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, "file.txt"), "w", newline="") as f:
            f.write("aliased\n")
        with open(os.path.join(target, "map.txt"), "w", newline="") as f:
            f.write(f"{target}/file.txt")

        conf = HttpdConf(env, extras={
            'base': [
                f'<Directory "{target}">',
                '    Require all granted',
                '</Directory>',
            ],
            f"test1.{env.http_tld}": [
                f'Alias "/plain/" "{target}/"',
                # the substitution result is limited to 64K
                f'AliasMatch "^/match/(.*)$" "{target}/{"$1" * 10}"',
                # the name of the file to serve is read from another file,
                # which exists for one of the two locations only
                '<Location "/expr-good">',
                f'    Alias "%{{file:{target}/map.txt}}"',
                '</Location>',
                '<Location "/expr-bad">',
                f'    Alias "%{{file:{target}/no-map.txt}}"',
                '</Location>',
            ],
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    @pytest.mark.parametrize("path", ["/plain/file.txt", "/expr-good"])
    def test_alias_003_01_mapped(self, env, path):
        r = env.curl_get(env.mkurl("http", "test1", path))
        assert r.response["status"] == 200
        assert r.response["body"] == b"aliased\n"

    @pytest.mark.parametrize(["path", "status", "lognos"], [
        # 2.4.x gives up on the alias and logs AH00127 for the DocumentRoot
        pytest.param("/plain/" + "x/" * 3000, 403, ["AH10297", "AH00127"],
                     id="path-too-long",
                     marks=pytest.mark.skipif(sys.platform == "win32",
                                              reason="paths can be longer")),
        pytest.param("/match/" + "x" * 7000, 500, ["AH00672"],
                     id="substitution-too-long", marks=NOT_BACKPORTED),
        pytest.param("/expr-bad", 500, ["AH02825", "AH03298"],
                     id="expression-fails", marks=NOT_BACKPORTED),
    ])
    def test_alias_003_02_not_mapped(self, env, path, status, lognos):
        r = env.curl_get(env.mkurl("http", "test1", path))
        env.httpd_error_log.ignore_recent(lognos=lognos)
        assert r.response["status"] == status

    @NOT_BACKPORTED
    def test_alias_003_03_substituted_path_too_long(self, env):
        # ten times 900 characters: no path, but less than the 64K limit
        r = env.curl_get(env.mkurl("http", "test1", "/match/" + "x" * 900))
        env.httpd_error_log.ignore_recent(
            matches=[r'.*Cannot map GET /match/x+ .*to file.*'])
        assert r.response["status"] == 403
