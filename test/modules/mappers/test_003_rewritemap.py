import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

# a text map is read in pieces of this size
PIECE = 1024


class TestRewriteMapLongLines:

    # a list with more than PIECE characters
    SERVERS = [f"app{i:03}.example.com" for i in range(200)]

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        comment = "# the end of this line is no entry "
        fname = os.path.join(env.gen_dir, "rewritemap.txt")
        with open(fname, "w") as fd:
            fd.write("first 1\n")
            fd.write(f"servers {'|'.join(cls.SERVERS)}\n")
            fd.write(f"{comment.ljust(PIECE, 'x')}hidden 1\n")
            for n in range(-2, 3):
                key = f"len{n}"
                fd.write(f"{key} ".ljust(PIECE + n, "v") + "\n")
            fd.write("last ".ljust(2 * PIECE, "z"))
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"map.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs", with_ssl=False)
        conf.add([
            "RewriteEngine On",
            f"RewriteMap map txt:{fname}",
            r"RewriteRule ^/map/(.*)$ http://result/${map:$1|NONE} [R,L]",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield

    def lookup(self, env, key):
        url = f"http://map.{env.http_tld}:{env.http_port}/map/{key}"
        r = env.curl_raw(url, options=[])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 302
        return r.response["header"]["location"][len("http://result/"):]

    @pytest.mark.parametrize("key, value", [
        ("first", "1"),
        ("hidden/no", "NONE"),
    ])
    def test_rewritemap_003_01_short(self, env, key, value):
        assert self.lookup(env, key) == value

    # the value is not cut
    @not_backported("gh-1357", "RewriteMap long lines")
    def test_rewritemap_003_02_long_value(self, env):
        assert self.lookup(env, "servers").split("%7c") == self.SERVERS

    # the remainder of a line is no entry
    @not_backported("gh-1357", "RewriteMap long lines")
    def test_rewritemap_003_03_remainder(self, env):
        assert self.lookup(env, "hidden") == "NONE"

    # line lengths around the size of a piece, all followed by other entries
    @pytest.mark.parametrize("n", [
        -2, -1, 0,
        pytest.param(1, marks=not_backported("gh-1357", "RewriteMap long lines")),
        pytest.param(2, marks=not_backported("gh-1357", "RewriteMap long lines")),
    ])
    def test_rewritemap_003_04_boundary(self, env, n):
        key = f"len{n}"
        assert self.lookup(env, key) == "v" * (PIECE + n - len(key) - 1)

    # the file ends without a newline, exactly at the end of a piece
    @not_backported("gh-1357", "RewriteMap long lines")
    def test_rewritemap_003_05_last_line(self, env):
        assert self.lookup(env, "last") == "z" * (2 * PIECE - len("last "))
