import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf
from pyhttpd.depends import needs_dependency

from .env import MetadataTestEnv

# The Cookie* directives of an enclosing section (or of the main
# server, for a virtual host) must be inherited by a nested section
# that sets only some of them, and CookieExpires must apply only to
# the section it is set in.  CookieSecure/CookieHttpOnly/
# CookieSameSite exist since 2.4.42, so they are configured on
# 2.4.42 and later; this file can be synced between trunk and
# 2.4.x as is.
MERGE = not_backported("gh-1321", "mod_usertrack config merging")


def configtest(env, lines):
    """Run `httpd -t` on a throwaway config, so the shared
    package server is never disturbed."""
    conf_path = os.path.join(env.gen_dir, "usertrack-configtest.conf")
    modules_conf = os.path.join(env.server_conf_dir, "modules.conf")
    with open(conf_path, "w") as fd:
        fd.write(f'ServerRoot "{env.server_dir}"\n')
        fd.write(f'Include "{modules_conf}"\n')
        fd.write(f'DocumentRoot "{env.server_docs_dir}"\n')
        fd.write(f"Listen {env.http_port2}\n")
        fd.write("<Location />\n")
        for line in lines:
            fd.write(f"    {line}\n")
        fd.write("</Location>\n")
    httpd_bin = os.path.join(env.bin_dir, "httpd")
    return env.run([httpd_bin, "-t", "-f", conf_path])


@needs_dependency("mod_usertrack",
                  MetadataTestEnv.has_shared_module("usertrack"),
                  reason="mod_usertrack not available")
class TestUserTrackMerge:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1")
        os.makedirs(doc_dir, exist_ok=True)
        for name in ["plain", "nested", "off", "short", "session",
                     "insecure"]:
            with open(os.path.join(doc_dir, f"{name}.html"), "w") as f:
                f.write(f"{name}\n")
        cls.has_cookie_attrs = env.httpd_is_at_least("2.4.42")
        attrs = """
            CookieSecure on
            CookieHttpOnly on
            CookieSameSite Strict
            """ if cls.has_cookie_attrs else ""
        insecure = """
            <Location /insecure.html>
                CookieSecure off
            </Location>
            """ if cls.has_cookie_attrs else ""
        conf = HttpdConf(env, extras={
            "base": f"""
            CookieTracking on
            CookieName clicktrack
            CookieDomain .example.com
            CookieExpires 3600
            CookieStyle Cookie
            {attrs}
            """,
            # The vhost sets only CookieName; everything else must be
            # inherited from the main server.
            f"test1.{env.http_tld}": f"""
            CookieName vhosttrack
            <Location /nested.html>
                CookieStyle Cookie2
            </Location>
            <Location /off.html>
                CookieTracking off
            </Location>
            <Location /short.html>
                CookieExpires 60
            </Location>
            <Location /session.html>
                CookieExpires 0
            </Location>
            {insecure}
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def get_cookie(self, env, path, header="set-cookie"):
        r = env.curl_get(env.mkurl("http", "test1", path))
        assert r.response, "no response: server may have crashed"
        assert r.response["status"] == 200, r.response
        return r.response["header"].get(header)

    @MERGE
    def test_metadata_007_01_vhost_inherits_main(self, env):
        cookie = self.get_cookie(env, "/plain.html")
        assert cookie is not None
        assert cookie.startswith("vhosttrack=")
        assert "max-age=3600" in cookie
        assert "domain=.example.com" in cookie
        if self.has_cookie_attrs:
            assert "; Secure" in cookie
            assert "; HttpOnly" in cookie
            assert "; SameSite=Strict" in cookie

    @MERGE
    def test_metadata_007_02_nested_section_inherits(self, env):
        # Only CookieStyle is set in the nested section; tracking,
        # name, domain and expiry come from the enclosing sections.
        cookie = self.get_cookie(env, "/nested.html",
                                 header="set-cookie2")
        assert cookie is not None
        assert cookie.startswith("vhosttrack=")
        assert "max-age=3600" in cookie
        assert "domain=.example.com" in cookie
        assert "version=1" in cookie

    def test_metadata_007_03_tracking_off_overrides(self, env):
        # An explicit "off" in a nested section still wins over the
        # inherited "on" (this also passes without the merge fix).
        assert self.get_cookie(env, "/off.html") is None
        assert self.get_cookie(env, "/off.html",
                               header="set-cookie2") is None

    @MERGE
    def test_metadata_007_04_expires_scoped_to_section(self, env):
        cookie = self.get_cookie(env, "/short.html")
        assert cookie is not None
        assert "max-age=60" in cookie
        # ... and does not leak into the rest of the virtual host.
        cookie = self.get_cookie(env, "/plain.html")
        assert cookie is not None
        assert "max-age=3600" in cookie

    @MERGE
    def test_metadata_007_05_expires_zero_overrides(self, env):
        cookie = self.get_cookie(env, "/session.html")
        assert cookie is not None
        assert cookie.startswith("vhosttrack=")
        assert "max-age=" not in cookie

    @MERGE
    def test_metadata_007_06_secure_off_overrides(self, env):
        # An explicit "off" wins over the inherited "on", while the
        # other inherited attributes stay.
        if not self.has_cookie_attrs:
            pytest.skip("CookieSecure/CookieHttpOnly/CookieSameSite "
                        "need httpd 2.4.42+")
        cookie = self.get_cookie(env, "/insecure.html")
        assert cookie is not None
        assert cookie.startswith("vhosttrack=")
        assert "; Secure" not in cookie
        assert "; HttpOnly" in cookie
        assert "; SameSite=Strict" in cookie

    @MERGE
    @pytest.mark.parametrize("value", [
        # 4294967297 truncated to 1 second via atol()/atoi()
        "4294967297",
        '"4294967297 seconds"',
        # too large even for apr_int64_t: errno == ERANGE
        "99999999999999999999",
    ])
    def test_metadata_007_07_expires_too_large_rejected(self, env, value):
        r = configtest(env, [f"CookieExpires {value}"])
        assert r.exit_code != 0
        assert "bad expires code, value too large" in r.stderr
