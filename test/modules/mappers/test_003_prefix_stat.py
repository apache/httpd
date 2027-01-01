import os

import pytest

from pyhttpd.conf import HttpdConf


def _write(path, content):
    with open(path, "w") as f:
        f.write(content)


class TestRewritePrefixStatBoundary:
    """prefix_stat()'s DocumentRoot check is a plain string-prefix match.
    Without a trailing slash on DocumentRoot, a sibling directory that
    merely shares that prefix (e.g. "shop-staging" vs. "shop") must not
    be treated as living inside it.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        base = os.path.join(env.server_docs_dir, "prefixstat")

        noslash_root = os.path.join(base, "noslash", "shop")
        noslash_sibling = os.path.join(base, "noslash", "shop-staging")
        os.makedirs(noslash_root, exist_ok=True)
        os.makedirs(noslash_sibling, exist_ok=True)
        _write(os.path.join(noslash_sibling, "secret.php"), "SECRET-STAGING\n")

        slash_root = os.path.join(base, "slash", "shop")
        slash_sibling = os.path.join(base, "slash", "shop-staging")
        os.makedirs(slash_root, exist_ok=True)
        os.makedirs(slash_sibling, exist_ok=True)
        _write(os.path.join(slash_sibling, "secret.php"), "SECRET-STAGING\n")

        unsafe_root = os.path.join(base, "unsafe", "shop")
        unsafe_sibling = os.path.join(base, "unsafe", "shop-staging")
        os.makedirs(unsafe_root, exist_ok=True)
        os.makedirs(unsafe_sibling, exist_ok=True)
        _write(os.path.join(unsafe_sibling, "secret.php"), "SECRET-STAGING\n")

        normal_root = os.path.join(base, "normal", "shop")
        os.makedirs(normal_root, exist_ok=True)
        _write(os.path.join(normal_root, "index.php"), "SHOP-HOME\n")

        conf = HttpdConf(env)
        conf.add([
            f'<Directory "{base}">',
            "    Require all granted",
            "</Directory>",
        ])

        conf.start_vhost(domains=[f"prefixstat-noslash.{env.http_tld}"],
                          port=env.http_port, doc_root=f'"{noslash_root}"',
                          with_ssl=False)
        conf.add([
            "RewriteEngine On",
            r'RewriteRule "^(.*)\.html$" "$1.php"',
        ])
        conf.end_vhost()

        conf.start_vhost(domains=[f"prefixstat-slash.{env.http_tld}"],
                          port=env.http_port, doc_root=f'"{slash_root}/"',
                          with_ssl=False)
        conf.add([
            "RewriteEngine On",
            r'RewriteRule "^(.*)\.html$" "$1.php"',
        ])
        conf.end_vhost()

        conf.start_vhost(domains=[f"prefixstat-unsafe.{env.http_tld}"],
                          port=env.http_port, doc_root=f'"{unsafe_root}"',
                          with_ssl=False)
        conf.add([
            "RewriteEngine On",
            r'RewriteRule "^(.*)\.html$" "$1.php" [UnsafePrefixStat]',
        ])
        conf.end_vhost()

        conf.start_vhost(domains=[f"prefixstat-normal.{env.http_tld}"],
                          port=env.http_port, doc_root=f'"{normal_root}"',
                          with_ssl=False)
        conf.add([
            "RewriteEngine On",
            r'RewriteRule "^(.*)\.html$" "$1.php"',
        ])
        conf.end_vhost()

        conf.install()
        assert env.apache_restart() == 0
        cls.noslash_sibling = noslash_sibling
        cls.slash_sibling = slash_sibling
        cls.unsafe_sibling = unsafe_sibling
        cls.normal_root = normal_root
        yield

    def test_prefix_stat_001_sibling_escape_blocked(self, env):
        # DocumentRoot "<base>/noslash/shop" (no trailing slash): a
        # substitution into the sibling "<base>/noslash/shop-staging" must
        # not be accepted as "inside" the DocumentRoot.
        url = (f"http://prefixstat-noslash.{env.http_tld}:{env.http_port}"
               f"{self.noslash_sibling}/secret.html")
        r = env.curl_raw(url, options=[])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 404, \
            f"sibling directory must not be reachable, got {r.response['status']}"

    def test_prefix_stat_002_trailing_slash_stays_safe(self, env):
        # must-not-regress: a trailing slash on DocumentRoot was already
        # safe before the fix and must remain so.
        url = (f"http://prefixstat-slash.{env.http_tld}:{env.http_port}"
               f"{self.slash_sibling}/secret.html")
        r = env.curl_raw(url, options=[])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 404, \
            f"sibling directory must not be reachable, got {r.response['status']}"

    def test_prefix_stat_003_unsafe_prefix_stat_opt_in_unchanged(self, env):
        # must-not-regress: an admin who explicitly set [UnsafePrefixStat]
        # asked for the old behaviour and must still get it.
        url = (f"http://prefixstat-unsafe.{env.http_tld}:{env.http_port}"
               f"{self.unsafe_sibling}/secret.html")
        r = env.curl_raw(url, options=[])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 200, \
            f"[UnsafePrefixStat] must still bypass the check, got {r.response['status']}"
        assert r.response["body"].decode() == "SECRET-STAGING\n"

    def test_prefix_stat_004_substitution_inside_docroot_still_served(self, env):
        # must-not-regress: a substitution that genuinely stays inside
        # DocumentRoot must still be accepted, not wrongly rejected.
        url = (f"http://prefixstat-normal.{env.http_tld}:{env.http_port}"
               f"{self.normal_root}/index.html")
        r = env.curl_raw(url, options=[])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 200, \
            f"substitution inside DocumentRoot must be served, got {r.response['status']}"
        assert r.response["body"].decode() == "SHOP-HOME\n"
