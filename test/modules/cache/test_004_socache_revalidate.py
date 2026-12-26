import os

import pytest

from pyhttpd.conf import HttpdConf


class TestCacheSocacheRevalidate:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        docs = os.path.join(env.gen_dir, "apache/htdocs/revtest")
        os.makedirs(docs, exist_ok=True)
        self.body = b"X" * 512 + b"\n"
        with open(os.path.join(docs, "revalidate.bin"), "wb") as f:
            f.write(self.body)
        conf = HttpdConf(env, extras={
            f"cgi.{env.http_tld}": [
                f'Alias /revtest {docs}',
                f'<Directory {docs}>',
                '  Require all granted',
                '  Header set Cache-Control "max-age=0, must-revalidate"',
                '</Directory>',
                'CacheSocache shmcb',
                'CacheSocacheMaxSize 102400',
                'CacheEnable socache /revtest/revalidate.bin',
            ],
        })
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    def test_cache_004_01_revalidate_keeps_body(self, env):
        """A socache cache entry that is revalidated with a 304 must keep its
        body. mod_cache_socache rewrites the single headers+body blob on
        store_headers(); when the revalidation stores no new body it must not
        drop the cached one (PR 69512). The resource is always stale
        (max-age=0, must-revalidate) and the static handler answers the
        conditional request with 304, so every request after the first
        revalidates."""
        url = env.mkurl("http", "cgi", "/revtest/revalidate.bin")
        sizes = []
        for _ in range(5):
            r = env.curl_get(url)
            assert r.response["status"] == 200, f"{r.response}"
            sizes.append(len(r.response["body"]))
        assert sizes == [513] * 5, (
            f"revalidation dropped the cached body: sizes per request {sizes}"
        )
        env.httpd_error_log.ignore_recent()
