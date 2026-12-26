import os
import shutil

import pytest

from pyhttpd.conf import HttpdConf


class TestInvalidateHeader:
    """PR 59744: a PUT/POST/DELETE invalidating a cached disk entry leaves
    it unable to revalidate (AH00717)."""

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        cache_dir = os.path.join(env.gen_dir, "cache-invalidate")
        if os.path.exists(cache_dir):
            shutil.rmtree(cache_dir)
        os.makedirs(cache_dir, exist_ok=True)
        conf = HttpdConf(env, extras={
            f"cgi.{env.http_tld}": [
                'CacheEnable disk /invalidate_test.py',
                f'CacheRoot "{cache_dir}"',
                'CacheHeader On',
                'CacheQuickHandler off',
            ],
        })
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    def test_cache_005_01(self, env):
        """GET caches the entity, two POSTs invalidate it in a row: no
        AH00717 in the error log, and a later plain GET revalidates
        (X-Cache: REVALIDATE) instead of doing an unconditional refetch
        (X-Cache: MISS)."""
        url = env.mkurl("http", "cgi", "/invalidate_test.py")
        start_pos = env.httpd_error_log.current_pos()

        r = env.curl_get(url)
        assert r.response["status"] == 200

        r = env.curl_post_data(url, data="x=1")
        assert r.response["status"] == 200

        r = env.curl_post_data(url, data="x=2")
        assert r.response["status"] == 200

        r = env.curl_get(url)
        assert r.response["status"] == 200
        x_cache = r.response["header"].get("x-cache", "")
        assert x_cache.startswith("REVALIDATE"), (
            f"expected a revalidated cache hit after invalidation, "
            f"got X-Cache: {x_cache!r}"
        )

        with open(env.httpd_error_log.path) as fd:
            fd.seek(start_pos)
            log_tail = fd.read()
        assert "AH00717" not in log_tail, (
            f"AH00717 (Premature end of cache headers) logged "
            f"after invalidation sequence:\n{log_tail}"
        )
