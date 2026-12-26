import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


class TestCacheControl:

    # not to be stored by a shared cache
    PRIVATE = [
        'private',
        'max-age=60, private',
        # a malformed directive does not hide the others
        'private max-age=60',
        'max-age=60 private',
        'private; max-age=60',
        'max-age=60; private',
        'max-age = 60, no-store',
        'ext=a/b, private',
        'ext=\\"a\\"b, no-store',
        '=, private',
        '\\"ext\\", private',
    ]
    PUBLIC = [
        'max-age=60',
        'ext=a/b, max-age=60',
        'ext=\\"a, private\\", max-age=60',
        'ext=\\"a\\\\\\", private\\", max-age=60',
    ]

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docs = os.path.join(env.gen_dir, "apache/htdocs/cctest")
        os.makedirs(docs, exist_ok=True)
        lines = [
            f'Alias /cctest {docs}',
            f'<Directory {docs}>',
            '  Require all granted',
        ]
        for i, value in enumerate(cls.PRIVATE + cls.PUBLIC):
            with open(os.path.join(docs, f"{i}.txt"), "w") as fd:
                fd.write(f"{i}\n")
            lines += [
                f'  <Files {i}.txt>',
                f'    Header set Cache-Control "{value}"',
                '  </Files>',
            ]
        lines += [
            '</Directory>',
            'CacheSocache shmcb',
            'CacheHeader On',
            'CacheEnable socache /cctest/',
        ]
        conf = HttpdConf(env, extras={f"cgi.{env.http_tld}": lines})
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    def x_cache(self, env, i):
        url = env.mkurl("http", "cgi", f"/cctest/{i}.txt")
        for _ in range(2):
            r = env.curl_get(url)
            assert r.response["status"] == 200, f"{r.response}"
        return r.response["header"]["x-cache"]

    @pytest.mark.parametrize("value", [
        pytest.param(v, marks=not_backported("gh-1338", "separators in Cache-Control"))
        if v == 'private; max-age=60' else v for v in PRIVATE
    ])
    def test_cache_005_01_private(self, env, value):
        assert self.x_cache(env, self.PRIVATE.index(value)).startswith("MISS")

    @pytest.mark.parametrize("value", PUBLIC)
    def test_cache_005_02_public(self, env, value):
        i = len(self.PRIVATE) + self.PUBLIC.index(value)
        assert self.x_cache(env, i).startswith("HIT")
