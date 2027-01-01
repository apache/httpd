import os
import shutil
import struct
import subprocess

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

# the range of apr_size_t, which the build shares with this python
SIZE_MAX = 2 ** (8 * struct.calcsize("@N")) - 1
# in disk_cache_info_t, name_len follows two 32-bit integers
NAME_LEN_OFFSET = 8


class TestHtcachecleanList:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        TestHtcachecleanList.htcacheclean = os.path.join(env.bin_dir,
                                                         "htcacheclean")
        if not os.path.exists(TestHtcachecleanList.htcacheclean):
            pytest.skip("htcacheclean not built")
        TestHtcachecleanList.cache_dir = os.path.join(env.gen_dir,
                                                      "cache-list")
        conf = HttpdConf(env, extras={
            f"cgi.{env.http_tld}": [
                'CacheEnable disk /cache_time.py',
                f'CacheRoot "{self.cache_dir}"',
                'CacheDefaultExpire 3600',
                'CacheIgnoreNoLastMod On',
            ],
        })
        conf.add_vhost_cgi()
        conf.install()
        os.makedirs(self.cache_dir, exist_ok=True)
        assert env.apache_restart() == 0
        yield
        shutil.rmtree(self.cache_dir, ignore_errors=True)

    @pytest.fixture(autouse=True)
    def _cached(self, env):
        # start each test with two entries in the cache, "one" and "two"
        shutil.rmtree(self.cache_dir, ignore_errors=True)
        os.makedirs(self.cache_dir)
        for name in ("one", "two"):
            r = env.curl_get(env.mkurl("http", "cgi",
                                       f"/cache_time.py/{name}"))
            assert r.response["status"] == 200

    def _header(self, name):
        for top, _, files in os.walk(self.cache_dir):
            for f in files:
                path = os.path.join(top, f)
                if f.endswith(".header"):
                    with open(path, "rb") as fd:
                        if f"/cache_time.py/{name}?".encode() in fd.read():
                            return path
        pytest.fail(f"no header file for {name}")

    def _list(self, option):
        r = subprocess.run([self.htcacheclean, option, "-p", self.cache_dir],
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, f"{r.stdout} {r.stderr}"
        # with -A, the URL is the first of several fields
        return sorted(line.split()[0].rpartition("/")[2].rstrip("?")
                      for line in r.stdout.splitlines())

    @pytest.mark.parametrize("option", ["-a", "-A"])
    def test_cache_006_01(self, env, option):
        """All the cached URLs are listed."""
        assert self._list(option) == ["one", "two"]

    @pytest.mark.parametrize("option", ["-a", "-A"])
    @pytest.mark.parametrize("name_len", [
        pytest.param(SIZE_MAX, id="wraps"),
        pytest.param(SIZE_MAX // 2, id="huge", marks=not_backported(
            "gh-NNNN", "htcacheclean URL length check")),
        pytest.param(None, id="past-eof"),
    ])
    def test_cache_006_02(self, env, name_len, option):
        """An entry whose URL length does not fit in the header file
        is skipped, and the others are still listed."""
        path = self._header("one")
        if name_len is None:
            name_len = os.path.getsize(path)
        with open(path, "r+b") as fd:
            fd.seek(NAME_LEN_OFFSET)
            fd.write(struct.pack("@N", name_len))
        assert self._list(option) == ["two"]
