"""A response that breaks off when the client got a part of it already is not
stored by mod_cache as if it were complete.

mod_proxy_ajp passes the error bucket and the EOS in one brigade, so the cache
sees the EOS before anything downstream had a chance to act on the error.

mod_cache_socache is not tested: it only stores a response that has a
Content-Length, and compares that."""
import os
import shutil

import pytest

from .backend_fakers import AjpBackend, http_request
from pyhttpd.conf import HttpdConf


class TestCutOffNotCached:

    @pytest.fixture(scope='class')
    def backends(self, env):
        env.require(env.has_shared_module("proxy_ajp"),
                    "mod_proxy_ajp not available", dep="mod_proxy_ajp",
                    detected=f"no mod_proxy_ajp.so in {env.libexec_dir}")
        root = os.path.join(env.gen_dir, "cut-off-cache")
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        conf = HttpdConf(env, extras={"base": [f'CacheRoot "{root}"']})
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add("CacheHeader on")
        fakers = {}
        for kind, end in [("cut", False), ("complete", True)]:
            f = AjpBackend("127.0.0.1", body=b"PARTIAL-MARKER", end=end,
                           headers=[("Content-Type", "text/plain"),
                                    ("Cache-Control", "max-age=3600")])
            f.start()
            fakers[kind] = f
            conf.add([
                f"CacheEnable disk /{kind}/",
                f"ProxyPass /{kind}/ ajp://127.0.0.1:{f.port}/",
            ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield fakers
        for f in fakers.values():
            f.stop()

    @pytest.mark.parametrize("kind, cache_status, requests", [
        ("cut", ["MISS", "MISS"], 2),
        ("complete", ["MISS", "HIT"], 1),
    ])
    def test_proxy_18_01_ajp(self, env, backends, kind, cache_status, requests):
        seen = []
        for _ in range(2):
            r = http_request(env.http_port, f"test1.{env.http_tld}",
                             f"/{kind}/x")
            env.httpd_error_log.ignore_recent(
                lognos=["AH00893", "AH00992", "AH01030"])
            assert r.status == 200
            assert r.body == b"PARTIAL-MARKER"
            seen.append(r.headers["x-cache"][0].split()[0])
        assert seen == cache_status
        assert backends[kind].requests == requests
