import os

import pytest

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestLimitRequestBody:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = H2Conf(env, extras={
            f'cgi.{env.http_tld}': ["LimitRequestBody 1000"],
        })
        conf.add_vhost_cgi().install()
        assert env.apache_restart() == 0

    # LimitRequestBody applies the same way to HTTP/1.1 and HTTP/2, with
    # and without a Content-Length
    @pytest.mark.parametrize("proto", ["--http1.1", "--http2"])
    @pytest.mark.parametrize("chunked", [False, True])
    @pytest.mark.parametrize("size, status", [(1000, 200), (1001, 413),
                                              (100 * 1024, 413)])
    def test_h2_112_01_limit(self, env, proto, chunked, size, status):
        fpath = os.path.join(env.gen_dir, f"limit-{size}")
        with open(fpath, "w") as fd:
            fd.write("x" * size)
        options = [proto, "-H", "Content-Type: text/plain",
                   "--data-binary", f"@{fpath}"]
        if chunked:
            options += ["-H", "Content-Length:"]
            if proto == "--http1.1":
                options += ["-H", "Transfer-Encoding: chunked"]
        r = env.curl_raw(env.mkurl("https", "cgi", "/echo.py"),
                         options=options)
        env.httpd_error_log.ignore_recent(lognos=["AH01270", "AH01225"])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == status, f"{r}"
