#
# mod-h2 test suite
# responses throttled by mod_ratelimit
#
import os
from shutil import copyfile

import pytest

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestRateLimit:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("ratelimit"),
                    "mod_ratelimit not available", dep="mod_ratelimit",
                    detected=f"no mod_ratelimit.so in {env.libexec_dir}")
        H2Conf(env, extras={
            f"cgi.{env.http_tld}": [
                '<LocationMatch "^/(proxy|h2test/echo)">',
                '    SetOutputFilter RATE_LIMIT',
                '    SetEnv rate-limit 1024',
                '</LocationMatch>',
            ],
        }).add_vhost_cgi(proxy_self=True).install()
        copyfile(os.path.join(env.gen_dir, "data-100k"),
                 os.path.join(env.server_docs_dir, "cgi", "data-100k"))
        assert env.apache_restart() == 0

    # The headers and the first piece of the body reach mod_ratelimit with
    # neither a FLUSH nor an EOS, and are less than what it sends at once
    # (about 200KB here), so it saves them until the next call.
    @pytest.mark.parametrize("proto", ["--http2", "--http1.1"])
    def test_h2_120_01_proxied(self, env, proto):
        url = env.mkurl("https", "cgi", "/proxy/data-100k")
        r = env.curl_get(url, options=[proto])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        with open(os.path.join(env.gen_dir, "data-100k"), "rb") as fd:
            assert r.response["body"] == fd.read()

    @pytest.mark.parametrize("proto", ["--http2", "--http1.1"])
    def test_h2_120_02_handler(self, env, proto):
        fpath = os.path.join(env.gen_dir, "data-100k")
        url = env.mkurl("https", "cgi", "/h2test/echo")
        r = env.curl_get(url, options=[proto, "--data-binary", f"@{fpath}"])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        with open(fpath, "rb") as fd:
            assert r.response["body"] == fd.read()
