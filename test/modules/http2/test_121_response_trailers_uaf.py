import pytest

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(),
                    reason="mod_http2 not supported here")
class TestResponseTrailersLifetime:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = H2Conf(env, extras={
            "base": ["MaxMemFree 1"],
            f"cgi.{env.http_tld}": [
                "<Location \"/h2test/trailer\">",
                "  SetHandler h2test-trailer",
                "</Location>",
            ],
        })
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    # Concurrent HTTP/2 responses and trailers on one connection exercise
    # ap_bucket_response and ap_bucket_headers lifetime across stream_do_response()
    # and stream_do_trailers() while bucket memory is recycled on c1->bucket_alloc.
    def test_h2_121_01_response_and_trailers_lifetime(self, env):
        url_1k = env.mkurl("https", "cgi", "/h2test/trailer?1024")
        url_0 = env.mkurl("https", "cgi", "/h2test/trailer?0")
        urls = [url_1k, url_0] * 4
        r = env.curl_raw(
            urls,
            options=["--http2", "--parallel", "--parallel-max", "8", "-i"],
            no_stdout_list=True,
        )
        assert r.exit_code == 0, f"{r.stderr}"
        assert r.stdout.count("HTTP/2 200") == 8
        assert r.stdout.lower().count("trailer-content-length: 1024") == 4
        assert r.stdout.lower().count("trailer-content-length: 0") == 4
