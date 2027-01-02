import gzip
import os
import random

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

# DeflateInflateLimitRequestBody, DeflateInflateRatioLimit and
# DeflateInflateRatioBurst are merged one by one: a section which sets one of
# them keeps the other two of the enclosing section.

MERGE = not_backported("gh-1291", "merging of the DeflateInflate* directives",
                       backported_in="2.4.73")

# Logged when the filter refuses the body, and then by mod_cgid or mod_cgi.
LOGNOS = ["AH02648", "AH02649", "AH01270", "AH01225"]


class TestDeflateInflateLimits:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("deflate"),
                    "mod_deflate not available", dep="mod_deflate",
                    detected=f"no mod_deflate.so in {env.libexec_dir}")

        def section(path, *lines):
            return [f'<Location "/cgi/echo.py{path}">', *lines, '</Location>']

        conf = HttpdConf(env, extras={
            'base': "DeflateInflateLimitRequestBody 100000",
        })
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs/test1")
        conf.add([
            "AddHandler cgi-script .py",
            "DeflateInflateRatioBurst 3",
            *section("", "Options +ExecCGI", "SetInputFilter DEFLATE"),

            *section("/limit", "DeflateInflateLimitRequestBody 10000"),
            *section("/limit/none", "SetEnv unrelated 1"),
            *section("/limit/other", "DeflateInflateRatioLimit 100"),
            *section("/limit/higher", "DeflateInflateLimitRequestBody 50000"),
            *section("/limit/zero", "DeflateInflateLimitRequestBody 0"),

            *section("/ratio", "DeflateInflateRatioLimit 5",
                     "DeflateInflateRatioBurst 1"),
            *section("/ratio/none", "SetEnv unrelated 1"),
            *section("/ratio/other", "DeflateInflateLimitRequestBody 50000"),
            *section("/ratio/default", "DeflateInflateRatioLimit 200"),

            *section("/burst", "DeflateInflateRatioLimit 5",
                     "DeflateInflateRatioBurst 1000"),
            *section("/burst/other", "DeflateInflateRatioLimit 6"),
            *section("/burst/default", "DeflateInflateRatioBurst 3"),
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    def post(self, env, path, size):
        """POST a gzipped body which inflates to `size` bytes, at a ratio
        well above 6 and below 100. Returns the status, 200 only if the
        script got the whole body."""
        rnd = random.Random(14)
        body = "".join(f"{rnd.getrandbits(32):08x}{'x' * 91}\n"
                       for _ in range(size // 100)).encode()
        packed = gzip.compress(body)
        assert 10 < len(body) / len(packed) < 50
        fpath = os.path.join(env.gen_dir, "body_014.gz")
        with open(fpath, "wb") as f:
            f.write(packed)
        r = env.curl_get(env.mkurl("http", "test1", f"/cgi/echo.py{path}"),
                         options=["-H", "Content-Encoding: gzip",
                                  "--data-binary", f"@{fpath}"])
        assert r.response, f"no response: {r.stderr}"
        env.httpd_error_log.ignore_recent(lognos=LOGNOS)
        if r.response["status"] == 200:
            assert r.response["body"] == body
        return r.response["status"]

    # DeflateInflateLimitRequestBody 10000 in the enclosing section
    @pytest.mark.parametrize("path, status", [
        ("/limit", 413),
        ("/limit/none", 413),
        pytest.param("/limit/other", 413, marks=MERGE),
        ("/limit/higher", 200),
        ("/limit/zero", 200),
    ])
    def test_filters_014_01_limit(self, env, path, status):
        assert self.post(env, path, 20000) == status

    # DeflateInflateRatioLimit 5 and DeflateInflateRatioBurst 1 in the
    # enclosing section
    @pytest.mark.parametrize("path, status", [
        ("/ratio", 400),
        ("/ratio/none", 400),
        pytest.param("/ratio/other", 400, marks=MERGE),
        ("/ratio/default", 200),
    ])
    def test_filters_014_02_ratio_limit(self, env, path, status):
        assert self.post(env, path, 40000) == status

    # DeflateInflateRatioLimit 5 and DeflateInflateRatioBurst 1000 in the
    # enclosing section
    @pytest.mark.parametrize("path, status", [
        ("/burst", 200),
        pytest.param("/burst/other", 200, marks=MERGE),
        pytest.param("/burst/default", 400, marks=MERGE),
    ])
    def test_filters_014_03_ratio_burst(self, env, path, status):
        assert self.post(env, path, 80000) == status

    # DeflateInflateLimitRequestBody 100000 in the main server, another
    # directive in the virtual host
    @MERGE
    def test_filters_014_04_vhost(self, env):
        assert self.post(env, "", 200000) == 413
