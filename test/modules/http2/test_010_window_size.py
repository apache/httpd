import os
import re

import pytest

from .env import H2Conf, H2TestEnv

# well above the adaptive logic's old hardcoded 32KiB floor / 2MiB ceiling,
# so a stream stuck at either of those is easy to tell apart from the real,
# configured value.
WINDOW_SIZE = 1048576

RE_CONSUMED = re.compile(
    r'.*h2_stream\(\S+\): consumed (\d+) bytes, window now (\d+)/(\d+)'
)


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestWindowSize:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        conf = H2Conf(env, extras={
            f"cgi.{env.http_tld}": [
                f"H2WindowSize {WINDOW_SIZE}",
                "LogLevel http2:trace2",
            ],
        })
        conf.add_vhost_cgi(proxy_self=True).install()
        assert env.apache_restart() == 0

    # BZ 70308: the stream's cached receive-window target must never be
    # initialized, or later resized, below the configured H2WindowSize.
    # A fresh, non-reused connection is required: the bug this guards
    # against only ever hit the first stream on a new connection, because
    # the stream's window was read back from the nghttp2 library (which
    # can still be holding its own default) instead of taken from the
    # configured value.
    def test_h2_010_01(self, env):
        fname = os.path.join(env.gen_dir, "data_010_window.bin")
        if not os.path.isfile(fname) or os.path.getsize(fname) != 2 * 1024 * 1024:
            with open(fname, 'wb') as f:
                f.write(os.urandom(2 * 1024 * 1024))

        start = env.httpd_error_log.current_pos()
        url = env.mkurl("https", "cgi", "/upload.py")
        r = env.curl_upload(url, fname, options=["--http2"])
        assert r.exit_code == 0, f"{r}"
        assert 200 <= r.response["status"] < 300

        with open(env.httpd_error_log.path) as fd:
            fd.seek(start)
            lines = fd.readlines()
        matches = [RE_CONSUMED.match(line) for line in lines]
        matches = [m for m in matches if m]
        assert len(matches) > 0, \
            "no 'consumed ... window now' trace line found for the upload; " \
            "is http2:trace2 logging active?"
        targets = [int(m.group(3)) for m in matches]
        assert min(targets) >= WINDOW_SIZE, \
            f"stream window target fell below the configured H2WindowSize=" \
            f"{WINDOW_SIZE}: saw a target as low as {min(targets)} " \
            f"(e.g. the library's own un-configured default of 65535)"
