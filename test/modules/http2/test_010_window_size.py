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


def _upload_window_targets(env, fname):
    """Uploads fname over a fresh h2 connection and returns the sequence of
    stream window targets logged by h2_stream_in_consumed's trace line."""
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
    return [int(m.group(3)) for m in matches]


def _upload_data(env, name, size):
    fname = os.path.join(env.gen_dir, name)
    if not os.path.isfile(fname) or os.path.getsize(fname) != size:
        with open(fname, 'wb') as f:
            f.write(os.urandom(size))
    return fname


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
        fname = _upload_data(env, "data_010_window.bin", 2 * 1024 * 1024)
        targets = _upload_window_targets(env, fname)
        assert min(targets) >= WINDOW_SIZE, \
            f"stream window target fell below the configured H2WindowSize=" \
            f"{WINDOW_SIZE}: saw a target as low as {min(targets)} " \
            f"(e.g. the library's own un-configured default of 65535)"
        # H2MaxWindowSize is unset: the adaptive ceiling must still be the
        # previous, fixed 32x ratio, not something lower.
        assert max(targets) <= WINDOW_SIZE * 32, \
            f"stream window target grew past the default 32x ceiling " \
            f"({WINDOW_SIZE * 32}) although H2MaxWindowSize was not set: " \
            f"saw {max(targets)}"


# a small floor so a single 2MiB upload drives enough grow cycles to reach
# an explicit cap set just a couple of 64KiB grow-steps above it, while
# staying well below the (unwanted here) 32x default ceiling.
GROW_FLOOR = 131072
GROW_CAP = 262144


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestWindowSizeMax:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        conf = H2Conf(env, extras={
            f"cgi.{env.http_tld}": [
                f"H2WindowSize {GROW_FLOOR}",
                f"H2MaxWindowSize {GROW_CAP}",
                "LogLevel http2:trace2",
            ],
        })
        conf.add_vhost_cgi(proxy_self=True).install()
        assert env.apache_restart() == 0

    # BZ 70308 follow-up (Witaminer's review comment): an explicit
    # H2MaxWindowSize below the 32x default must cap the adaptive growth,
    # instead of the window still climbing toward the old, fixed ratio.
    def test_h2_010_02(self, env):
        fname = _upload_data(env, "data_010_window_cap.bin", 2 * 1024 * 1024)
        targets = _upload_window_targets(env, fname)
        assert max(targets) > GROW_FLOOR, \
            "stream window never grew past the floor; nothing in this " \
            "upload exercised the adaptive growth that the cap guards"
        assert max(targets) <= GROW_CAP, \
            f"stream window target exceeded the explicit H2MaxWindowSize=" \
            f"{GROW_CAP}: saw a target as high as {max(targets)}"


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestWindowSizeMaxInvalid:

    # BZ 70308 follow-up: H2MaxWindowSize below the configured H2WindowSize
    # is an inverted adaptive range and must be rejected at startup, not
    # silently accepted (e.g. by clamping it back up).
    def test_h2_010_03(self, env):
        conf = H2Conf(env, extras={
            f"cgi.{env.http_tld}": [
                f"H2WindowSize {GROW_FLOOR}",
                f"H2MaxWindowSize {GROW_FLOOR - 1024}",
            ],
        })
        conf.add_vhost_cgi(proxy_self=True).install()
        assert env.apache_fail() == 0
        error = r'.*H2MaxWindowSize.*smaller than the configured H2WindowSize.*'
        assert env.httpd_error_log.scan_recent(re.compile(error), timeout=5)
        env.httpd_error_log.ignore_recent(matches=[error])
