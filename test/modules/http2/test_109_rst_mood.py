import re

import pytest

from .env import H2Conf, H2TestEnv

# h2_mplx's "mood" (BZ 70388): a client RST_STREAM on a connection makes the
# server less willing to commit workers to it (processing_limit goes down),
# as a defence against a client abusing resets to tie up resources. But a
# stream that has already received its response headers and at least one
# body chunk is forgiven -- cancelling it is the only way to end a
# server-sent-events or websocket stream, and should not look like abuse.


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestRstMood:

    RE_MOOD_DOWN = re.compile(r'.*mood update, decreasing worker limit.*')

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = H2Conf(env, extras={
            'base': ['LogLevel http2:trace1'],
        })
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    # A client that cancels a still-running, server-sent-events-like
    # response, after it already got headers and some data, must not make
    # the connection less willing to process further requests.
    def test_h2_109_01_sse_cancel_after_data_is_not_annoying(self, env):
        pos = env.httpd_error_log.current_pos()
        url = env.mkurl("https", "cgi", "/tick.py?count=50&wait=0.2")
        # --max-time cuts the transfer after ~3 ticks (headers + a few
        # DATA frames already received), which is curl's cue to send an
        # HTTP/2 RST_STREAM rather than just dropping the TCP connection.
        r = env.curl_get(url, 5, options=['--http2', '--max-time', '0.7'])
        assert r.exit_code == 28, f'{r}'
        assert not env.httpd_error_log.wait_for(self.RE_MOOD_DOWN, pos, timeout=1.5), \
            "an acceptable SSE cancel lowered the connection's processing limit"
