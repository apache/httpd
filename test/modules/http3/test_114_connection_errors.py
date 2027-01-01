import os
import time

import pytest

from .env import H3Conf

H3_STREAM_CREATION_ERROR = 0x103
H3_CLOSED_CRITICAL_STREAM = 0x104
H3_FRAME_UNEXPECTED = 0x105


class TestConnectionErrors:
    """An HTTP/3 connection error closes the connection with its error code
    (RFC 9114 8), and the request it is found on is not processed."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost(directives=[
            'LogFormat "%r" h3_114',
            "CustomLog logs/h3_114 h3_114",
        ]).install()
        assert env.apache_restart() == 0

    def _check_closed(self, env, violate, error_code):
        r, terminated = env.h3_client().violation(violate)
        assert r.status == 200, f"{r}"
        assert terminated.error_code == error_code, f"{terminated}"
        # the server goes on with other connections
        r = env.h3_client().get("/h3data-1k")
        assert r.status == 200, f"{r}"

    def test_h3_114_01_frame_on_request_stream(self, env):
        def violate(proto):
            sid = proto._quic.get_next_available_stream_id()
            proto.http.send_headers(sid, [
                (b":method", b"POST"), (b":scheme", b"https"),
                (b":authority", env.h3_domain.encode()),
                (b":path", b"/cgi/raw-echo.py?violation"),
                (b"content-length", b"100"),
            ])
            # SETTINGS is for the control stream only
            proto._quic.send_stream_data(sid, bytes([0x4, 0x0]), end_stream=True)

        self._check_closed(env, violate, H3_FRAME_UNEXPECTED)
        time.sleep(0.5)
        with open(os.path.join(env.server_logs_dir, "h3_114")) as fd:
            assert "violation" not in fd.read()

    def test_h3_114_02_second_control_stream(self, env):
        def violate(proto):
            sid = proto._quic.get_next_available_stream_id(is_unidirectional=True)
            proto._quic.send_stream_data(sid, bytes([0x0, 0x4, 0x0]))

        self._check_closed(env, violate, H3_STREAM_CREATION_ERROR)

    def test_h3_114_03_control_stream_closed(self, env):
        def violate(proto):
            proto._quic.send_stream_data(proto.http._local_control_stream_id,
                                         b"", end_stream=True)

        self._check_closed(env, violate, H3_CLOSED_CRITICAL_STREAM)
