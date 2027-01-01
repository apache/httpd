"""Responses to a client that is far away: its packets arrive late."""
import asyncio
import time

import pytest
from aioquic.asyncio.client import connect

from pyhttpd.h3client import _Protocol

from .env import H3Conf

ROUND_TRIP = 0.1
STREAM_TIMEOUT = 1
SIZE = 6 + 2000000  # what pause.py sends


class _FarProtocol(_Protocol):

    def datagram_received(self, data, addr):
        asyncio.get_running_loop().call_later(ROUND_TRIP, super().datagram_received, data, addr)


class TestSlowPath:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost(directives=[f"H3StreamTimeout {STREAM_TIMEOUT}"]).install()
        assert env.apache_restart() == 0

    @staticmethod
    def _get(env, path):
        client = env.h3_client()
        cfg = client._config()
        cfg.max_data = cfg.max_stream_data = 1 << 24

        async def run():
            async with connect("127.0.0.1", client.port, configuration=cfg,
                               create_protocol=_FarProtocol) as proto:
                start = time.monotonic()
                fut = proto.send_request("GET", path, f"{env.h3_domain}:{env.https_port}", [], None)
                r = await asyncio.wait_for(fut, 30)
                return r, time.monotonic() - start
        return asyncio.run(run())

    def test_h3_116_01_not_one_buffer_per_round_trip(self, env):
        """H3StreamBufferSize must not bound what is on its way to the client:
        64 KB per round trip would take 30 of them."""
        r, took = self._get(env, "/cgi/pause.py/0")
        assert r.status == 200, f"{r}"
        assert len(r.body) == SIZE
        assert took < 20 * ROUND_TRIP, f"took {took:.1f}s"

    def test_h3_116_02_pause_is_no_stall(self, env):
        """H3StreamTimeout is for clients that stop reading, not for handlers
        that have nothing to send for a while."""
        for _ in range(3):
            r, _took = self._get(env, f"/cgi/pause.py/{2 * STREAM_TIMEOUT}")
            assert r.status == 200, f"{r}"
            assert r.reset is None, f"{r}"
            assert len(r.body) == SIZE
