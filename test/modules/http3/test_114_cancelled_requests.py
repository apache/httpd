import asyncio
import os
import time

import pytest

from aioquic.asyncio.client import connect

from pyhttpd.h3client import _Protocol

from .env import H3Conf

H3_REQUEST_CANCELLED = 0x10c


class TestCancelledRequests:
    """A cancelled request counts towards H3MaxConcurrentStreams until its
    worker is done, although the client gets the stream back at once."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost(directives=["H3MaxConcurrentStreams 2"]).install()
        assert env.apache_restart() == 0

    def test_h3_114_01_cancelled_while_running(self, env):
        client = env.h3_client()
        authority = f"{client.domain}:{client.port}"

        async def run():
            async with connect("127.0.0.1", client.port, configuration=client._config(),
                               create_protocol=_Protocol) as proto:
                for i in range(8):
                    # stream.py takes 2 seconds
                    fut = proto.send_request("GET", f"/cgi/stream.py?114-{i}", authority, [], None)
                    sid = max(proto.pending)
                    await asyncio.sleep(0.1)  # the server starts it, if it is going to
                    proto._quic.stop_stream(sid, H3_REQUEST_CANCELLED)
                    proto.transmit()
                    r = await asyncio.wait_for(fut, 5)
                    assert r.reset is not None, f"{r}"
                # both places are taken: this one waits for a worker, then is served
                return await asyncio.wait_for(
                    proto.send_request("GET", "/h3data-1k", authority, [], None), 10)

        r = asyncio.run(run())
        assert r.status == 200, f"{r}"
        assert len(r.body) == 1024
        time.sleep(3)  # a request is logged at its end
        with open(os.path.join(env.server_logs_dir, "access_log")) as fd:
            ran = [line for line in fd if "stream.py?114-" in line]
        assert len(ran) == 2, f"{len(ran)} of 8 cancelled requests ran, the limit is 2"
