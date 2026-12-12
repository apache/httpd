"""Test HTTP/3 stream multiplexing over a single connection."""

import asyncio
import re
import ssl
import time

import pytest

from .env import H3Conf, data_bytes, known_bug

from pyhttpd.depends import needs_dependency

# The tests skip without aioquic (it is especially difficult to build on
# some platforms, such as AIX), so the import must not fail collection;
# the fallback base classes only let the module load.
try:
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import StreamReset
    HAVE_AIOQUIC = True
except ImportError:
    HAVE_AIOQUIC = False
    QuicConnectionProtocol = object

pytestmark = needs_dependency("aioquic", HAVE_AIOQUIC,
                              reason="python package 'aioquic' is not installed")

N_CONCURRENT_GETS = 20
POST_BODY_LEN = 100_000


class _MuxClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self.status = {}
        self.body = {}
        self.done = {}
        self.first_data = {}
        self.last_data = {}
        self.max_gap = {}
        self.reset = {}

    def quic_event_received(self, event):
        if isinstance(event, StreamReset):
            self.reset[event.stream_id] = event.error_code
            if event.stream_id in self.done:
                self.done[event.stream_id].set()
        for h3_event in self._http.handle_event(event):
            sid = h3_event.stream_id
            if isinstance(h3_event, HeadersReceived):
                for k, v in h3_event.headers:
                    if k == b":status":
                        self.status[sid] = v.decode()
                if h3_event.stream_ended:
                    self.done[sid].set()
            elif isinstance(h3_event, DataReceived):
                self.body.setdefault(sid, bytearray()).extend(h3_event.data)
                now = time.monotonic()
                self.first_data.setdefault(sid, now)
                gap = now - self.last_data.get(sid, now)
                self.max_gap[sid] = max(self.max_gap.get(sid, 0), gap)
                self.last_data[sid] = now
                if h3_event.stream_ended:
                    self.done[sid].set()

    def start_get(self, authority: str, path: str, extra=()) -> int:
        sid = self._quic.get_next_available_stream_id(is_unidirectional=False)
        self.done[sid] = asyncio.Event()
        self._http.send_headers(
            stream_id=sid,
            headers=[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", authority.encode()),
                (b":path", path.encode()),
            ] + list(extra),
            end_stream=True,
        )
        return sid

    def start_post(self, authority: str, path: str, body: bytes) -> int:
        sid = self._quic.get_next_available_stream_id(is_unidirectional=False)
        self.done[sid] = asyncio.Event()
        self._http.send_headers(
            stream_id=sid,
            headers=[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", authority.encode()),
                (b":path", path.encode()),
                (b"content-length", str(len(body)).encode()),
            ],
            end_stream=False,
        )
        chunk_size = 4096
        for i in range(0, len(body), chunk_size):
            end = (i + chunk_size) >= len(body)
            self._http.send_data(sid, body[i : i + chunk_size], end)
        return sid


class TestStreamMultiplexing:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost().install()
        assert env.apache_restart() == 0

    def test_h3_204_01_many_concurrent_streams_one_connection(self, env):
        env.require(env.has_python_package("aioquic"),
                    "python package 'aioquic' is not installed",
                    dep="aioquic")
        authority = env.h3_domain

        async def run():
            config = QuicConfiguration(
                is_client=True, alpn_protocols=H3_ALPN,
                server_name=authority,
            )
            config.load_verify_locations(env.ca.cert_file)
            async with connect(
                "127.0.0.1", env.https_port, configuration=config,
                create_protocol=_MuxClient,
            ) as client:
                get_ids = [client.start_get(authority, "/001.html")
                           for _ in range(N_CONCURRENT_GETS)]
                post_body = bytes((i % 251) for i in range(POST_BODY_LEN))
                post_id = client.start_post(authority, "/upload-does-not-exist",
                                            post_body)
                client.transmit()

                await asyncio.wait_for(
                    asyncio.gather(*(client.done[sid].wait()
                                     for sid in [*get_ids, post_id])),
                    timeout=15,
                )
                return client, get_ids, post_id

        client, get_ids, post_id = asyncio.run(run())

        for sid in get_ids:
            assert client.status[sid] == "200", \
                f"stream {sid}: status={client.status.get(sid)}"

        assert client.status[post_id] in ("200", "404", "405")


class _StallingClient(_MuxClient):
    """Stops reading for a while once the first body bytes arrive."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.stall_secs = 3
        self.stalled = False

    def quic_event_received(self, event):
        super().quic_event_received(event)
        if self.body and not self.stalled:
            time.sleep(self.stall_secs)
            self.stalled = True


STALL_TIMEOUT = 1
H3_REQUEST_CANCELLED = 0x10c


def _fetch(env, paths, timeout=30):
    """GET paths on one connection with large flow-control windows, so
    that nghttp3 sends the responses one after another."""
    authority = env.h3_domain

    async def run():
        config = QuicConfiguration(
            is_client=True, alpn_protocols=H3_ALPN, server_name=authority,
            max_data=1 << 30, max_stream_data=1 << 26,
        )
        config.load_verify_locations(env.ca.cert_file)
        async with connect(
            "127.0.0.1", env.https_port, configuration=config,
            create_protocol=_MuxClient,
        ) as client:
            start = time.monotonic()
            ids = [client.start_get(authority, p) for p in paths]
            client.transmit()
            try:
                await asyncio.wait_for(
                    asyncio.gather(*(client.done[sid].wait() for sid in ids)),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                pass
            return client, ids, start

    client, ids, start = asyncio.run(run())
    unfinished = [sid for sid in ids if not client.done[sid].is_set()]
    assert not unfinished, f"streams never finished: {unfinished}"
    for sid in ids:
        assert client.status.get(sid) == "200", f"stream {sid}"
    return client, ids, start


class TestQueuedResponses:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost([f"H3StreamTimeout {STALL_TIMEOUT}"]).install()
        assert env.apache_restart() == 0

    def test_h3_204_02_queued_responses_complete(self, env):
        # responses waiting their turn behind others are not stalled
        env.require(env.has_python_package("aioquic"),
                    "python package 'aioquic' is not installed",
                    dep="aioquic")
        client, ids, start = _fetch(env, ["/h3data-10m"] * 20)
        waited = max(client.first_data[sid] for sid in ids) - start
        if waited < 1.5 * STALL_TIMEOUT:
            pytest.skip(f"no response waited past H3StreamTimeout ({waited:.2f}s)")
        expected = data_bytes(10 * 1024 * 1024)
        for sid in ids:
            body = client.body[sid]
            assert len(body) == len(expected), \
                f"stream {sid}: {len(body)} of {len(expected)} bytes"
            assert body == expected, f"stream {sid}: wrong content"

    def test_h3_204_03_preempted_response_completes(self, env):
        # a started response pushed back by more urgent ones is not stalled
        env.require(env.has_python_package("aioquic"),
                    "python package 'aioquic' is not installed",
                    dep="aioquic")
        authority = env.h3_domain

        async def run():
            config = QuicConfiguration(
                is_client=True, alpn_protocols=H3_ALPN, server_name=authority,
                max_data=1 << 30, max_stream_data=1 << 26,
            )
            config.load_verify_locations(env.ca.cert_file)
            async with connect(
                "127.0.0.1", env.https_port, configuration=config,
                create_protocol=_MuxClient,
            ) as client:
                first = client.start_get(authority, "/h3data-10m")
                client.transmit()
                for _ in range(200):
                    if first in client.first_data:
                        break
                    await asyncio.sleep(0.01)
                urgent = [client.start_get(authority, "/h3data-10m",
                                           [(b"priority", b"u=1")])
                          for _ in range(10)]
                client.transmit()
                ids = [first] + urgent
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*(client.done[sid].wait() for sid in ids)),
                        timeout=30,
                    )
                except asyncio.TimeoutError:
                    pass
                return client, first, ids

        client, first, ids = asyncio.run(run())
        unfinished = [sid for sid in ids if not client.done[sid].is_set()]
        assert not unfinished, f"streams never finished: {unfinished}"
        if client.max_gap.get(first, 0) < 1.5 * STALL_TIMEOUT:
            pytest.skip(f"stream {first} was not pushed back long enough "
                        f"({client.max_gap.get(first, 0):.2f}s)")
        expected = data_bytes(10 * 1024 * 1024)
        for sid in ids:
            assert client.status.get(sid) == "200", f"stream {sid}"
            assert client.body[sid] == expected, f"stream {sid}"

    def test_h3_204_04_stalled_responses_abandoned(self, env):
        # a client that stops ACKing still loses its responses, the queued
        # one too; this stops the server, so it runs last
        env.require(env.has_python_package("aioquic"),
                    "python package 'aioquic' is not installed",
                    dep="aioquic")
        authority = env.h3_domain
        pos = env.httpd_error_log.current_pos()

        async def run():
            config = QuicConfiguration(
                is_client=True, alpn_protocols=H3_ALPN,
                server_name=authority,
            )
            config.load_verify_locations(env.ca.cert_file)
            async with connect(
                "127.0.0.1", env.https_port, configuration=config,
                create_protocol=_StallingClient,
            ) as client:
                ids = [client.start_get(authority, "/h3data-10m")
                       for _ in range(2)]
                client.transmit()
                for _ in range(200):
                    if client.stalled:
                        break
                    await asyncio.sleep(0.05)
                assert client.stalled, "no response data arrived"
                # abandoned streams must still end, or the client hangs
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*(client.done[sid].wait()
                                         for sid in ids)),
                        timeout=10,
                    )
                except asyncio.TimeoutError:
                    pass
                return client, ids

        client, ids = asyncio.run(run())
        log = env.httpd_error_log
        for sid in ids:
            assert log.wait_for(re.compile(
                rf'.*HTTP/3 stream {sid} made no progress for {STALL_TIMEOUT} '
                r'seconds; abandoning the response'), pos, timeout=5), \
                f"stream {sid} was not abandoned"
        unfinished = [sid for sid in ids if not client.done[sid].is_set()]
        assert not unfinished, f"abandoned streams never ended: {unfinished}"
        for sid in ids:
            assert sid in client.reset, \
                f"stream {sid} ended without a reset, its response cut short"
            assert client.reset[sid] == H3_REQUEST_CANCELLED, \
                f"stream {sid}: reset with {client.reset[sid]:#x}"
        # after this, stopping the OpenSSL backend needs a SIGKILL
        assert env.apache_stop() == 0
        unclean = [r'.*AH0004[56]: child process']
        with open(log.path) as fd:
            fd.seek(pos)
            lines = [l for l in fd if any(re.match(p, l) for p in unclean)]
        log.ignore_recent(matches=unclean)
        known_bug(bool(lines) and env.h3_ossl_backend,
                  "stop needs a SIGKILL after an abandoned response")
        assert not lines, "".join(lines)
