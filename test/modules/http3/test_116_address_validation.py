import asyncio
import socket
import ssl
import time

import pytest

from .env import H3Conf

aioquic = pytest.importorskip("aioquic")

from aioquic.asyncio.client import connect  # noqa: E402
from aioquic.h3.connection import H3_ALPN  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402
from aioquic.quic.connection import QuicConnection  # noqa: E402


class TestAddressValidation:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        if env.h3_ossl_backend:
            pytest.skip("OpenSSL's QUIC stack has its own address validation")

    def install(self, env, value, max_connections=256):
        conf = H3Conf(env)
        conf.add([f"H3MaxConnections {max_connections}", "H3HandshakeTimeout 5"])
        conf.add_h3_vhost(directives=[f"H3AddressValidation {value}"]).install()
        assert env.apache_restart() == 0
        assert env.wait_udp_port(env.https_port)

    def config(self, env, token=b""):
        return QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                                 verify_mode=ssl.CERT_NONE,
                                 server_name=env.h3_domain, token=token)

    def visit(self, env, token=b""):
        """Connect; give (was there a Retry, tokens for the next visit)."""
        tokens = []

        async def run():
            async with connect("127.0.0.1", env.https_port,
                               configuration=self.config(env, token),
                               token_handler=tokens.append) as client:
                await client.ping()
                await asyncio.sleep(0.1)
                return client._quic._retry_count
        return asyncio.run(asyncio.wait_for(run(), 10)) > 0, tokens

    def flood(self, env, count):
        """Start connections and never answer the server."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for _ in range(count):
                quic = QuicConnection(configuration=self.config(env))
                quic.connect(("127.0.0.1", env.https_port), now=time.time())
                for data, addr in quic.datagrams_to_send(now=time.time()):
                    s.sendto(data, addr)
        time.sleep(0.3)

    def test_h3_116_01_on(self, env):
        self.install(env, "on")
        retried, tokens = self.visit(env)
        assert retried
        assert len(tokens) == 1
        # who comes back with the token is known
        retried, tokens = self.visit(env, tokens[0])
        assert not retried
        assert len(tokens) == 1

    def test_h3_116_02_bad_token(self, env):
        self.install(env, "on")
        _, tokens = self.visit(env)
        token = bytearray(tokens[0])
        token[-1] ^= 1
        for bad in (bytes(token), tokens[0][:-4], b"6", b"\x00" * 64):
            retried, _ = self.visit(env, bad)
            assert retried, bad

    def test_h3_116_03_token_survives_graceful_restart(self, env):
        self.install(env, "on")
        _, tokens = self.visit(env)
        assert env.apache_reload() == 0
        assert env.wait_udp_port(env.https_port)
        retried, _ = self.visit(env, tokens[0])
        assert not retried

    def test_h3_116_04_off(self, env):
        self.install(env, "off")
        assert self.visit(env) == (False, [])

    def test_h3_116_05_auto(self, env):
        self.install(env, "auto")
        retried, tokens = self.visit(env)
        assert not retried
        assert len(tokens) == 1

    def test_h3_116_06_auto_under_load(self, env):
        # new clients are validated from a quarter of H3MaxConnections on
        self.install(env, "auto", max_connections=16)
        _, tokens = self.visit(env)
        self.flood(env, 100)
        assert self.visit(env)[0], "a new client was not validated"
        assert not self.visit(env, tokens[0])[0], "a known client was validated"
        # quiet again once the handshakes have timed out
        time.sleep(6.5)
        assert not self.visit(env)[0]
        env.httpd_error_log.ignore_recent(matches=[r'.*QUIC handshake timed out'])
