import socket

import pytest

from pyhttpd.conf import HttpdConf
from .env import TCPFaker
from .test_15_reuse_timeout import SINGLE_CHILD_CONFIG


class _WebSocketFaker(TCPFaker):
    """Switches protocols, and then echoes until the peer is done."""

    threaded = True

    def _handle_connection(self, c, read_buffer):
        c.recv(read_buffer)
        c.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                  b"Upgrade: websocket\r\n"
                  b"Connection: Upgrade\r\n\r\n")
        try:
            while data := c.recv(read_buffer):
                c.sendall(data)
        except OSError:
            pass


class TestWstunnelAsync:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_wstunnel"),
                    "need mod_proxy_wstunnel for this",
                    dep="mod_proxy_wstunnel",
                    detected=f"no mod_proxy_wstunnel.so in "
                             f"{env.libexec_dir}")
        faker = _WebSocketFaker("127.0.0.1", 0)
        faker.start()
        conf = HttpdConf(env)
        conf.add(SINGLE_CHILD_CONFIG)
        if "proxy_wstunnel" not in env.static_modules():
            conf.add(f'LoadModule proxy_wstunnel_module "{env.libexec_dir}/mod_proxy_wstunnel.so"')
        conf.add([
            "Timeout 20",
            # otherwise mod_proxy_http does it
            "ProxyWebsocketFallbackToProxyHttp Off",
        ])
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs")
        conf.add(f"ProxyPass /ws ws://127.0.0.1:{faker.port}/")
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker.stop()

    def websocket(self, env):
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=5) as s:
            s.sendall(f"GET /ws HTTP/1.1\r\n"
                      f"Host: test1.{env.http_tld}\r\n"
                      f"Upgrade: websocket\r\n"
                      f"Connection: Upgrade\r\n\r\n".encode())
            assert b" 101 " in s.recv(4096)
            s.sendall(b"ping")
            assert s.recv(4096) == b"ping"

    # A tunnel which is closed must not count as a connection any longer: the
    # child stops to accept new ones if it has too many.
    def test_proxy_18_01_many_tunnels(self, env):
        for i in range(200):
            try:
                self.websocket(env)
            except OSError as e:
                pytest.fail(f"no answer after {i} closed tunnels: {e}")
