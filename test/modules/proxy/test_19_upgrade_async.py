import socket
import time

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf
from .env import TCPFaker
from .test_15_reuse_timeout import SINGLE_CHILD_CONFIG

pytestmark = skip_not_backported("gh-126", "ProxyAsyncDelay")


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


class TestUpgradeAsync:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        faker = _WebSocketFaker("127.0.0.1", 0)
        faker.start()
        conf = HttpdConf(env)
        conf.add(SINGLE_CHILD_CONFIG)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs")
        conf.add([
            f"ProxyPass /ws http://127.0.0.1:{faker.port}/ upgrade=websocket",
            "ProxyAsyncDelay 200ms",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker.stop()

    def websocket(self, env, idle):
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=5) as s:
            s.sendall(f"GET /ws HTTP/1.1\r\n"
                      f"Host: test1.{env.http_tld}\r\n"
                      f"Upgrade: websocket\r\n"
                      f"Connection: Upgrade\r\n\r\n".encode())
            assert b" 101 " in s.recv(4096)
            time.sleep(idle)
            s.sendall(b"ping")
            assert s.recv(4096) == b"ping"

    # The tunnel ends before ProxyAsyncDelay, in the thread which started it: the
    # connection was suspended nevertheless, and never closed.
    def test_proxy_19_01_short_tunnels(self, env):
        for i in range(200):
            try:
                self.websocket(env, idle=0)
            except OSError as e:
                pytest.fail(f"no answer after {i} closed tunnels: {e}")

    # The tunnel is idle for longer, and ends in the MPM.
    def test_proxy_19_02_idle_tunnels(self, env):
        for i in range(5):
            self.websocket(env, idle=0.5)
        assert env.curl_get(env.mkurl("http", "test1", "/")).response["status"] == 200
