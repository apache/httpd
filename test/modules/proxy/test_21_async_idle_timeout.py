import socket
import time

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf
from .env import TCPFaker

pytestmark = skip_not_backported("gh-126", "ProxyAsyncDelay")


class _WebSocketFaker(TCPFaker):
    """Switches protocols, and then says nothing until the peer is done."""

    threaded = True

    def _handle_connection(self, c, read_buffer):
        c.recv(read_buffer)
        c.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                  b"Upgrade: websocket\r\n"
                  b"Connection: Upgrade\r\n\r\n")
        try:
            while c.recv(read_buffer):
                pass
        except OSError:
            pass


class TestAsyncIdleTimeout:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        faker = _WebSocketFaker("127.0.0.1", 0)
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs")
        conf.add([
            f"ProxyPass /ws http://127.0.0.1:{faker.port}/ upgrade=websocket",
            "ProxyAsyncDelay 100ms",
            "ProxyAsyncIdleTimeout 1s",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker.stop()

    # Nothing else happens in the child process: only the timer can wake up the
    # listener of mpm_event, which did not wait for it.
    def test_proxy_21_01_idle_tunnel_is_closed(self, env):
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=10) as s:
            s.sendall(f"GET /ws HTTP/1.1\r\n"
                      f"Host: test1.{env.http_tld}\r\n"
                      f"Upgrade: websocket\r\n"
                      f"Connection: Upgrade\r\n\r\n".encode())
            assert b" 101 " in s.recv(4096)
            start = time.monotonic()
            assert s.recv(4096) == b""
            assert time.monotonic() - start < 5
