import socket
import time
from threading import Lock, Thread

import pytest

from pyhttpd.conf import HttpdConf
from .env import TCPFaker

# A single worker process (child) is required: httpd's backend connection
# pool is per-process, and the two requests of each test below must land
# on the same pool for the reuse this test targets to happen at all.
SINGLE_CHILD_CONFIG = [
    '<IfModule mpm_prefork_module>',
    '    StartServers 1',
    '    MinSpareServers 1',
    '    MaxSpareServers 1',
    '    MaxRequestWorkers 1',
    '</IfModule>',
    '<IfModule !mpm_prefork_module>',
    '<IfModule !mpm_winnt_module>',
    '    StartServers 1',
    '    ServerLimit 1',
    '<IfModule !mpm_motorz_module>',
    '    ThreadsPerChild 25',
    '    MaxRequestWorkers 25',
    '    MinSpareThreads 1',
    '    MaxSpareThreads 25',
    '</IfModule>',
    '</IfModule>',
    '</IfModule>',
]


class _SlowFaker(TCPFaker):
    """A keep-alive backend: serves any number of requests on the same
    connection (one worker thread per accepted connection, so a pooled
    connection left idle/open does not block new ones), optionally
    sleeping before replying to a request whose path contains
    "sleep=<seconds>"."""

    def start(self):
        self.accepted = 0
        self._accepted_lock = Lock()
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind((self._host, self._port))
        self._thread = Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        self._socket.listen(8)
        self._socket.settimeout(0.5)
        while not self._done:
            try:
                c, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._accepted_lock:
                self.accepted += 1
            Thread(target=self._serve_one, args=(c,), daemon=True).start()

    def _serve_one(self, c):
        try:
            self._handle_connection(c, 4096)
        finally:
            c.close()

    def _handle_connection(self, c, read_buffer):
        while not self._done:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = c.recv(read_buffer)
                if not chunk:
                    return
                data += chunk
            first_line = data.split(b"\r\n")[0].decode("latin-1")
            path = first_line.split(" ")[1] if " " in first_line else "/"
            if "sleep=" in path:
                try:
                    time.sleep(float(path.split("sleep=")[1].split("&")[0]))
                except ValueError:
                    pass
            body = b"Hello"
            resp = (b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 5\r\n"
                    b"\r\n" + body)
            try:
                c.sendall(resp)
            except OSError:
                return


class TestProxyReuseTimeout:
    """BZ 65655: a pooled proxy-to-backend connection keeps the
    ProxyTimeout of whichever vhost last used it, instead of the
    ProxyTimeout configured for the vhost that is about to reuse it."""

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        port_a = env.http_port2 + 5
        port_b = env.http_port2 + 6
        faker_a = _SlowFaker("127.0.0.1", port_a)
        faker_a.start()
        faker_b = _SlowFaker("127.0.0.1", port_b)
        faker_b.start()
        cls.faker_a = faker_a
        cls.faker_b = faker_b

        conf = HttpdConf(env)
        conf.add(SINGLE_CHILD_CONFIG)
        # The worker (and its connection pool) is created once here, at
        # main-server scope, so every vhost below inherits and shares the
        # very same pooled backend connection; each vhost only overrides
        # its own ProxyTimeout, it does not redeclare ProxyPass.
        conf.add([
            f"ProxyPass /a http://127.0.0.1:{port_a}/",
            f"ProxyPass /b http://127.0.0.1:{port_b}/",
        ])
        conf.start_vhost(domains=[f"p65655-a-fast.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs",
                         with_ssl=False)
        conf.add(["ProxyTimeout 1"])
        conf.end_vhost()
        conf.start_vhost(domains=[f"p65655-a-slow.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs",
                         with_ssl=False)
        conf.add(["ProxyTimeout 10"])
        conf.end_vhost()
        conf.start_vhost(domains=[f"p65655-b-fast.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs",
                         with_ssl=False)
        conf.add(["ProxyTimeout 1"])
        conf.end_vhost()
        conf.start_vhost(domains=[f"p65655-b-slow.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs",
                         with_ssl=False)
        conf.add(["ProxyTimeout 10"])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker_a.stop()
        faker_b.stop()

    # A long-timeout vhost opens the pooled connection, a short-timeout
    # vhost then reuses it and must apply its OWN (short) timeout, not
    # keep the long one the connection was opened with.
    def test_proxy_65655_01_short_after_long(self, env):
        r = env.curl_get(env.mkurl("http", "p65655-a-slow", "/a/"))
        assert r.response["status"] == 200

        start = time.time()
        r = env.curl_get(env.mkurl("http", "p65655-a-fast", "/a/?sleep=3"),
                         options=['--max-time', '20'])
        elapsed = time.time() - start

        assert r.response["status"] == 502, \
            f"expected a timeout (502), got {r.response['status']} " \
            f"after {elapsed:.1f}s - the reused connection kept the " \
            f"other vhost's longer ProxyTimeout"
        assert elapsed < 2.5, \
            f"took {elapsed:.1f}s, expected to time out near 1s"
        assert self.faker_a.accepted == 1, \
            f"backend saw {self.faker_a.accepted} connections, " \
            f"expected exactly 1 (the connection was not reused)"
        env.httpd_error_log.ignore_recent(
            lognos=["AH01102", "AH00898"]
        )

    # The opposite order: a short-timeout vhost opens the connection, a
    # long-timeout vhost then reuses it and must get its OWN (longer)
    # timeout, not fail early with the short one still set.
    def test_proxy_65655_02_long_after_short(self, env):
        r = env.curl_get(env.mkurl("http", "p65655-b-fast", "/b/"))
        assert r.response["status"] == 200

        start = time.time()
        r = env.curl_get(env.mkurl("http", "p65655-b-slow", "/b/?sleep=3"),
                         options=['--max-time', '20'])
        elapsed = time.time() - start

        assert r.response["status"] == 200, \
            f"expected 200 after ~3s, got {r.response['status']} " \
            f"after {elapsed:.1f}s - the reused connection kept the " \
            f"other vhost's shorter ProxyTimeout"
        assert elapsed >= 2.5, \
            f"took only {elapsed:.1f}s, expected to wait close to 3s"
        assert self.faker_b.accepted == 1, \
            f"backend saw {self.faker_b.accepted} connections, " \
            f"expected exactly 1 (the connection was not reused)"
