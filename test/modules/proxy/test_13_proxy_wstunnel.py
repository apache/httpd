import socket
import socketserver
import threading

import pytest

from pyhttpd.conf import HttpdConf
from .env import TCPFaker


class _WstunnelBackend(TCPFaker):
    """Backend for wstunnel tests that tracks incoming connections and
    captures the raw bytes of every request it receives."""

    def __init__(self, host, port, name="backend"):
        super().__init__(host, port)
        self._name = name
        self._connection_count = 0
        self._requests = []
        self._responses = []

    @property
    def connection_count(self):
        return self._connection_count

    @property
    def requests(self):
        return list(self._requests)

    @property
    def responses(self):
        return list(self._responses)

    def clear(self):
        self._requests.clear()
        self._responses.clear()

    def _make_response(self, data):
        self._connection_count += 1
        self._requests.append(data)
        body = f"Response from {self._name}".encode()
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\n".encode()
            + b"\r\n"
            + body
        )
        self._responses.append(response)
        return response


class _WstunnelTunnelBackend(_WstunnelBackend):
    """Backend behind a real tunnel: everything the client sends behind
    the upgraded request is forwarded to this same connection, not to a
    new one. It keeps reading after answering until the pipelined
    request shows up (or the peer is done) and only then closes, so the
    socket is drained and the FIN stays clean -- closing with unread
    data would surface as a reset and can lose the response in flight."""

    MARKER = b"GET /ws2"

    def __init__(self, host, port, name="backend"):
        super().__init__(host, port, name)
        self._tunneled = bytearray()

    @property
    def tunneled(self):
        return bytes(self._tunneled)

    def clear(self):
        super().clear()
        self._tunneled = bytearray()

    def _handle_connection(self, c, read_buffer):
        data = c.recv(read_buffer)
        c.sendall(self._make_response(data))
        # Read on until the pipelined request arrives, or the peer is
        # done / gives no more data.
        buf = bytearray(data)
        timeout = 5
        while self.MARKER not in buf and not self._done:
            c.settimeout(timeout)
            try:
                chunk = c.recv(read_buffer)
            except (socket.timeout, ConnectionError):
                break
            if not chunk:
                break
            buf += chunk
            # The pipelined request arrived; drain any remainder with a
            # short grace timeout so the close below is clean.
            timeout = 0.5
        self._tunneled += buf
        try:
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _drain(sock, timeout=10):
    """Read from sock until EOF or timeout; return (data, eof)."""
    sock.settimeout(timeout)
    data = b""
    eof = False
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                eof = True
                break
            data += chunk
    except (socket.timeout, ConnectionError):
        pass
    return data, eof


class TestProxyWstunnel:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        env.require(env.has_shared_module("proxy_wstunnel"),
                    "need mod_proxy_wstunnel for this",
                    dep="mod_proxy_wstunnel",
                    detected=f"no mod_proxy_wstunnel.so in "
                             f"{env.libexec_dir}")

        faker1 = _WstunnelBackend("127.0.0.1", env.http_port2,
                                  name="backend1")
        faker1.start()
        faker2 = _WstunnelBackend("127.0.0.1", env.ws_port,
                                  name="backend2")
        faker2.start()
        faker3 = _WstunnelTunnelBackend("127.0.0.1", env.proxy_port,
                                        name="backend3")
        faker3.start()

        mod_path = (f"{env.libexec_dir}/mod_proxy_wstunnel.so"
                    .replace('\\', '/'))
        conf = HttpdConf(env)
        conf.add(f'LoadModule proxy_wstunnel_module "{mod_path}"')
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port,
                         doc_root="htdocs", with_ssl=False)
        conf.add([
            "<Location /ws1>",
            f"    ProxyPass ws://127.0.0.1:{env.http_port2}/test/"
            f" upgrade=NONE",
            "</Location>",
            "",
            "<Location /ws2>",
            f"    ProxyPass ws://127.0.0.1:{env.ws_port}/test/"
            f" upgrade=NONE",
            "</Location>",
            "",
            "<Location /ws3>",
            "    ProxyWebsocketFallbackToProxyHttp Off",
            f"    ProxyPass ws://127.0.0.1:{env.proxy_port}/test/"
            f" upgrade=NONE",
            "</Location>",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker1, faker2, faker3
        faker1.stop()
        faker2.stop()
        faker3.stop()

    def test_proxy_13_01_pipelined_no_upgrade(self, env, _class_scope):
        """mod_proxy_http handles the ws:// URLs here (it is loaded, and
        ProxyWebsocketFallbackToProxyHttp defaults to On, so
        mod_proxy_wstunnel declines) and only tunnels after a 101
        response. The backend answers 200 without upgrading, so the
        connection stays HTTP and both pipelined requests must be
        processed, each with the Upgrade headers forwarded."""
        faker1, faker2, faker3 = _class_scope
        faker1.clear()
        faker2.clear()
        initial_count1 = faker1.connection_count
        initial_count2 = faker2.connection_count

        request = (
            f"GET /ws1 HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: Keep-Alive\r\n"
            f"Upgrade: NONE\r\n"
            f"\r\n"
            f"GET /ws2 HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: close\r\n"
            f"Upgrade: NONE\r\n"
            f"\r\n"
        )

        with socket.create_connection(
                ("127.0.0.1", int(env.http_port))) as sock:
            sock.sendall(request.encode())
            data, _ = _drain(sock)

        assert data.count(b"HTTP/1.1 200") == 2, \
            "Both pipelined requests should be answered"
        assert b"Response from backend1" in data
        assert b"Response from backend2" in data
        assert faker1.connection_count == initial_count1 + 1
        assert faker2.connection_count == initial_count2 + 1
        assert len(faker1.requests) == 1 and len(faker2.requests) == 1
        assert b"Upgrade: NONE" in faker1.requests[0], \
            "Upgrade header should be forwarded to the backend"
        assert b"Connection: Upgrade" in faker1.requests[0], \
            "Connection: Upgrade should be forwarded to the backend"

        env.httpd_error_log.ignore_recent(
            matches=[r'.*proxy_wstunnel.*', r'.*proxy:.*',
                     r'.*ws:.*'],
            lognos=["AH01106", "AH01114", "AH02447", "AH00957",
                    "AH00959", "AH01144", "AH01149", "AH02450"]
        )

    def test_proxy_13_02_wstunnel_tunnel_closes(self, env, _class_scope):
        """With ProxyWebsocketFallbackToProxyHttp Off, mod_proxy_wstunnel
        handles the request: it tunnels unconditionally (no 101 needed),
        relaying the backend's response verbatim -- no re-generated
        headers as an HTTP response would have. A request pipelined
        behind the tunneled one is not honored as HTTP: it is forwarded
        into the tunnel to the same backend, which must see it, and the
        client connection is closed once the backend hangs up."""
        faker1, faker2, faker3 = _class_scope
        faker2.clear()
        faker3.clear()
        initial_count2 = faker2.connection_count
        initial_count3 = faker3.connection_count

        request = (
            f"GET /ws3 HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: Keep-Alive\r\n"
            f"Upgrade: NONE\r\n"
            f"\r\n"
            f"GET /ws2 HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: close\r\n"
            f"Upgrade: NONE\r\n"
            f"\r\n"
        )

        with socket.create_connection(
                ("127.0.0.1", int(env.http_port))) as sock:
            sock.sendall(request.encode())
            data, eof = _drain(sock)

        assert faker3.connection_count == initial_count3 + 1, \
            "Expected connection to the backend through mod_proxy_wstunnel"
        assert len(faker3.requests) == 1
        assert b"Upgrade: NONE" in faker3.requests[0], \
            "mod_proxy_wstunnel should send the Upgrade header"
        assert b"Connection: Upgrade" in faker3.requests[0]
        assert len(faker3.responses) == 1
        assert data == faker3.responses[0], \
            "The backend's response should be relayed verbatim, with " \
            "no response for the pipelined request behind it"
        assert b"GET /ws2" in faker3.tunneled, \
            "The pipelined request should be forwarded into the tunnel " \
            "to the same backend, not honored as a new request"
        assert eof, \
            "The client connection should be closed after the tunnel " \
            "ends, not kept as HTTP"
        assert faker2.connection_count == initial_count2, \
            "The pipelined request should not reach the second backend"

        env.httpd_error_log.ignore_recent(
            matches=[r'.*proxy_wstunnel.*', r'.*proxy:.*',
                     r'.*ws:.*'],
            lognos=["AH01106", "AH01114", "AH02447", "AH00957",
                    "AH00959", "AH01144", "AH01149", "AH02450"]
        )


class _HangupHandler(socketserver.BaseRequestHandler):
    """Answer at once and echo, until the client's marker comes through."""

    def handle(self):
        try:
            self.request.settimeout(5)
            buf = self.request.recv(8192)
            self.request.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                                 b"Connection: Upgrade\r\n"
                                 b"Upgrade: WebSocket\r\n\r\n")
            while buf and b"MARKER" not in buf:
                buf = self.request.recv(8192)
                self.request.sendall(buf)
        except OSError:
            pass


class _HangupServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


class TestProxyWstunnelAsync:

    THREADS = 8
    TUNNELS = 150     # for each thread

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        env.require(env.has_shared_module("proxy_wstunnel"),
                    "need mod_proxy_wstunnel for this",
                    dep="mod_proxy_wstunnel",
                    detected=f"no mod_proxy_wstunnel.so in "
                             f"{env.libexec_dir}")
        server = _HangupServer(("127.0.0.1", 0), _HangupHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        mod_path = (f"{env.libexec_dir}/mod_proxy_wstunnel.so"
                    .replace('\\', '/'))
        conf = HttpdConf(env)
        conf.add([
            f'LoadModule proxy_wstunnel_module "{mod_path}"',
        ])
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port,
                         doc_root="htdocs", with_ssl=False)
        conf.add([
            "<Location /ws>",
            "    ProxyWebsocketFallbackToProxyHttp Off",
            f"    ProxyPass ws://127.0.0.1:{server.server_address[1]}/",
            "</Location>",
            # mod_proxy_http's own async tunnels
            "<Location /http>",
            "    <IfVersion >= 2.5>",
            "    ProxyAsyncDelay 0",
            "    </IfVersion>",
            f"    ProxyPass http://127.0.0.1:{server.server_address[1]}/"
            f" upgrade=WebSocket",
            "</Location>",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        server.shutdown()
        server.server_close()

    @pytest.mark.parametrize("path", ["/ws", "/http"])
    def test_proxy_13_03_tunnels_ready_at_once(self, env, path):
        """Both ends of these tunnels have something to read as soon as
        mpm_event polls for them, so the callback may run in another
        worker while the one which registered it is not done yet. That
        one used to go on with memory the callback had freed. A crash
        fails the request here, and shows in the error log."""
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n"
            f"Connection: Upgrade\r\n"
            f"Upgrade: WebSocket\r\n"
            f"\r\n"
        ).encode()
        failures = []

        def run():
            for i in range(self.TUNNELS):
                try:
                    with socket.create_connection(
                            ("127.0.0.1", int(env.http_port)), 10) as sock:
                        # Every other tunnel is closed right after it opened
                        sock.sendall(request + b"MARKER" * (i % 2))
                        if not i % 2:
                            sock.settimeout(10)
                            for _ in range(20):
                                sock.sendall(b"ping")
                                sock.recv(4096)
                            sock.sendall(b"MARKER")
                        data, eof = _drain(sock)
                    if not eof or (i % 2 and b" 101 " not in data):
                        failures.append((data, eof))
                except OSError as ex:
                    failures.append(repr(ex))
                if len(failures) > 10:
                    break

        threads = [threading.Thread(target=run) for _ in range(self.THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not failures, f"{len(failures)} tunnels failed: {failures[:3]}"
