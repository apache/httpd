import socket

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
            f"    ProxyPass ws://127.0.0.1:{env.http_port2}/test/"
            f" upgrade=NONE",
            "</Location>",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker1, faker2
        faker1.stop()
        faker2.stop()

    def test_proxy_13_01_pipelined_no_upgrade(self, env, _class_scope):
        """mod_proxy_http handles the ws:// URLs here (it is loaded, and
        ProxyWebsocketFallbackToProxyHttp defaults to On, so
        mod_proxy_wstunnel declines) and only tunnels after a 101
        response. The backend answers 200 without upgrading, so the
        connection stays HTTP and both pipelined requests must be
        processed, each with the Upgrade headers forwarded."""
        faker1, faker2 = _class_scope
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
        behind the tunneled one is not honored: the tunnel ends when the
        backend hangs up and the client connection is closed."""
        faker1, faker2 = _class_scope
        faker1.clear()
        faker2.clear()
        initial_count1 = faker1.connection_count
        initial_count2 = faker2.connection_count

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

        assert faker1.connection_count == initial_count1 + 1, \
            "Expected connection to the backend through mod_proxy_wstunnel"
        assert len(faker1.requests) == 1
        assert b"Upgrade: NONE" in faker1.requests[0], \
            "mod_proxy_wstunnel should send the Upgrade header"
        assert b"Connection: Upgrade" in faker1.requests[0]
        assert len(faker1.responses) == 1
        assert data == faker1.responses[0], \
            "The backend's response should be relayed verbatim, with " \
            "no response for the pipelined request behind it"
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
