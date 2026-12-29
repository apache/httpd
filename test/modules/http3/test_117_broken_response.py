"""Responses that break off after they have started must not look complete."""
import socket
import threading

import pytest

from .env import H3Conf

PART = b"x" * 30000
CHUNK = b"%x\r\n%s\r\n" % (len(PART), PART)
RESPONSES = {
    "/complete": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + CHUNK + b"0\r\n\r\n",
    "/no-last-chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + CHUNK,
    "/short": b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n" + PART,
}


class _Backend:
    """Sends one of RESPONSES per connection and closes it."""

    def __init__(self):
        self._sock = socket.create_server(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            with conn:
                request = b""
                while b"\r\n\r\n" not in request:
                    data = conn.recv(65536)
                    if not data:
                        break
                    request += data
                else:
                    conn.sendall(RESPONSES[request.split(b" ")[1].decode()])

    def close(self):
        self._sock.close()


@pytest.fixture(scope="module")
def backend():
    b = _Backend()
    yield b
    b.close()


# With H3MaxResponseBodySize the response is collected before it is sent.
@pytest.fixture(scope="module", params=[[], ["H3MaxResponseBodySize 1000000"]], ids=["streamed", "buffered"])
def server(env, backend, request):
    H3Conf(env).add_h3_vhost(directives=[
        "Timeout 1",
        f"ProxyPass /broken/ http://127.0.0.1:{backend.port}/",
        *request.param,
    ]).install()
    assert env.apache_restart() == 0
    return env


class TestBrokenResponse:

    def test_h3_117_01_complete(self, server):
        r = server.h3_client().get("/broken/complete")
        assert r.status == 200, f"{r}"
        assert r.reset is None, f"{r}"
        assert r.body == PART

    @pytest.mark.parametrize("path", ["/no-last-chunk", "/short"])
    def test_h3_117_02_backend_breaks_off(self, server, path):
        r = server.h3_client().get(f"/broken{path}")
        server.httpd_error_log.ignore_recent(lognos=["AH01110"])
        assert r.reset is not None, f"{r}"
        # and no error page after the part that was sent
        assert PART.startswith(r.body), f"{r}"

    def test_h3_117_03_handler_gives_up(self, server):
        """A CGI script that stops writing for longer than Timeout."""
        r = server.h3_client().get("/cgi/hang.py")
        server.httpd_error_log.ignore_recent(matches=[r".*timeout.*", r".*AH01220.*", r".*AH02550.*"])
        assert r.reset is not None, f"{r}"

    def test_h3_117_04_connection_usable_afterwards(self, server):
        r = server.h3_client().requests([
            dict(path="/broken/no-last-chunk"),
            dict(path="/broken/complete"),
        ], sequential=True)
        server.httpd_error_log.ignore_recent(lognos=["AH01110"])
        assert r[0].reset is not None, f"{r[0]}"
        assert r[1].status == 200, f"{r[1]}"
        assert r[1].body == PART
