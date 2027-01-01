"""Interim (1xx) responses over HTTP/3: 103 Early Hints of a backend are sent
ahead of the final response."""
import socket
import threading

import pytest

from .env import H3Conf


class _Backend:
    """On /early sends 103 then 200; on /plain sends 200 straight away."""

    BODY = b"backend-final\n"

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
                if not request:
                    continue
                path = request.split(b" ")[1].decode()
                if "/early" in path:
                    conn.sendall(b"HTTP/1.1 103 Early Hints\r\n"
                                 b"Link: </style.css>; rel=preload; as=style\r\n"
                                 b"Link: </app.js>; rel=preload; as=script\r\n\r\n")
                final = (b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s"
                         % (len(self.BODY), self.BODY))
                conn.sendall(final)

    def close(self):
        self._sock.close()


@pytest.fixture(scope="module")
def backend():
    b = _Backend()
    yield b
    b.close()


@pytest.fixture(scope="module")
def server(env, backend):
    H3Conf(env).add_h3_vhost(directives=[
        f"ProxyPass /back/ http://127.0.0.1:{backend.port}/",
    ]).install()
    assert env.apache_restart() == 0
    return env


class TestEarlyHints:

    def test_h3_046_01_103_before_200(self, env, server):
        # A 103 from the backend is relayed as an interim response, the Link
        # headers survive, and the final 200 and its body still arrive.
        r = env.h3_client().get("/back/early")
        assert r.interim_status() == [103], f"{r.interim}"
        links = [v.decode() for hs in r.interim for k, v in hs if k == b"link"]
        assert any("style.css" in l for l in links), links
        assert any("app.js" in l for l in links), links
        assert r.status == 200, f"{r}"
        assert r.body == _Backend.BODY, f"{r.body!r}"

    def test_h3_046_02_no_interim_without_backend_hint(self, env, server):
        # A plain backend response carries no interim part.
        r = env.h3_client().get("/back/plain")
        assert r.interim_status() == [], f"{r.interim}"
        assert r.status == 200, f"{r}"
