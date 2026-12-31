r"""mpm_motorz: a child that stopped accepting because all its workers were busy
starts again as soon as a worker is free, not only when its poller next wakes
up for some other reason.

Two connections hold both workers, each reading a request body that the client
sends late.  Both then stay open in keep-alive, so that no socket event wakes
the poller, and a third connection is timed.
"""

import socket
import sys
import time

import pytest

from apache_pytest.private_server import PrivateServer, read_headers

HOLD = 0.6


def response(sock):
    head, body = read_headers(sock)
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value)
    while len(body) < length:
        chunk = sock.recv(4096)
        if not chunk:
            break
        body += chunk
    return head.split(b"\r\n")[0], body


@pytest.mark.skipif(sys.platform == "win32", reason="forking MPM")
def test_accepts_again_when_a_worker_is_free(config, tmp_path):
    if config.info.mpm != "motorz":
        pytest.skip("motorz only")

    extra = [
        "ThreadsPerChild 2",
        "PollersPerChild 1",
        "KeepAlive On",
        "KeepAliveTimeout 30",
        "Timeout 30",
        "LogLevel info mpm_motorz:debug",
    ]
    with PrivateServer(config, tmp_path, extra=extra) as server:
        holders = []
        try:
            for _ in range(2):
                s = socket.create_connection(("127.0.0.1", server.port),
                                             timeout=10)
                holders.append(s)
                s.sendall(b"GET /small.txt HTTP/1.1\r\nHost: localhost\r\n"
                          b"Content-Length: 1\r\n\r\n")
            time.sleep(HOLD)
            for s in holders:
                s.sendall(b"x")
            for s in holders:
                status, _ = response(s)
                assert b" 200 " in status, status

            start = time.monotonic()
            with socket.create_connection(("127.0.0.1", server.port),
                                          timeout=10) as s:
                s.sendall(b"GET /small.txt HTTP/1.1\r\nHost: localhost\r\n"
                          b"Connection: close\r\n\r\n")
                status, _ = response(s)
            elapsed = time.monotonic() - start
        finally:
            for s in holders:
                s.close()

        assert b" 200 " in status, status
        assert "AH10552" in server.error_log(), "the child never stopped accepting"
    assert elapsed < 0.2, f"took {elapsed:.3f}s to be accepted"
