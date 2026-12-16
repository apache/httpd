"""Fake backends and a raw HTTP client for the mod_proxy tests.

A backend binds to a free port when it is created (port), is started by
start() and counts the requests it served ("requests"):

- HttpBackend: answers every request with a fixed HTTP response (status,
  headers and body), such as an HTTP server or a uWSGI backend sends.
- AjpBackend: an AJP13 backend answering a fixed response.

RawClient and http_request() send raw HTTP/1.1 requests and return the status,
every header line (repeated headers kept apart, unlike curl's) and the body.
"""
import socket
import struct

from .env import TCPFaker


class Backend(TCPFaker):
    """A fake backend on a free port, with its count of requests."""

    def __init__(self, host):
        super().__init__(host, 0)
        self.bind()
        self.requests = 0
        self.connections = 0


class HttpBackend(Backend):
    """A backend answering every request with the given status, headers
    (a list of (name, value)) and body (default: the reason)."""

    def __init__(self, host, status, reason, headers=(), body=None):
        super().__init__(host)
        self.status = status
        self.reason = reason
        self.headers = headers
        self.body = reason.encode() if body is None else body

    def _make_response(self, data):
        self.requests += 1
        head = f"HTTP/1.1 {self.status} {self.reason}\r\n"
        head += "".join(f"{n}: {v}\r\n" for n, v in self.headers)
        if not any(n.lower() == "content-length" for n, _ in self.headers):
            head += f"Content-Length: {len(self.body)}\r\n"
        return (head + "\r\n").encode() + self.body


def _ajp_string(value):
    return struct.pack("!H", len(value)) + value + b"\0"


class AjpBackend(Backend):
    """An AJP13 backend answering every request with the given status,
    headers (a list of (name, value)) and body."""

    def __init__(self, host, status=200, reason="OK", headers=(), body=b""):
        super().__init__(host)
        self.status = status
        self.reason = reason
        self.headers = headers
        self.body = body

    @staticmethod
    def _packet(payload):
        return b"AB" + struct.pack("!H", len(payload)) + payload

    # mod_proxy_ajp keeps its connections open for more requests
    threaded = True

    def _handle_connection(self, c, read_buffer):
        """Serve the requests of a connection (each answered with the
        response, and counted) until the peer closes it, the faker is stopped
        or the connection is idle for 30 seconds. A request body is not
        read."""
        self.connections += 1
        c.settimeout(0.5)
        buf = b""
        idle = 0
        try:
            while not self._done and idle < 60:
                try:
                    data = c.recv(65536)
                except socket.timeout:
                    idle += 1
                    continue
                if not data:
                    return
                idle = 0
                buf += data
                while len(buf) >= 4:
                    size = struct.unpack_from("!H", buf, 2)[0]
                    if len(buf) < 4 + size:
                        break
                    payload, buf = buf[4:4 + size], buf[4 + size:]
                    if payload[:1] == b"\x02":
                        # a forward request
                        self._request = payload
                        c.sendall(self._make_response(payload))
                    elif payload[:1] == b"\x0a":
                        # a CPing, answered with a CPong
                        c.sendall(self._packet(b"\x09"))
        except OSError:
            # the peer reset the connection
            pass

    def _make_response(self, data):
        self.requests += 1
        out = self._packet(b"\x04" + struct.pack("!H", self.status)
                           + _ajp_string(self.reason.encode())
                           + struct.pack("!H", len(self.headers))
                           + b"".join(_ajp_string(n.encode())
                                      + _ajp_string(v.encode())
                                      for n, v in self.headers))
        if self.body:
            out += self._packet(b"\x03" + struct.pack("!H", len(self.body))
                                + self.body + b"\0")
        # The end of the response, flagging the connection as reusable (else
        # mod_proxy_ajp does not hand an error status over to
        # ProxyErrorOverride) although it is closed after each request.
        return out + self._packet(b"\x05\x01")


class RawResponse:
    """A response: status, headers (lowercase name: list of values), body
    (decoded when chunked), head (the raw header block), and closed (the
    server closed the connection, or announced it would)."""

    def __init__(self, status, headers, body, head, closed):
        self.status = status
        self.headers = headers
        self.body = body
        self.head = head
        self.closed = closed


class RawClient:
    """A minimal HTTP/1.1 client over one connection (kept for more requests
    unless the server closes it)."""

    def __init__(self, port, host, timeout=10):
        self.host = host
        self.sock = socket.create_connection(("127.0.0.1", port),
                                             timeout=timeout)
        self.buf = b""
        self.eof = False

    def close(self):
        self.sock.close()

    def _fill(self):
        try:
            data = self.sock.recv(65536)
        except ConnectionResetError:
            data = b""
        if not data:
            self.eof = True
        self.buf += data
        return bool(data)

    def request(self, path, method="GET", headers=None, body=b""):
        """Send a request (with a Content-Length when there is a body) and
        read its response."""
        extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
        if body:
            extra += f"Content-Length: {len(body)}\r\n"
        self.sock.sendall(f"{method} {path} HTTP/1.1\r\n"
                          f"Host: {self.host}\r\n{extra}\r\n".encode()
                          + body)
        return self._read_response(method)

    def _read_response(self, method):
        while b"\r\n\r\n" not in self.buf:
            if not self._fill():
                return None
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split()[1])
        headers = {}
        for line in lines[1:]:
            k, v = line.split(":", 1)
            headers.setdefault(k.strip().lower(), []).append(v.strip())
        if method == "HEAD" or status in (204, 304):
            body = b""
        elif "content-length" in headers:
            n = int(headers["content-length"][0])
            while len(self.buf) < n and self._fill():
                pass
            body, self.buf = self.buf[:n], self.buf[n:]
        elif "chunked" in headers.get("transfer-encoding", [""])[0]:
            body = self._read_chunked()
        else:
            while self._fill():
                pass
            body, self.buf = self.buf, b""
        closed = self.eof or "close" in [
            v.lower() for v in headers.get("connection", [])]
        return RawResponse(status, headers, body, head, closed)

    def _read_chunked(self):
        body = b""
        while True:
            while b"\r\n" not in self.buf:
                if not self._fill():
                    return body
            size, self.buf = self.buf.split(b"\r\n", 1)
            size = int(size, 16)
            while len(self.buf) < size + 2:
                if not self._fill():
                    return body + self.buf
            body += self.buf[:size]
            self.buf = self.buf[size + 2:]
            if size == 0:
                return body


def http_request(port, host, path, method="GET", headers=None, body=b""):
    """One request on its own connection (Connection: close), the response of
    which is read to its end: a RawResponse."""
    headers = dict(headers or {})
    headers["Connection"] = "close"
    client = RawClient(port, host)
    try:
        return client.request(path, method, headers, body)
    finally:
        client.close()
