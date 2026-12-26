"""Fake backends and a raw HTTP client for the mod_proxy tests.

A backend binds to a free port when it is created (port), is started by
start() and counts the requests it served ("requests"):

- HttpBackend: answers every request with a fixed HTTP response (status,
  headers and body), such as an HTTP server or a uWSGI backend sends.
- FcgiBackend: a configurable FastCGI backend (FcgiAnswer: what to answer, by
  request URI, and how: the whole response, a response that stops after the
  headers with the connection closed, or the headers sent before the request
  body is read), with optional keep-alive connections.
- AjpBackend: an AJP13 backend answering a fixed response, with or without its
  end.
- ScgiBackend: an SCGI backend answering the script output for the request
  URI, like FcgiBackend in MODE_ANSWER.

RawClient and http_request() send raw HTTP/1.1 requests (a chunked body that
is malformed, parts of the body sent in between callbacks...) and return the
status, every header line (repeated headers kept apart, unlike curl's) and
the body.
"""
import socket
import struct
import threading

from .env import TCPFaker
from .fcgi_faker import (FCGI_END_REQUEST, FCGI_PARAMS, FCGI_STDIN,
                         FCGI_STDOUT, _parse_params, _record)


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


MODE_EARLY = "early"    # the output as soon as the params are read, then wait
MODE_CLOSE = "close"    # the output (headers), then the connection closed
MODE_ANSWER = "answer"  # the whole response, then the end of the request


def script_output(status=None, headers=(), body=b""):
    """The CGI-style output of a script: "Status:" line (if status is given,
    e.g. "404 Not Found"), the headers (a list of (name, value)), the body."""
    out = b""
    if status:
        out += f"Status: {status}\r\n".encode()
    out += b"".join(f"{n}: {v}\r\n".encode() for n, v in headers)
    return out + b"\r\n" + body


class FcgiAnswer:
    """What a FcgiBackend answers a request with: the script output, and the
    mode (MODE_*) to send it with."""

    def __init__(self, output, mode):
        self.output = output
        self.mode = mode


class FcgiBackend(Backend):
    """A FastCGI backend (responder role). behavior is a FcgiAnswer for every
    request, or a function of the REQUEST_URI returning one. A connection is
    closed after its response unless keepalive is set, in which case the
    requests of a connection are served until the client closes it.

    requests, uris and params record the requests; headers_sent is an Event
    cleared when a request arrives and set once the output of its MODE_EARLY
    answer is sent, and wait_stdin() tells when the proxy sent that much of
    the request body.
    """

    def __init__(self, host, behavior, keepalive=False):
        super().__init__(host)
        self.behavior = behavior
        self.keepalive = keepalive
        self.connections = 0
        self.uris = []
        self.params = None
        self.headers_sent = threading.Event()
        self.stdin = b""
        self.stdin_cond = threading.Condition()

    def wait_stdin(self, size, timeout=10):
        """Wait for at least size bytes of request body to be received (in
        total), and tell whether they were."""
        with self.stdin_cond:
            return self.stdin_cond.wait_for(lambda: len(self.stdin) >= size,
                                            timeout)

    def _answer(self, params):
        if callable(self.behavior):
            return self.behavior(params.get("REQUEST_URI", ""))
        return self.behavior

    def _process(self):
        while not self._done:
            try:
                c, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(c,),
                             daemon=True).start()

    def _serve(self, c):
        try:
            self.connections += 1
            self._serve_requests(c)
        except OSError:
            # the client reset the connection
            pass
        finally:
            c.close()

    def _serve_requests(self, c):
        buf = b""
        params_raw = b""
        answer = None
        while True:
            data = c.recv(65536)
            if not data:
                return
            buf += data
            while len(buf) >= 8:
                _, rtype, rid, clen, plen = struct.unpack_from("!BBHHBx", buf, 0)
                if len(buf) < 8 + clen + plen:
                    break
                content = buf[8:8 + clen]
                buf = buf[8 + clen + plen:]
                if rtype == FCGI_PARAMS and clen:
                    params_raw += content
                elif rtype == FCGI_PARAMS:
                    self.params = _parse_params(params_raw)
                    params_raw = b""
                    self.requests += 1
                    self.uris.append(self.params.get("REQUEST_URI", ""))
                    self.headers_sent.clear()
                    answer = self._answer(self.params)
                    if answer.mode == MODE_EARLY:
                        c.sendall(_record(FCGI_STDOUT, rid, answer.output))
                        self.headers_sent.set()
                elif rtype == FCGI_STDIN and clen:
                    with self.stdin_cond:
                        self.stdin += content
                        self.stdin_cond.notify_all()
                elif rtype == FCGI_STDIN:
                    if answer.mode == MODE_CLOSE:
                        # Like a backend that dies after its headers: a FIN
                        # (not a RST, after which Windows may drop the data
                        # still unread)
                        c.sendall(_record(FCGI_STDOUT, rid, answer.output))
                        c.shutdown(socket.SHUT_WR)
                        return
                    if answer.mode == MODE_ANSWER:
                        c.sendall(_record(FCGI_STDOUT, rid, answer.output)
                                  + _record(FCGI_STDOUT, rid, b"")
                                  + _record(FCGI_END_REQUEST, rid,
                                            struct.pack("!IBxxx", 0, 0)))
                        if not self.keepalive:
                            c.shutdown(socket.SHUT_WR)
                            return
                    # MODE_EARLY: read until the client closes


class ScgiBackend(Backend):
    """An SCGI backend: behavior is the script output for every request, or
    a function of the REQUEST_URI returning it. One request per connection,
    which is closed after the response."""

    def __init__(self, host, behavior):
        super().__init__(host)
        self.behavior = behavior
        self.uris = []

    def _handle_connection(self, c, read_buffer):
        data = b""
        while b":" not in data:
            chunk = c.recv(read_buffer)
            if not chunk:
                return
            data += chunk
        length, _, rest = data.partition(b":")
        length = int(length)
        while len(rest) < length + 1:
            chunk = c.recv(read_buffer)
            if not chunk:
                return
            rest += chunk
        fields = rest[:length].split(b"\0")
        params = dict(zip(fields[0::2], fields[1::2]))
        uri = params.get(b"REQUEST_URI", b"").decode()
        self.requests += 1
        self.uris.append(uri)
        output = self.behavior(uri) if callable(self.behavior) \
            else self.behavior
        c.sendall(output)
        try:
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _ajp_string(value):
    return struct.pack("!H", len(value)) + value + b"\0"


class AjpBackend(Backend):
    """An AJP13 backend answering every request with the given status,
    headers (a list of (name, value)) and body; with end unset, it closes the
    connection instead of ending the response (else the connection is served
    for more requests until the peer closes it)."""

    def __init__(self, host, status=200, reason="OK", headers=(), body=b"",
                 end=True):
        super().__init__(host)
        self.status = status
        self.reason = reason
        self.headers = headers
        self.body = body
        self.end = end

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
                        if not self.end:
                            # not reusable: the response ends with the
                            # connection
                            return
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
        if self.end:
            # The end of the response, flagging the connection as reusable
            # (else mod_proxy_ajp does not hand an error status over to
            # ProxyErrorOverride): it is served for more requests.
            out += self._packet(b"\x05\x01")
        return out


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
    unless the server closes it), sending what it is told to."""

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

    def request(self, path, method="GET", headers=None, body=b"", parts=None):
        """Send a request and read its response. The body is sent with a
        Content-Length unless parts (sent as they are, after the header block,
        in between the callables they may hold) is given: then the headers
        say how the body is framed, e.g. "Transfer-Encoding: chunked"."""
        extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
        if parts is None and body:
            extra += f"Content-Length: {len(body)}\r\n"
            parts = [body]
        self.sock.sendall(f"{method} {path} HTTP/1.1\r\n"
                          f"Host: {self.host}\r\n{extra}\r\n".encode())
        for part in parts or []:
            if callable(part):
                part()
            else:
                self.sock.sendall(part)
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


def http_request(port, host, path, method="GET", headers=None, body=b"",
                 parts=None):
    """One request on its own connection (Connection: close), the response of
    which is read to its end: a RawResponse."""
    headers = dict(headers or {})
    headers["Connection"] = "close"
    client = RawClient(port, host)
    try:
        return client.request(path, method, headers, body, parts)
    finally:
        client.close()
