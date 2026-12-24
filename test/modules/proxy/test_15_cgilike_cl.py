"""Content-Length of CGI-like backend responses (SCGI, FastCGI, AJP,
uwsgi):

- by default, a valid Content-Length is kept and the body sent matches it,
  what exceeds it is not sent and a body that falls short of it fails the
  response; a valid value is sent as its canonical number, an invalid one
  or a repeated Content-Length (even with identical values) fails the
  response at once with a 502 (unless the status has no body: 204 or 304);
- with the 'ap_cgilike_drop_cl' variable set, the backend's Content-Length
  is removed and the core works out the length (or chunking) from the body
  actually sent;
- the obsolete 'ap_trust_cgilike_cl' variable has no effect, whatever its
  value (the "enforce" and "trust" modes below set it to "enforce" and "1");
- a chunked body ("Transfer-Encoding: chunked") is decoded, and one that is
  not validly chunked fails the response, unless the 'ap_cgilike_drop_te'
  variable is set: then the body is passed as is.
"""

import base64
import os
import re
import socket
import struct
import time
from threading import Thread

import pytest

from pyhttpd.conf import HttpdConf
from .env import TCPFaker
from .fcgi_faker import (FCGIFaker, FCGI_END_REQUEST, FCGI_PARAMS,
                         FCGI_STDIN, FCGI_STDOUT, _parse_params, _record)


_EXCESS = r".*response body exceeds its Content-Length.*"
_TE_EXCESS = r".*data after the chunked response body.*"
_TE_UNDECODABLE = r".*cannot decode the response's Transfer-Encoding.*"
_INVALID_5X = (r".*AH10735: invalid or repeated Content-Length in the "
               r"response \(5x\)")
_TE_INVALID = [r".*chunked response body is truncated.*",
               r".*invalid chunked response body.*"]
_TE_HEAD_BODY = r".*discarding the chunked body sent for a HEAD request.*"
_TE_DECODING = (r".*decoding the chunked response body, removing "
                r"Transfer-Encoding \(chunked\) and Content-Length \(n/a\).*")
_SHORT = r".*response body is 5 bytes short of its Content-Length.*"
_INVALID = r".*invalid or repeated Content-Length in the response.*"
_STRICT_HEAD = (r".*response body to a HEAD request (exceeds|is 5 bytes "
                r"short of) its Content-Length.*")
_HEAD_BODY = r".*discarding the body sent for a HEAD request.*"
_WARN_OR_WORSE = r"\[[^:\]]+:(warn|error|crit|alert|emerg)\]"

# A body longer than its Content-Length: the part after the first 3 bytes
# must never reach the client.
_TAIL = (b"HTTP/1.1 302 Found\r\n"
         b"Location: /elsewhere\r\n"
         b"Content-Length: 0\r\n"
         b"\r\n")


def _script_output(uri):
    """CGI-style output of the backend for the given request URI."""
    name = uri.rsplit("/", 1)[-1]
    if name.endswith(".shtml"):
        # the REQUEST_URI of a subrequest is the main request's (a page
        # including /enforce/<name> as <name>.shtml)
        name = name[:-len(".shtml")]
    if name == "exact":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 5\r\n\r\nHello")
    if name == "long":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 3\r\n\r\nHel" + _TAIL)
    if name == "short":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 10\r\n\r\nHello")
    if name in ("invalid", "invalidstall"):
        # invalidstall: the backend waits before sending the body (see the
        # keep-alive fakers)
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 5x\r\n\r\nHello")
    if name == "ows":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 5 \r\n\r\nHello")
    if name == "owstab":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 5\t\r\n\r\nHello")
    if name == "lead0":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 0005\r\n\r\nHello")
    if name == "nobody":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 5\r\n\r\n")
    if name == "zero":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 0\r\n\r\nHello")
    if name == "dupsame":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 3\r\n"
                b"Content-Length: 3\r\n\r\nHel" + _TAIL)
    if name == "dupdiff":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 10\r\n"
                b"Content-Length: 5\r\n\r\nHello")
    if name == "dupdiff3":
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 5\r\n"
                b"Content-Length: 10\r\n"
                b"Content-Length: 5\r\n\r\nHello")
    m = re.fullmatch(r"many(\d+)", name)
    if m:
        # that many identical Content-Length lines (always refused)
        return (b"Content-Type: text/plain\r\n"
                + b"Content-Length: 5\r\n" * int(m.group(1))
                + b"\r\nHello")
    if name == "manydiff":
        return (b"Content-Type: text/plain\r\n"
                + b"".join(b"Content-Length: %d\r\n" % n
                           for n in range(5, 8))
                + b"\r\nHello")
    if name in ("broken", "reset"):
        # the backend fails after the start of the body (see the fakers)
        return (b"Content-Type: text/plain\r\n"
                b"Content-Length: 10\r\n\r\nHello")
    if name == "etag":
        return (b"Content-Type: text/plain\r\n"
                b'ETag: "abc"\r\n'
                b"Content-Length: 5\r\n\r\nHello")
    if name == "te":
        return (b"Content-Type: text/plain\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Content-Length: 3\r\n\r\nHello")
    if name == "dupheaders":
        # a repeated Content-Length along with other headers that the
        # failed response must not carry (see TestFcgiCgilikeCl)
        return (b"Content-Type: text/plain\r\n"
                b"Cache-Control: max-age=3600\r\n"
                b"Set-Cookie: a=1\r\n"
                b"Set-Cookie: b=2\r\n"
                b'ETag: "abc"\r\n'
                b"Content-Length: 5\r\n"
                b"Content-Length: 5\r\n\r\nHello")
    chunked = {
        "chunked": b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n",
        "chunked-trailer": b"5\r\nHello\r\n0\r\nX-Trailer: 1\r\n\r\n",
        "chunked-excess": b"5\r\nHello\r\n0\r\n\r\nEXTRA",
        "chunked-short": b"5\r\nHello\r\n6\r\n Wor",
        "chunked-bad": b"5\r\nHelloXX\r\n0\r\n\r\n",
        "chunked-nobody": b"",
        "chunked-trailer-ows": b"5\r\nHello\r\n0\r\nX-Trailer: \t1 \t2\t \r\n\r\n",
        "chunked-trailer-lf": b"5\r\nHello\r\n0\r\nX-Trailer: 1\n\r\n",
        "chunked-trailer-cr": b"5\r\nHello\r\n0\r\nX-Trailer: 1\r2\r\n\r\n",
        "chunked-trailer-ctl": b"5\r\nHello\r\n0\r\nX-Trailer: 1\x012\r\n\r\n",
        # a chunk extension over the 8190 bytes limit of a line, with a control
        # character after the limit
        "chunked-longext": (b"5;" + b"x" * 9000 + b"\x01\r\nHello\r\n"
                            b"0\r\n\r\n"),
        # 100 trailer fields (the limit), 101, and a trailer line over the
        # 8190 bytes limit
        "chunked-trailers-100": (b"5\r\nHello\r\n0\r\n"
                                 + b"X-T: 1\r\n" * 100 + b"\r\n"),
        "chunked-trailers-101": (b"5\r\nHello\r\n0\r\n"
                                 + b"X-T: 1\r\n" * 101 + b"\r\n"),
        "chunked-trailer-long": (b"5\r\nHello\r\n0\r\nX-T: " + b"x" * 9000
                                 + b"\r\n\r\n"),
    }
    if name in chunked:
        return (b"Content-Type: text/plain\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n" + chunked[name])
    if name in ("chunked-gzip", "chunked-gzipstall"):
        return (b"Content-Type: text/plain\r\n"
                b"Transfer-Encoding: gzip, chunked\r\n\r\n"
                + chunked["chunked"])
    te_lines = {
        "chunked-twice": [b"chunked", b"chunked"],
        "chunked-comma": [b"chunked, chunked"],
        "chunked-lines": [b"gzip", b"chunked"],
        "chunked-trail": [b"chunked,"],
        "chunked-ows": [b"  Chunked \t"],
        "chunked-case": [b"CHUNKED"],
    }
    if name in te_lines:
        return (b"Content-Type: text/plain\r\n"
                + b"".join(b"Transfer-Encoding: " + v + b"\r\n"
                           for v in te_lines[name])
                + b"\r\n" + chunked["chunked"])
    if name in ("chunked-broken", "chunked-reset"):
        # the backend fails after the first chunk (see the fakers)
        return (b"Content-Type: text/plain\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n5\r\nHello\r\n")
    if name == "notmod":
        return (b"Status: 304 Not Modified\r\n"
                b"Content-Length: 10\r\n\r\n")
    if name == "notmodinv":
        return (b"Status: 304 Not Modified\r\n"
                b"Content-Length: 5x\r\n\r\n")
    if name == "notmodte":
        return (b"Status: 304 Not Modified\r\n"
                b"Transfer-Encoding: gzip, chunked\r\n\r\n")
    if name == "nocontte":
        return (b"Status: 204 No Content\r\n"
                b"Transfer-Encoding: gzip, chunked\r\n\r\n")
    if name == "nocontinv":
        return (b"Status: 204 No Content\r\n"
                b"Content-Length: 5x\r\n\r\n")
    if name == "errinvalid":
        # an error response (see _CgilikeOverrideBase)
        return (b"Status: 404 Not Found\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: 5x\r\n\r\nHello")
    if name == "noanswer":
        # the backend closes the connection without answering (see
        # _AjpCountingFaker)
        return b""
    return (b"Status: 404 Not Found\r\n"
            b"Content-Type: text/plain\r\n\r\nunknown")


class _ScgiFaker(TCPFaker):

    def _make_response(self, data):
        m = re.search(rb"REQUEST_URI\x00([^\x00]*)\x00", data)
        return _script_output(m.group(1).decode() if m else "")


class _FcgiFaker(FCGIFaker):

    def _stdout(self, params):
        return _script_output(params.get("REQUEST_URI", ""))


def _uwsgi_uri(data):
    """The REQUEST_URI of a uwsgi request packet."""
    pos = 4
    while pos + 2 <= len(data):
        klen = int.from_bytes(data[pos:pos + 2], "little")
        key = data[pos + 2:pos + 2 + klen]
        pos += 2 + klen
        vlen = int.from_bytes(data[pos:pos + 2], "little")
        val = data[pos + 2:pos + 2 + vlen]
        pos += 2 + vlen
        if key == b"REQUEST_URI":
            return val.decode()
    return ""


class _UwsgiFaker(TCPFaker):

    def _make_response(self, data):
        out = _script_output(_uwsgi_uri(data))
        if out.startswith(b"Status: "):
            line, out = out.split(b"\r\n", 1)
            return b"HTTP/1.1 " + line[len(b"Status: "):] + b"\r\n" + out
        return b"HTTP/1.1 200 OK\r\n" + out

    def _handle_connection(self, c, read_buffer):
        data = c.recv(read_buffer)
        if not _uwsgi_uri(data).endswith("reset"):
            c.sendall(self._make_response(data))
            c.shutdown(socket.SHUT_WR)
            return
        # a read error (connection reset) after the start of the body
        c.sendall(self._make_response(data))
        time.sleep(0.5)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                     struct.pack("ii", 1, 0))


def _ajp_string(b):
    return len(b).to_bytes(2, "big") + b + b"\x00"


def _ajp_packet(body):
    return b"AB" + len(body).to_bytes(2, "big") + body


def _ajp_uri(payload):
    """The request URI of an AJP forward request (payload, without the
    packet header): prefix 2, method, protocol, uri..."""
    pos = 2
    plen = int.from_bytes(payload[pos:pos + 2], "big")
    pos += 2 + plen + 1
    ulen = int.from_bytes(payload[pos:pos + 2], "big")
    return payload[pos + 2:pos + 2 + ulen].decode()


def _ajp_response(uri, reuse):
    head, body = _script_output(uri).split(b"\r\n\r\n", 1)
    status, reason, headers = 200, b"OK", []
    for line in head.split(b"\r\n"):
        name, value = line.split(b": ", 1)
        if name == b"Status":
            code, reason = value.split(b" ", 1)
            status = int(code)
        else:
            headers.append((name, value))
    out = _ajp_packet(b"\x04" + status.to_bytes(2, "big")
                      + _ajp_string(reason)
                      + len(headers).to_bytes(2, "big")
                      + b"".join(_ajp_string(n) + _ajp_string(v)
                                 for n, v in headers))
    # body chunks that fit the 8K packets
    for pos in range(0, len(body), 8000):
        part = body[pos:pos + 8000]
        out += _ajp_packet(b"\x03" + len(part).to_bytes(2, "big")
                           + part + b"\x00")
    if uri.endswith("broken"):
        # no end of response, the backend closes the connection
        return out
    # end of response, with whether the connection can be reused
    return out + _ajp_packet(b"\x05" + (b"\x01" if reuse else b"\x00"))


class _AjpFaker(TCPFaker):

    def _make_response(self, data):
        return _ajp_response(_ajp_uri(data[4:]), reuse=False)


class _KeepAliveFaker(TCPFaker):
    """Serve the requests of a connection until httpd closes it, recording
    for each request URI whether httpd closed the connection right after
    its response."""

    def __init__(self, host, port):
        super().__init__(host, port)
        self.closed_after = {}

    def _process(self):
        while not self._done:
            try:
                c, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        c.settimeout(0.2)
        buf, last = b"", None
        try:
            while not self._done:
                try:
                    data = c.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    data = b""
                if not data:
                    if last:
                        self.closed_after[last] = True
                    return
                buf += data
                while True:
                    uri, response, buf = self._next_request(buf)
                    if uri is None:
                        break
                    last = uri
                    self.closed_after[uri] = False
                    if uri.endswith("stall"):
                        # the head, then the rest after a while (if the
                        # connection is still open)
                        head, rest = response
                        c.sendall(head)
                        time.sleep(2)
                        try:
                            c.sendall(rest)
                        except OSError:
                            self.closed_after[uri] = True
                            return
                    else:
                        c.sendall(b"".join(response))
        finally:
            c.close()

    def _next_request(self, buf):
        """(uri, (head, rest of the response), rest of buf) for the first
        complete request in buf, or (None, None, buf)."""
        raise NotImplementedError


class _FcgiKeepAliveFaker(_KeepAliveFaker):

    def _next_request(self, buf):
        params, pos = b"", 0
        while len(buf) >= pos + 8:
            _, rtype, rid, clen, plen = struct.unpack_from("!BBHHBx", buf, pos)
            if len(buf) < pos + 8 + clen + plen:
                break
            content = buf[pos + 8:pos + 8 + clen]
            pos += 8 + clen + plen
            if rtype == FCGI_PARAMS:
                params += content
            elif rtype == FCGI_STDIN and clen == 0:
                uri = _parse_params(params).get("REQUEST_URI", "")
                head, body = _script_output(uri).split(b"\r\n\r\n", 1)
                return (uri,
                        (_record(FCGI_STDOUT, rid, head + b"\r\n\r\n"),
                         (_record(FCGI_STDOUT, rid, body) if body else b"")
                         + _record(FCGI_STDOUT, rid, b"")
                         + _record(FCGI_END_REQUEST, rid,
                                   struct.pack("!IBxxx", 0, 0))),
                        buf[pos:])
        return None, None, buf


class _AjpKeepAliveFaker(_KeepAliveFaker):

    def _next_request(self, buf):
        while len(buf) >= 4:
            plen = int.from_bytes(buf[2:4], "big")
            if len(buf) < 4 + plen:
                break
            payload, buf = buf[4:4 + plen], buf[4 + plen:]
            if payload[:1] == b"\x02":  # forward request
                uri = _ajp_uri(payload)
                out = _ajp_response(uri, reuse=True)
                # the head is the first packet
                hlen = 4 + int.from_bytes(out[2:4], "big")
                return uri, (out[:hlen], out[hlen:]), buf
        return None, None, buf


class _FcgiAuthnFaker(TCPFaker):
    """A FastCGI authorizer granting access, with differing Content-Length
    lines (and no body) in its response. The authorizer role sends no
    FCGI_STDIN: answer at the end of the FCGI_PARAMS."""

    def _handle_connection(self, c, read_buffer):
        buf = b""
        while True:
            while len(buf) >= 8:
                _, rtype, rid, clen, plen = struct.unpack_from("!BBHHBx",
                                                               buf, 0)
                if len(buf) < 8 + clen + plen:
                    break
                buf = buf[8 + clen + plen:]
                if rtype == FCGI_PARAMS and clen == 0:
                    out = (b"Status: 200 OK\r\n"
                           b"Content-Length: 1\r\n"
                           b"Content-Length: 2\r\n\r\n")
                    c.sendall(_record(FCGI_STDOUT, rid, out)
                              + _record(FCGI_STDOUT, rid, b"")
                              + _record(FCGI_END_REQUEST, rid,
                                        struct.pack("!IBxxx", 0, 0)))
                    c.shutdown(socket.SHUT_WR)
                    return
            data = c.recv(read_buffer)
            if not data:
                return
            buf += data


class _Client:
    """A minimal HTTP/1.1 client keeping its connection alive, to see what
    a response leaves on it for the next one."""

    def __init__(self, port, host):
        self.host = host
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = b""
        self.closed = False

    def close(self):
        self.sock.close()

    def _fill(self):
        try:
            data = self.sock.recv(65536)
        except (ConnectionResetError, socket.timeout):
            data = b""
        if not data:
            self.closed = True
        self.buf += data
        return bool(data)

    def request(self, path, method="GET", headers=None):
        extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
        self.sock.sendall(f"{method} {path} HTTP/1.1\r\n"
                          f"Host: {self.host}\r\n{extra}\r\n".encode())
        while b"\r\n\r\n" not in self.buf:
            if not self._fill():
                return None
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        self.head = head        # the raw response header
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
            body = b""
            while True:
                while b"\r\n" not in self.buf:
                    if not self._fill():
                        return status, headers, body
                size, self.buf = self.buf.split(b"\r\n", 1)
                size = int(size, 16)
                while len(self.buf) < size + 2:
                    if not self._fill():
                        return status, headers, body + self.buf
                body += self.buf[:size]
                self.buf = self.buf[size + 2:]
                if size == 0:
                    break
        else:
            while self._fill():
                pass
            body, self.buf = self.buf, b""
        return status, headers, body


class _CgilikeClBase:

    SCHEME = None
    MODULE = None
    FAKER = None
    # whether the module checks the request's conditions against the
    # backend's response headers
    CONDITIONAL = False
    # the name of a request whose backend fails after the start of the body
    # (reported by the module with an error bucket)
    BROKEN = None
    # a number of Content-Length lines the protocol can carry, well over 3
    MANY = 5000

    @pytest.fixture(autouse=True, scope="class")
    def _class_scope(self, env):
        env.require(env.has_shared_module(self.MODULE),
                    f"mod_{self.MODULE} not available",
                    dep=f"mod_{self.MODULE}",
                    detected=f"no mod_{self.MODULE}.so in {env.libexec_dir}")
        faker = self.FAKER("127.0.0.1", env.http_port2)
        faker.start()
        authn_faker = None
        conf = HttpdConf(env)
        if env.has_shared_module("authnz_fcgi"):
            # a FastCGI authorizer protecting /authn/
            authn_faker = _FcgiAuthnFaker("127.0.0.1", env.ws_port)
            authn_faker.start()
            conf.add("AuthnzFcgiDefineProvider authn cgilike-authn "
                     f"fcgi://127.0.0.1:{env.ws_port}/")
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        if authn_faker:
            conf.add([
                "<Location /authn/>",
                "  AuthType Basic",
                "  AuthName cgilike",
                "  AuthBasicProvider cgilike-authn",
                "  Require valid-user",
                "</Location>",
            ])
        if env.has_shared_module("include"):
            # pages including the backend's responses (subrequests)
            docs = os.path.join(env.gen_dir, f"cgilike-ssi-{self.MODULE}")
            os.makedirs(docs, exist_ok=True)
            for name in ("exact", "short", "long", "invalid", "dupdiff",
                         "chunked", "chunked-short", "chunked-gzip"):
                # chunked bodies where they would be decoded
                mode = "te" if name.startswith("chunked") else "enforce"
                with open(os.path.join(docs, f"{name}.shtml"), "w") as fd:
                    fd.write(f'before <!--#include virtual="/{mode}/{name}"'
                             f' --> after')
            conf.add([
                f"Alias /ssi/ {docs}/",
                f"<Directory {docs}>",
                "  Require all granted",
                "  Options +Includes",
                "  AddOutputFilter INCLUDES .shtml",
                "</Directory>",
                "ProxyPass /ssi/ !",
            ])
        conf.add([
            # ap_trust_cgilike_cl is obsolete, without effect
            "<Location /enforce/>",
            "  SetEnv ap_trust_cgilike_cl enforce",
            "</Location>",
            "<Location /drop/>",
            "  SetEnv ap_cgilike_drop_cl 1",
            "</Location>",
            "<Location /te/>",
            # mod_proxy_ajp restores the status of an error document (below)
            "  ProxyErrorOverride On",
            "</Location>",
            "<Location /dropte/>",
            "  SetEnv ap_cgilike_drop_te 1",
            "</Location>",
            # a 404 whose error document is reverse proxied (undecodable)
            "<Location /errdoc/>",
            "  ErrorDocument 404 /te/chunked-gzip",
            "</Location>",
            "ProxyPass /errdoc/ !",
            "<Location /trust/>",
            "  SetEnv ap_trust_cgilike_cl 1",
            "</Location>",
            "<Location /trustdrop/>",
            "  SetEnv ap_trust_cgilike_cl drop",
            "</Location>",
            "<Location /stricthead/>",
            "  SetEnv ap_cgilike_strict_head 1",
            "</Location>",
            f"ProxyPass / {self.SCHEME}://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker.stop()
        if authn_faker:
            authn_faker.stop()

    def client(self, env, host="test1"):
        return _Client(env.http_port, f"{host}.{env.http_tld}")

    def assert_next_ok(self, cl):
        # the connection still works and is in sync
        assert not cl.closed
        status, _, body = cl.request("/default/exact")
        assert status == 200
        assert body == b"Hello"

    # by default: a matching Content-Length is kept, as is the
    # connection
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_exact(self, env, mode):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/exact")
        assert status == 200
        assert headers["content-length"] == ["5"]
        assert body == b"Hello"
        self.assert_next_ok(cl)
        cl.close()

    # by default: what exceeds the Content-Length is not sent
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_long(self, env, mode):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/long")
        assert status == 200
        assert headers["content-length"] == ["3"]
        assert body == b"Hel"
        self.assert_next_ok(cl)
        cl.close()
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])

    # by default: a body shorter than the Content-Length fails the
    # response, with a 502 if none of it was sent yet, else by ending the
    # connection
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_short(self, env, mode):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/short")
        if status == 502:
            self.assert_next_ok(cl)
        else:
            assert status == 200
            assert headers["content-length"] == ["10"]
            assert body == b"Hello"
            assert cl.closed
        cl.close()
        env.httpd_error_log.ignore_recent(
            matches=[_SHORT])

    # by default: an invalid Content-Length, or a repeated one (differing or
    # identical values), fails the response with a 502, logging the first two
    # values
    @pytest.mark.parametrize("name, values", [
        ("invalid", "5x"), ("dupdiff", "10, 5"), ("dupdiff3", "5, 10"),
        ("dupsame", "3, 3"), ("many2", "5, 5"), ("many3", "5, 5"),
        ("many4", "5, 5"), ("manydiff", "5, 6"),
    ])
    @pytest.mark.parametrize("mode", ["default", "enforce", "trust"])
    def test_enforce_invalid(self, env, mode, name, values):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/{name}")
        assert status == 502
        self.assert_next_ok(cl)
        cl.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*AH10735: invalid or repeated "
            r"Content-Length in the response \(" + re.escape(values) + r"\)"),
            pos, timeout=2)
        env.httpd_error_log.ignore_recent(
            matches=[_INVALID])

    # not too slow with many lines, either: the walk stops at the second
    @pytest.mark.parametrize("mode", ["default", "enforce", "trust"])
    def test_many_fast(self, env, mode):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        start = time.time()
        status, headers, body = cl.request(f"/{mode}/many{self.MANY}")
        elapsed = time.time() - start
        assert elapsed < 1
        assert status == 502
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*AH10735: invalid or repeated "
            r"Content-Length in the response \(5, 5\)"), pos, timeout=2)
        env.httpd_error_log.ignore_recent(matches=[_INVALID])
        self.assert_next_ok(cl)
        cl.close()

    # by default: a Content-Length with leading zeros is sent as its
    # canonical number
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_canonical(self, env, mode):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/lead0")
        assert status == 200
        assert [ln for ln in cl.head.split(b"\r\n")
                if ln.lower().startswith(b"content-length:")] \
            == [b"Content-Length: 5"]
        assert body == b"Hello"
        self.assert_next_ok(cl)
        cl.close()

    # by default: whitespace after the Content-Length value is not
    # part of it, nor sent
    @pytest.mark.parametrize("name", ["ows", "owstab"])
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_ows(self, env, mode, name):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/{name}")
        assert status == 200
        assert headers["content-length"] == ["5"]
        # as sent on the wire (the client strips its values)
        assert [ln for ln in cl.head.split(b"\r\n")
                if ln.lower().startswith(b"content-length:")] \
            == [b"Content-Length: 5"]
        assert body == b"Hello"
        self.assert_next_ok(cl)
        cl.close()

    # an invalid Content-Length does not fail (nor is logged for) a response
    # whose status has no body (a 304 or a 204)
    @pytest.mark.parametrize("name, code", [
        ("notmodinv", 304), ("nocontinv", 204),
    ])
    @pytest.mark.parametrize("mode", ["default", "enforce", "trust"])
    def test_enforce_invalid_unused(self, env, mode, name, code):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/{name}")
        assert status == code
        assert "content-length" not in headers
        self.assert_next_ok(cl)
        cl.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    def log_since(self, env, pos):
        with open(env.httpd_error_log.path) as fd:
            fd.seek(pos)
            return fd.read()

    # a page including a backend's response (a subrequest) is served whole,
    # whatever the included response's Content-Length (which is removed)
    @pytest.mark.parametrize("name, sent", [
        ("exact", b"Hello"), ("short", b"Hello"), ("long", b"Hel" + _TAIL),
        ("invalid", b"Hello"), ("dupdiff", b"Hello"),
    ])
    def test_subrequest(self, env, name, sent):
        env.require(env.has_shared_module("include"), "mod_include not available",
                    dep="mod_include",
                    detected=f"no mod_include.so in {env.libexec_dir}")
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/ssi/{name}.shtml")
        assert status == 200
        assert body == b"before " + sent + b" after"
        self.assert_next_ok(cl)
        cl.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # the differing Content-Length lines of a FastCGI authorizer's response
    # (which is not sent) don't apply to the response it authorized
    def test_enforce_authn_fcgi(self, env):
        env.require(env.has_shared_module("authnz_fcgi"),
                    "mod_authnz_fcgi not available", dep="mod_authnz_fcgi",
                    detected=f"no mod_authnz_fcgi.so in {env.libexec_dir}")
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        auth = base64.b64encode(b"user:password").decode()
        status, headers, body = cl.request(
            "/authn/exact", headers={"Authorization": f"Basic {auth}"})
        assert status == 200
        assert headers["content-length"] == ["5"]
        assert body == b"Hello"
        self.assert_next_ok(cl)
        cl.close()
        assert not re.search(_INVALID, self.log_since(env, pos))

    # by default: a chunked body is not decoded in a subrequest
    # (included as is, valid or not), so the page is served whole
    @pytest.mark.parametrize("name, sent", [
        ("chunked", b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n"),
        ("chunked-short", b"5\r\nHello\r\n6\r\n Wor"),
        ("chunked-gzip", b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n"),
    ])
    def test_te_subrequest(self, env, name, sent):
        env.require(env.has_shared_module("include"), "mod_include not available",
                    dep="mod_include",
                    detected=f"no mod_include.so in {env.libexec_dir}")
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/ssi/{name}.shtml")
        assert status == 200
        assert body == b"before " + sent + b" after"
        self.assert_next_ok(cl)
        cl.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # by default: a backend failure that the module reports (with an
    # error bucket) after the first chunk is not reported again as a
    # truncated body
    def test_te_broken(self, env):
        if not self.BROKEN:
            pytest.skip("no backend failure reported after the body started")
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/te/chunked-{self.BROKEN}")
        assert status == 200
        assert body == b"Hello"
        assert cl.closed
        cl.close()
        time.sleep(0.5)
        assert not re.search(_TE_INVALID[0], self.log_since(env, pos))
        env.httpd_error_log.ignore_recent(
            lognos=["AH00893", "AH01030", "AH00992"])

    # a backend failure that the module reports (with an error bucket) after
    # the start of the body is not reported again as a short body
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_broken(self, env, mode):
        if not self.BROKEN:
            pytest.skip("no backend failure reported after the body started")
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/{self.BROKEN}")
        assert status == 200
        assert headers["content-length"] == ["10"]
        assert body == b"Hello"
        assert cl.closed
        cl.close()
        time.sleep(0.5)
        assert not re.search(_SHORT, self.log_since(env, pos))
        env.httpd_error_log.ignore_recent(
            lognos=["AH00893", "AH01030", "AH00992"])

    # by default: a body sent with a Content-Length of 0 is not sent
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_zero(self, env, mode):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/zero")
        assert status == 200
        assert headers["content-length"] == ["0"]
        assert body == b""
        self.assert_next_ok(cl)
        cl.close()
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])

    # by default: HEAD gets the length GET would send, without a
    # body or with any (a short or overlong one is only logged)
    @pytest.mark.parametrize("name, length", [
        ("nobody", "5"), ("exact", "5"), ("long", "3"), ("short", "10"),
    ])
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_head(self, env, mode, name, length):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/{name}", method="HEAD")
        assert status == 200
        assert headers["content-length"] == [length]
        self.assert_next_ok(cl)
        cl.close()
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS, _SHORT])

    # by default: a conditional request failing on the backend's
    # headers gets a 412, whatever the backend's Content-Length
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_412(self, env, mode):
        if not self.CONDITIONAL:
            pytest.skip("no conditional check of the backend's response")
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/etag",
                                           headers={"If-Match": '"other"'})
        assert status == 412
        self.assert_next_ok(cl)
        cl.close()
        # mod_proxy_scgi logs any error status of the backend's response
        env.httpd_error_log.ignore_recent(lognos=["AH00860"])

    # by default: a 304 has no body to check
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_enforce_304(self, env, mode):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/notmod")
        assert status == 304
        self.assert_next_ok(cl)
        cl.close()

    # whether ap_cgilike_drop_cl is set or not, a Content-Length along with
    # a Transfer-Encoding is removed; a body that is not chunked (despite
    # "Transfer-Encoding: chunked") fails the response, unless
    # ap_cgilike_drop_te is set: then it is passed as is
    @pytest.mark.parametrize("mode", ["default", "enforce", "drop", "trust",
                                      "dropte"])
    def test_te(self, env, mode):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/te")
        if mode == "dropte":
            assert status == 200
            assert body == b"Hello"
            assert headers.get("content-length", ["5"]) == ["5"]
            self.assert_next_ok(cl)
        elif status == 502:
            # (nothing was sent yet, as expected here)
            self.assert_next_ok(cl)
        else:
            assert status == 200
            assert cl.closed
        cl.close()
        env.httpd_error_log.ignore_recent(matches=_TE_INVALID)

    # drop: invalid, differing or identical repeated Content-Length values
    # are removed, the body is sent as is
    @pytest.mark.parametrize("name, sent", [
        ("invalid", b"Hello"), ("dupdiff", b"Hello"), ("dupdiff3", b"Hello"),
        ("dupsame", b"Hel" + _TAIL), ("zero", b"Hello"),
    ])
    def test_drop_invalid(self, env, name, sent):
        cl = self.client(env)
        status, headers, body = cl.request(f"/drop/{name}")
        assert status == 200
        assert body == sent
        assert headers.get("content-length",
                           [str(len(body))]) == [str(len(body))]
        self.assert_next_ok(cl)
        cl.close()

    # by default: a chunked body is decoded
    @pytest.mark.parametrize("name, expected", [
        ("chunked", b"Hello World"), ("chunked-trailer", b"Hello"),
        ("chunked-ows", b"Hello World"), ("chunked-case", b"Hello World"),
        ("chunked-trailer-ows", b"Hello"),
        ("chunked-trailers-100", b"Hello"),
    ])
    def test_te_decode(self, env, name, expected):
        cl = self.client(env)
        status, headers, body = cl.request(f"/default/{name}")
        assert status == 200
        assert body == expected
        self.assert_next_ok(cl)
        cl.close()

    # by default: data after the last chunk is not sent
    def test_te_decode_excess(self, env):
        cl = self.client(env)
        status, headers, body = cl.request("/te/chunked-excess")
        assert status == 200
        assert body == b"Hello"
        self.assert_next_ok(cl)
        cl.close()
        env.httpd_error_log.ignore_recent(matches=[_TE_EXCESS])

    # by default: a chunked body that is invalid after a valid start, or
    # truncated, fails the response
    @pytest.mark.parametrize("name", ["chunked-short", "chunked-bad"])
    def test_te_decode_invalid(self, env, name):
        cl = self.client(env)
        status, headers, body = cl.request(f"/te/{name}")
        if status == 502:
            self.assert_next_ok(cl)
        else:
            assert status == 200
            assert cl.closed
        cl.close()
        env.httpd_error_log.ignore_recent(matches=_TE_INVALID)

    # by default: a trailer line is checked like a chunk line (ended by a
    # CRLF, with no control character but HTAB), an invalid one fails the
    # response (or a chunk line over the 8190 bytes limit of a line, refused at
    # the limit rather than at a control character after it, a trailer line
    # over it, or more than 100 trailer fields)
    @pytest.mark.parametrize("name, pattern", [
        ("chunked-trailer-lf", _TE_INVALID[1]),
        ("chunked-trailer-cr", _TE_INVALID[1]),
        ("chunked-trailer-ctl", _TE_INVALID[1]),
        ("chunked-longext", r".*No space left on device.*invalid chunked "
                            r"response body.*"),
        ("chunked-trailers-101", r".*No space left on device.*invalid chunked "
                                 r"response body.*"),
        ("chunked-trailer-long", r".*No space left on device.*invalid chunked "
                                 r"response body.*"),
    ])
    def test_te_decode_invalid_line(self, env, name, pattern):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/te/{name}")
        if status == 502:
            self.assert_next_ok(cl)
        else:
            assert status == 200
            assert cl.closed
        cl.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\]" + pattern), pos, timeout=2)
        env.httpd_error_log.ignore_recent(matches=_TE_INVALID)

    # by default: a repeated Transfer-Encoding, or one with other codings
    # than a single "chunked", fails the response (logged with the first two
    # values)
    @pytest.mark.parametrize("name, values", [
        ("chunked-twice", "chunked, chunked"),
        ("chunked-comma", "chunked, chunked"),
        ("chunked-lines", "gzip, chunked"),
        ("chunked-trail", "chunked,"),
    ])
    def test_te_refused(self, env, name, values):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/default/{name}")
        assert status == 502
        self.assert_next_ok(cl)
        cl.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*cannot decode the response's "
            r"Transfer-Encoding: " + re.escape(values) + r"$"),
            pos, timeout=2)
        env.httpd_error_log.ignore_recent(matches=[_TE_UNDECODABLE])

    # by default: a Transfer-Encoding that can't be decoded (not
    # "chunked" alone) fails the response, for HEAD too
    @pytest.mark.parametrize("method", ["GET", "HEAD"])
    def test_te_undecodable(self, env, method):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request("/te/chunked-gzip", method=method)
        assert status == 502
        self.assert_next_ok(cl)
        cl.close()
        assert env.httpd_error_log.wait_for(re.compile(_TE_UNDECODABLE),
                                            pos, timeout=2)
        env.httpd_error_log.ignore_recent(matches=[_TE_UNDECODABLE])

    # by default: a Transfer-Encoding that can't be decoded does not
    # fail (nor is logged for) a response whose status has no body (a 304 or
    # a 204)
    @pytest.mark.parametrize("name, code", [
        ("notmodte", 304), ("nocontte", 204),
    ])
    def test_te_undecodable_unused(self, env, name, code):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/te/{name}")
        assert status == code
        assert "transfer-encoding" not in headers
        self.assert_next_ok(cl)
        cl.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # ap_cgilike_drop_te: not decoded, the Transfer-Encoding is removed and
    # the chunk framing passed as is in the body, whatever the coding
    @pytest.mark.parametrize("name", ["chunked", "chunked-gzip"])
    def test_te_not_decoded(self, env, name):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/dropte/{name}")
        assert status == 200
        assert body == b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n"
        self.assert_next_ok(cl)
        cl.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # drop: the Content-Length is the length of the body sent
    def test_drop_long(self, env):
        cl = self.client(env)
        status, headers, body = cl.request("/drop/long")
        assert status == 200
        assert body == b"Hel" + _TAIL
        assert headers.get("content-length",
                           [str(len(body))]) == [str(len(body))]
        self.assert_next_ok(cl)
        cl.close()

    # ap_cgilike_strict_head: nothing is sent for HEAD until the body is
    # known: none or one of the Content-Length gets the response, a short or
    # overlong one a 502 (logged), and without the variable they are only
    # logged
    @pytest.mark.parametrize("name, length, failed", [
        ("nobody", "5", False), ("exact", "5", False), ("long", "3", True),
        ("short", "10", True),
    ])
    @pytest.mark.parametrize("mode", ["default", "stricthead"])
    def test_strict_head(self, env, mode, name, length, failed):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/{name}", method="HEAD")
        if mode == "stricthead" and failed:
            assert status == 502
            assert env.httpd_error_log.wait_for(re.compile(
                r".*\[[^:\]]+:error\]" + _STRICT_HEAD), pos, timeout=2)
        else:
            assert status == 200
            assert headers["content-length"] == [length]
        self.assert_next_ok(cl)
        cl.close()
        if not failed:
            assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))
        env.httpd_error_log.ignore_recent(
            matches=[_STRICT_HEAD, _EXCESS, _SHORT])

    # ap_cgilike_strict_head: the same for a chunked body (decoded), whose
    # truncation, invalidity or data after its end get a 502
    @pytest.mark.parametrize("name, failed", [
        ("chunked-nobody", False), ("chunked", False),
        ("chunked-short", True), ("chunked-bad", True),
        ("chunked-excess", True),
    ])
    @pytest.mark.parametrize("mode", ["default", "stricthead"])
    def test_strict_head_chunked(self, env, mode, name, failed):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/{name}", method="HEAD")
        if mode == "stricthead" and failed:
            assert status == 502
            assert env.httpd_error_log.wait_for(re.compile(
                r".*\[[^:\]]+:error\].*(chunked response body is truncated"
                r"|invalid chunked response body"
                r"|data after the chunked response body)"), pos, timeout=2)
        else:
            assert status == 200
        self.assert_next_ok(cl)
        cl.close()
        if not failed:
            assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))
        env.httpd_error_log.ignore_recent(matches=_TE_INVALID + [_TE_EXCESS])

    # the obsolete ap_trust_cgilike_cl has no effect, whatever its value:
    # the Content-Length is enforced
    @pytest.mark.parametrize("mode", ["trust", "trustdrop"])
    def test_trust_obsolete(self, env, mode):
        cl = self.client(env)
        status, headers, body = cl.request(f"/{mode}/long")
        assert status == 200
        assert headers["content-length"] == ["3"]
        assert body == b"Hel"
        self.assert_next_ok(cl)
        cl.close()
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])


class TestScgiCgilikeCl(_CgilikeClBase):
    SCHEME = "scgi"
    MODULE = "proxy_scgi"
    FAKER = _ScgiFaker
    CONDITIONAL = True


class TestFcgiCgilikeCl(_CgilikeClBase):
    SCHEME = "fcgi"
    MODULE = "proxy_fcgi"
    FAKER = _FcgiFaker
    CONDITIONAL = True
    MANY = 2000     # fits a FastCGI record

    # the 502 for a repeated Content-Length is passed by mod_proxy_fcgi
    # itself: it carries none of the backend's headers
    def test_fcgi_failure_without_backend_headers(self, env):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request("/default/dupheaders")
        assert status == 502
        for name in ("cache-control", "set-cookie", "etag"):
            assert name not in headers, name
        self.assert_next_ok(cl)
        cl.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*AH10735: invalid or repeated "
            r"Content-Length in the response \(5, 5\)"), pos, timeout=2)
        env.httpd_error_log.ignore_recent(
            matches=[_INVALID])


class TestAjpCgilikeCl(_CgilikeClBase):
    SCHEME = "ajp"
    MODULE = "proxy_ajp"
    FAKER = _AjpFaker
    BROKEN = "broken"
    MANY = 300      # fits the 8K header packet

    # by default: mod_proxy_ajp restores the status of a reverse
    # proxied error document (404, whatever the backend's 200): an
    # undecodable Transfer-Encoding still fails it rather than letting the
    # chunk framing through
    def test_te_undecodable_errdoc(self, env):
        pos = env.httpd_error_log.current_pos()
        cl = self.client(env)
        status, headers, body = cl.request("/errdoc/missing")
        assert status != 200
        assert b"Hello" not in body
        assert b"\r\n0\r\n" not in body
        cl.close()
        assert env.httpd_error_log.wait_for(re.compile(_TE_UNDECODABLE),
                                            pos, timeout=2)
        env.httpd_error_log.ignore_recent(matches=[_TE_UNDECODABLE])


class TestUwsgiCgilikeCl(_CgilikeClBase):
    SCHEME = "uwsgi"
    MODULE = "proxy_uwsgi"
    FAKER = _UwsgiFaker
    BROKEN = "reset"


class _BackendReuseBase:
    """Whatever the framing of the backend protocol, a connection whose
    response did not match its Content-Length is never reused."""

    SCHEME = None
    MODULE = None
    FAKER = None
    PARAMS = ""

    @pytest.fixture(autouse=True, scope="class")
    def _class_scope(self, env):
        env.require(env.has_shared_module(self.MODULE),
                    f"mod_{self.MODULE} not available",
                    dep=f"mod_{self.MODULE}",
                    detected=f"no mod_{self.MODULE}.so in {env.libexec_dir}")
        faker = self.FAKER("127.0.0.1", env.http_port2)
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            "LogLevel trace1",
            f"ProxyPass / {self.SCHEME}://127.0.0.1:{env.http_port2}/"
            f" {self.PARAMS}",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        type(self).faker = faker
        yield
        faker.stop()

    def closed_after(self, uri, timeout):
        end = time.time() + timeout
        while time.time() < end:
            if self.faker.closed_after.get(uri):
                return True
            time.sleep(0.05)
        return self.faker.closed_after.get(uri)

    # a matching (or validly chunked) response leaves the connection open
    @pytest.mark.parametrize("name, expected", [
        ("exact", b"Hello"), ("chunked", b"Hello World"),
    ])
    def test_reuse_exact(self, env, name, expected):
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, _, body = cl.request(f"/reuse/{name}")
        assert status == 200
        assert body == expected
        cl.close()
        assert self.closed_after(f"/reuse/{name}", 1) is False

    # an overlong or short (or invalid chunked) response closes it
    @pytest.mark.parametrize("name", ["long", "short", "chunked-excess",
                                      "chunked-short", "chunked-bad"])
    def test_reuse_mismatch(self, env, name):
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, _, _ = cl.request(f"/reuse/{name}")
        assert status in (200, 502)
        cl.close()
        assert self.closed_after(f"/reuse/{name}", 3) is True
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS, _SHORT, _TE_EXCESS] + _TE_INVALID)

    # an invalid Content-Length, or a Transfer-Encoding that can't be
    # decoded, fails the response at once with a 502, logged once (no "Error
    # parsing script headers" from mod_proxy_fcgi), without waiting for the
    # body, and closes it
    @pytest.mark.parametrize("name", [
        "invalid", "invalidstall", "chunked-gzip", "chunked-gzipstall",
    ])
    def test_reuse_invalid(self, env, name):
        pattern = (_TE_UNDECODABLE if name.startswith("chunked")
                   else _INVALID_5X)
        pos = env.httpd_error_log.current_pos()
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        start = time.time()
        status, _, _ = cl.request(f"/reuse/{name}")
        elapsed = time.time() - start
        assert status == 502
        # invalidstall's body comes 2 seconds later
        assert elapsed < 1.5
        cl.close()
        assert self.closed_after(f"/reuse/{name}", 3) is True
        assert env.httpd_error_log.wait_for(
            re.compile(r".*\[[^:\]]+:error\]" + pattern), pos, timeout=2)
        log = self.log_since(env, pos)
        assert len(re.findall(_WARN_OR_WORSE, log)) == 1
        assert "AH01070" not in log
        env.httpd_error_log.ignore_recent(matches=[_INVALID, _TE_UNDECODABLE])

    # a body sent with a Content-Length of 0 is not sent, and closes it
    def test_reuse_zero(self, env):
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, headers, body = cl.request("/reuse/zero")
        assert status == 200
        assert headers["content-length"] == ["0"]
        assert body == b""
        cl.close()
        assert self.closed_after("/reuse/zero", 3) is True
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])

    def log_since(self, env, pos):
        with open(env.httpd_error_log.path) as fd:
            fd.seek(pos)
            return fd.read()

    # HEAD with no body, or with exactly the Content-Length, leaves it open,
    # with nothing logged above trace
    @pytest.mark.parametrize("name", ["nobody", "exact"])
    def test_reuse_head(self, env, name):
        uri = f"/reuse-head/{name}"
        pos = env.httpd_error_log.current_pos()
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, headers, _ = cl.request(uri, method="HEAD")
        assert status == 200
        assert headers["content-length"] == ["5"]
        cl.close()
        assert self.closed_after(uri, 1) is False
        if name == "exact":
            assert env.httpd_error_log.wait_for(re.compile(_HEAD_BODY),
                                                pos, timeout=2)
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # HEAD with a partial or overlong body closes it, with a warning
    @pytest.mark.parametrize("name, length, pattern", [
        ("short", "10", _SHORT), ("long", "3", _EXCESS),
    ])
    def test_reuse_head_mismatch(self, env, name, length, pattern):
        uri = f"/reuse-head/{name}"
        pos = env.httpd_error_log.current_pos()
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, headers, _ = cl.request(uri, method="HEAD")
        assert status == 200
        assert headers["content-length"] == [length]
        cl.close()
        assert self.closed_after(uri, 3) is True
        assert env.httpd_error_log.wait_for(
            re.compile(r".*\[[^:\]]+:warn\]" + pattern), pos, timeout=2)
        # the tag of the GET error is not the HEAD warning's
        assert "AH10736" not in self.log_since(env, pos)
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS, _SHORT])

    # HEAD with no chunked body, or a complete one, leaves it open, with
    # nothing logged above trace
    @pytest.mark.parametrize("name", ["chunked-nobody", "chunked",
                                      "chunked-trailer"])
    def test_reuse_head_chunked(self, env, name):
        uri = f"/reuse-head/{name}"
        pos = env.httpd_error_log.current_pos()
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, headers, _ = cl.request(uri, method="HEAD")
        assert status == 200
        assert "transfer-encoding" not in headers
        cl.close()
        assert self.closed_after(uri, 1) is False
        assert env.httpd_error_log.wait_for(re.compile(_TE_DECODING),
                                            pos, timeout=2)
        if name != "chunked-nobody":
            assert env.httpd_error_log.wait_for(re.compile(_TE_HEAD_BODY),
                                                pos, timeout=2)
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # HEAD with a truncated or invalid chunked body, or data after it,
    # closes it, with a warning
    @pytest.mark.parametrize("name, pattern", [
        ("chunked-short", _TE_INVALID[0]), ("chunked-bad", _TE_INVALID[1]),
        ("chunked-excess", _TE_EXCESS),
    ])
    def test_reuse_head_chunked_mismatch(self, env, name, pattern):
        uri = f"/reuse-head/{name}"
        pos = env.httpd_error_log.current_pos()
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, headers, _ = cl.request(uri, method="HEAD")
        assert status == 200
        cl.close()
        assert self.closed_after(uri, 3) is True
        assert env.httpd_error_log.wait_for(
            re.compile(r".*\[[^:\]]+:warn\]" + pattern), pos, timeout=2)
        assert not re.search(r"\[[^:\]]+:error\]", self.log_since(env, pos))
        env.httpd_error_log.ignore_recent(
            matches=[_TE_EXCESS] + _TE_INVALID)


class TestFcgiBackendReuse(_BackendReuseBase):
    SCHEME = "fcgi"
    MODULE = "proxy_fcgi"
    FAKER = _FcgiKeepAliveFaker
    PARAMS = "disablereuse=off"


class TestAjpBackendReuse(_BackendReuseBase):
    SCHEME = "ajp"
    MODULE = "proxy_ajp"
    FAKER = _AjpKeepAliveFaker


class _AjpCountingFaker(TCPFaker):
    """An AJP backend recording the URIs it was asked, closing the connection
    without answering for "noanswer"."""

    def __init__(self, host, port):
        super().__init__(host, port)
        self.uris = []

    def _handle_connection(self, c, read_buffer):
        data = c.recv(read_buffer)
        if len(data) < 4:
            return
        uri = _ajp_uri(data[4:])
        self.uris.append(uri)
        if uri.rsplit("/", 1)[-1] != "noanswer":
            c.sendall(_ajp_response(uri, reuse=False))
        c.shutdown(socket.SHUT_WR)


class TestAjpNoFailover:
    """An invalid Content-Length from a balancer member fails the response
    with a 502, without retrying the request on another member (unlike a
    member that does not answer)."""

    @pytest.fixture(autouse=True, scope="class")
    def _class_scope(self, env):
        env.require(env.has_shared_module("proxy_ajp"),
                    "mod_proxy_ajp not available", dep="mod_proxy_ajp",
                    detected=f"no mod_proxy_ajp.so in {env.libexec_dir}")
        env.require(env.has_shared_module("proxy_balancer"),
                    "mod_proxy_balancer not available",
                    dep="mod_proxy_balancer",
                    detected=f"no mod_proxy_balancer.so in {env.libexec_dir}")
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            "<Proxy balancer://cgilike>",
            f"  BalancerMember ajp://127.0.0.1:{env.http_port2}",
            f"  BalancerMember ajp://127.0.0.1:{env.ws_port}",
            "</Proxy>",
            "ProxyPass / balancer://cgilike/",
        ])
        conf.end_vhost()
        conf.install()
        fakers = [_AjpCountingFaker("127.0.0.1", port)
                  for port in (env.http_port2, env.ws_port)]
        for faker in fakers:
            faker.start()
        if env.apache_restart() != 0:
            for faker in fakers:
                faker.stop()
            pytest.fail("httpd did not start")
        type(self).fakers = fakers
        yield
        for faker in fakers:
            faker.stop()

    def uris(self):
        return [u for faker in self.fakers for u in faker.uris]

    # (in this order: the members are in error after noanswer)
    @pytest.mark.parametrize("name, status, tries", [
        ("invalid", 502, 1), ("noanswer", 503, 2),
    ])
    def test_no_failover(self, env, name, status, tries):
        for faker in self.fakers:
            faker.uris.clear()
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        got, _, _ = cl.request(f"/{name}")
        cl.close()
        assert got == status
        assert self.uris() == [f"/{name}"] * tries
        env.httpd_error_log.ignore_recent(
            matches=[_INVALID],
            lognos=["AH00878", "AH01030", "AH00992"])


class _FcgiCountingFaker(FCGIFaker):
    """A FastCGI backend recording the URIs it was asked. With reset set,
    it sends the headers of a "hdrreset*" request's response (a Content-Length
    of 10, of 5 for "hdrresetsame", or "Transfer-Encoding: chunked" for
    "hdrresette"), then closes the connection before any body. Other
    responses are those of _script_output(), "hdrreset*" ones
    being valid (a Content-Length of 5 and its body) when it is not reset."""

    def __init__(self, host, port, reset=False):
        super().__init__(host, port)
        self.uris = []
        self.reset = reset

    def _stdout(self, params):
        uri = params.get("REQUEST_URI", "")
        self.uris.append(uri)
        name = uri.rsplit("/", 1)[-1]
        if name.startswith("hdrreset"):
            if name == "hdrresette" and self.reset:
                return (b"Content-Type: text/plain\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n")
            cl = b"5" if name == "hdrresetsame" or not self.reset else b"10"
            return (b"Content-Type: text/plain\r\n"
                    b"Content-Length: " + cl + b"\r\n\r\n"
                    + (b"" if self.reset else b"Hello"))
        return _script_output(uri)

    def _respond(self, c, req_id, params):
        uri = params.get("REQUEST_URI", "")
        if not (self.reset and uri.rsplit("/", 1)[-1].startswith("hdrreset")):
            super()._respond(c, req_id, params)
            return
        c.sendall(_record(FCGI_STDOUT, req_id, self._stdout(params)))
        # Like a backend that dies after its headers: a FIN (not a RST,
        # after which Windows may drop the data still unread)
        try:
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        c.close()

    def _process(self):
        while not self._done:
            try:
                c, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle(c)
                try:
                    c.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            finally:
                c.close()


class TestFcgiNoFailover:
    """A Content-Length failure of a balancer member's response fails the
    response (a 502, or a closed connection for a short body once sent),
    without retrying the request on another member; a member that closes
    the connection after its headers is retried on the other one."""

    NAMES = ["invalid", "dupsame", "dupdiff", "short", "hdrreset",
             "hdrresetsame", "hdrresette"]

    @pytest.fixture(autouse=True, scope="class")
    def _class_scope(self, env):
        env.require(env.has_shared_module("proxy_fcgi"),
                    "mod_proxy_fcgi not available", dep="mod_proxy_fcgi",
                    detected=f"no mod_proxy_fcgi.so in {env.libexec_dir}")
        env.require(env.has_shared_module("proxy_balancer"),
                    "mod_proxy_balancer not available",
                    dep="mod_proxy_balancer",
                    detected=f"no mod_proxy_balancer.so in {env.libexec_dir}")
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        for name in self.NAMES:
            # a balancer of its own for each, so that the members' state
            # does not depend on the other requests
            conf.add([
                f"<Proxy balancer://fcgilike-{name}>",
                f"  BalancerMember fcgi://127.0.0.1:{env.http_port2}",
                f"  BalancerMember fcgi://127.0.0.1:{env.ws_port}",
                "</Proxy>",
                f"ProxyPass /{name}/ balancer://fcgilike-{name}/",
            ])
        conf.end_vhost()
        conf.install()
        fakers = [_FcgiCountingFaker("127.0.0.1", env.http_port2, reset=True),
                  _FcgiCountingFaker("127.0.0.1", env.ws_port)]
        for faker in fakers:
            faker.start()
        if env.apache_restart() != 0:
            for faker in fakers:
                faker.stop()
            pytest.fail("httpd did not start")
        type(self).fakers = fakers
        yield
        for faker in fakers:
            faker.stop()

    def request(self, env, name):
        for faker in self.fakers:
            faker.uris.clear()
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        try:
            return cl.request(f"/{name}/{name}") or (None, {}, b"")
        finally:
            cl.close()

    # the first member's failure is the response, the second member is not
    # asked
    @pytest.mark.parametrize("name", ["invalid", "dupsame", "dupdiff"])
    def test_no_failover(self, env, name):
        status, _, _ = self.request(env, name)
        assert status == 502
        assert self.fakers[0].uris == [f"/{name}/{name}"]
        assert self.fakers[1].uris == []
        env.httpd_error_log.ignore_recent(
            matches=[_INVALID],
            lognos=["AH00878", "AH01030", "AH00992"])

    def test_no_failover_short(self, env):
        status, headers, body = self.request(env, "short")
        # a 502 if the body was not sent yet, else the connection is closed
        assert status in (None, 502, 200)
        assert body != b"Hello" or status == 200
        assert self.fakers[0].uris == ["/short/short"]
        assert self.fakers[1].uris == []
        env.httpd_error_log.ignore_recent(
            matches=[_SHORT],
            lognos=["AH00878", "AH01030", "AH00992"])

    # the retry on the second member gets neither the Content-Length (a
    # different or the same one) of the first member's failed attempt; that
    # the CGILIKE_CL filter of the attempt is removed is not seen here (a
    # leftover one removes itself, having no Content-Length to enforce), but
    # that of its chunked decoder is, by test_retry_after_te_reset
    @pytest.mark.parametrize("name", ["hdrreset", "hdrresetsame"])
    def test_retry_after_reset(self, env, name):
        status, headers, body = self.request(env, name)
        env.httpd_error_log.ignore_recent(
            lognos=["AH00878", "AH01030", "AH00992", "AH01067", "AH01075",
                    "AH10735"],
            matches=[_SHORT, _INVALID])
        assert status == 200
        assert headers["content-length"] == ["5"]
        assert body == b"Hello"
        assert self.fakers[0].uris == [f"/{name}/{name}"]
        assert self.fakers[1].uris == [f"/{name}/{name}"]

    # the first member sends "Transfer-Encoding: chunked" then resets, the
    # second answers "Hello" as is: the response is that of the second
    # member alone, the chunked decoder that the first attempt added (which
    # would fail "Hello" as an invalid chunked body) being removed with the
    # attempt's other response state
    def test_retry_after_te_reset(self, env):
        status, headers, body = self.request(env, "hdrresette")
        env.httpd_error_log.ignore_recent(
            lognos=["AH00878", "AH01030", "AH00992", "AH01067", "AH01075",
                    "AH10735"],
            matches=[_SHORT, _INVALID])
        assert status == 200
        assert "transfer-encoding" not in headers
        assert headers["content-length"] == ["5"]
        assert body == b"Hello"
        assert self.fakers[0].uris == ["/hdrresette/hdrresette"]
        assert self.fakers[1].uris == ["/hdrresette/hdrresette"]


_SENDFILE_BODY = b"0123456789abcdef" * 1024


class _AjpReuseFaker(TCPFaker):
    """An AJP backend letting httpd reuse the connection (which it closes
    anyway), as mod_proxy_ajp's ProxyErrorOverride requires."""

    def _make_response(self, data):
        return _ajp_response(_ajp_uri(data[4:]), reuse=True)


class _CgilikeOverrideBase:
    """With ProxyErrorOverride, an error response of the backend is replaced
    by the ErrorDocument: its body is not sent, so its Content-Length is
    not checked (whereas it is without ProxyErrorOverride)."""

    SCHEME = None
    MODULE = None
    FAKER = None

    @pytest.fixture(autouse=True, scope="class")
    def _class_scope(self, env):
        env.require(env.has_shared_module(self.MODULE),
                    f"mod_{self.MODULE} not available",
                    dep=f"mod_{self.MODULE}",
                    detected=f"no mod_{self.MODULE}.so in {env.libexec_dir}")
        faker = self.FAKER("127.0.0.1", env.http_port2)
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            'ErrorDocument 404 "custom not found"',
            "<Location /override/>",
            "  ProxyErrorOverride On",
            "</Location>",
            f"ProxyPass / {self.SCHEME}://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker.stop()

    def log_since(self, env, pos):
        with open(env.httpd_error_log.path) as fd:
            fd.seek(pos)
            return fd.read()

    def test_override_invalid(self, env):
        pos = env.httpd_error_log.current_pos()
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, headers, body = cl.request("/override/errinvalid")
        assert status == 404
        assert body == b"custom not found"
        status, _, body = cl.request("/default/exact")
        assert status == 200
        assert body == b"Hello"
        cl.close()
        assert not re.search(_INVALID, self.log_since(env, pos))

    def test_no_override_invalid(self, env):
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, headers, body = cl.request("/default/errinvalid")
        assert status == 502
        cl.close()
        env.httpd_error_log.ignore_recent(matches=[_INVALID])


class TestFcgiCgilikeOverride(_CgilikeOverrideBase):
    SCHEME = "fcgi"
    MODULE = "proxy_fcgi"
    FAKER = _FcgiFaker


class TestUwsgiCgilikeOverride(_CgilikeOverrideBase):
    SCHEME = "uwsgi"
    MODULE = "proxy_uwsgi"
    FAKER = _UwsgiFaker


class TestAjpCgilikeOverride(_CgilikeOverrideBase):
    SCHEME = "ajp"
    MODULE = "proxy_ajp"
    FAKER = _AjpReuseFaker


class _ScgiSendfileFaker(TCPFaker):
    """An SCGI backend answering /file with an X-Sendfile of path (and a
    Content-Length of 0, for its own empty body)."""

    path = None

    def _make_response(self, data):
        m = re.search(rb"REQUEST_URI\x00([^\x00]*)\x00", data)
        uri = m.group(1).decode() if m else ""
        if uri.rsplit("/", 1)[-1] == "file":
            return (b"Content-Type: text/plain\r\n"
                    b"X-Sendfile: " + self.path.encode() + b"\r\n"
                    b"Content-Length: 0\r\n\r\n")
        return _script_output(uri)


class TestScgiSendfile:
    """The file an SCGI backend has sent with ProxySCGISendfile is sent
    whole, whatever the backend's Content-Length."""

    @pytest.fixture(autouse=True, scope="class")
    def _class_scope(self, env):
        env.require(env.has_shared_module("proxy_scgi"),
                    "mod_proxy_scgi not available",
                    dep="mod_proxy_scgi",
                    detected=f"no mod_proxy_scgi.so in {env.libexec_dir}")
        docs = os.path.join(env.gen_dir, "cgilike-sendfile")
        os.makedirs(docs, exist_ok=True)
        path = os.path.join(docs, "file.txt")
        with open(path, "wb") as fd:
            fd.write(_SENDFILE_BODY)
        faker = _ScgiSendfileFaker("127.0.0.1", env.http_port2)
        faker.path = path
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            f"<Directory {docs}>",
            "  Require all granted",
            "</Directory>",
            "<Location /drop/>",
            "  SetEnv ap_cgilike_drop_cl 1",
            "</Location>",
            "ProxySCGISendfile On",
            f"ProxyPass / scgi://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker.stop()

    # whether ap_cgilike_drop_cl is set or not, the backend's Content-Length
    # does not apply to the file sent by httpd
    @pytest.mark.parametrize("mode", ["default", "drop"])
    def test_sendfile(self, env, mode):
        cl = _Client(env.http_port, f"test1.{env.http_tld}")
        status, headers, body = cl.request(f"/{mode}/file")
        assert status == 200
        assert body == _SENDFILE_BODY
        assert headers.get("content-length", [str(len(body))]) == \
            [str(len(body))]
        status, _, body = cl.request("/default/exact")
        assert status == 200
        assert body == b"Hello"
        cl.close()


# Larger than what the socket buffers between the backend, httpd and the
# client can hold
_BIG_LENGTH = 32 * 1024 * 1024
_BIG_CHUNK = bytes(range(256)) * 256


def _big_body_ok(body):
    return (len(body) == _BIG_LENGTH
            and body == _BIG_CHUNK * (_BIG_LENGTH // len(_BIG_CHUNK)))


class _ScgiBigFaker(TCPFaker):
    """An SCGI backend sending a large body as fast as it can, recording
    when it has sent all of it."""

    done = False

    def _handle_connection(self, c, read_buffer):
        chunked = b"big-chunked" in c.recv(read_buffer)
        type(self).done = False
        if chunked:
            c.sendall(b"Content-Type: application/octet-stream\r\n"
                      b"Transfer-Encoding: chunked\r\n\r\n")
        else:
            c.sendall(b"Content-Type: application/octet-stream\r\n"
                      b"Content-Length: " + str(_BIG_LENGTH).encode()
                      + b"\r\n\r\n")
        for _ in range(_BIG_LENGTH // len(_BIG_CHUNK)):
            if chunked:
                c.sendall(b"%x\r\n" % len(_BIG_CHUNK) + _BIG_CHUNK + b"\r\n")
            else:
                c.sendall(_BIG_CHUNK)
        if chunked:
            c.sendall(b"0\r\n\r\n")
        type(self).done = True
        c.shutdown(socket.SHUT_WR)


class TestScgiStreaming:
    """A large body that the backend sends fast is passed to the client as
    it arrives, rather than buffered whole (the client gets the first bytes
    while the backend is still sending), and matches its Content-Length."""

    @pytest.fixture(autouse=True, scope="class")
    def _class_scope(self, env):
        env.require(env.has_shared_module("proxy_scgi"),
                    "mod_proxy_scgi not available",
                    dep="mod_proxy_scgi",
                    detected=f"no mod_proxy_scgi.so in {env.libexec_dir}")
        faker = _ScgiBigFaker("127.0.0.1", env.http_port2)
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            f"ProxyPass / scgi://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker.stop()

    def test_streaming(self, env):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        sock.settimeout(10)
        sock.connect(("127.0.0.1", env.http_port))
        sock.sendall(f"GET /big HTTP/1.1\r\nHost: test1.{env.http_tld}\r\n"
                     f"Connection: close\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = sock.recv(16384)
            assert data
            buf += data
        # the client got the first bytes before the backend sent them all,
        # and the backend can't while the client doesn't read
        assert not _ScgiBigFaker.done
        time.sleep(1)
        assert not _ScgiBigFaker.done
        head, body = buf.split(b"\r\n\r\n", 1)
        assert head.split(b"\r\n")[0] == b"HTTP/1.1 200 OK"
        assert (b"\r\ncontent-length: " + str(_BIG_LENGTH).encode()
                in head.lower())
        chunks = [body]
        while True:
            data = sock.recv(1024 * 1024)
            if not data:
                break
            chunks.append(data)
        sock.close()
        assert _big_body_ok(b"".join(chunks))
        assert _ScgiBigFaker.done

    # by default: the same with a chunked body, decoded
    def test_streaming_chunked(self, env):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        sock.settimeout(10)
        sock.connect(("127.0.0.1", env.http_port))
        sock.sendall(f"GET /te/big-chunked HTTP/1.0\r\n"
                     f"Host: test1.{env.http_tld}\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = sock.recv(16384)
            assert data
            buf += data
        assert not _ScgiBigFaker.done
        time.sleep(1)
        assert not _ScgiBigFaker.done
        head, body = buf.split(b"\r\n\r\n", 1)
        assert head.split(b"\r\n")[0] == b"HTTP/1.1 200 OK"
        chunks = [body]
        while True:
            data = sock.recv(1024 * 1024)
            if not data:
                break
            chunks.append(data)
        sock.close()
        # HTTP/1.0: the body is not chunked by httpd, it ends with the
        # connection
        assert _big_body_ok(b"".join(chunks))
        assert _ScgiBigFaker.done
