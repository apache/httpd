"""
Tests for mod_proxy_fdpass against a fake external process.

mod_proxy_fdpass connects to a unix domain socket, has the default
"flush" provider send the response headers (disabling keep-alive), and
then passes the connected client socket to the external process as a
file descriptor via SCM_RIGHTS. The external process (FdpassFaker
below) receives the fd and speaks to the client directly, sending the
response body.

The module is unix only (AF_UNIX + SCM_RIGHTS), so the whole class
skips on Windows.
"""

import os
import re
import socket
import struct
import sys
from threading import Thread

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


class FdpassFaker:
    """Fake external process: accepts on a unix domain socket,
    receives the passed client socket via SCM_RIGHTS, and writes a
    body to it directly."""

    BODY = b"The body is written by the external process."

    def __init__(self, path):
        self.path = path
        self._listener = None
        self._done = False
        self.received = []  # one record per accepted connection

    def start(self):
        try:
            os.unlink(self.path)
        except OSError:
            if os.path.exists(self.path):
                raise
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(self.path)
        self._listener.listen(4)
        self._listener.settimeout(0.5)
        self._thread = Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self):
        self._done = True
        self._thread.join(timeout=5)
        self._listener.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass

    def _serve(self):
        while not self._done:
            try:
                conn, _ = self._listener.accept()
            except (socket.timeout, OSError):
                continue
            try:
                self._handle(conn)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle(self, conn):
        # the proxy sends one dummy byte with the client socket as
        # ancillary data
        msg, ancdata, _flags, _addr = conn.recvmsg(1, socket.CMSG_SPACE(4))
        fd = None
        for cmsg_level, cmsg_type, cmsg_data in ancdata:
            if (cmsg_level == socket.SOL_SOCKET and
                    cmsg_type == socket.SCM_RIGHTS):
                fd = struct.unpack("i", cmsg_data[:4])[0]
        self.received.append({"byte": msg, "fd": fd})

        if fd is not None:
            # we own the passed socket now; write the body to the
            # client and hang up
            client = socket.socket(fileno=fd)
            try:
                client.sendall(self.BODY)
                try:
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            except ConnectionError:
                pass
            finally:
                client.close()


class TestProxyFdpass:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_fdpass"),
                    "mod_proxy_fdpass not available",
                    dep="mod_proxy_fdpass",
                    detected=f"no mod_proxy_fdpass.so in {env.libexec_dir}")
        if sys.platform == "win32":
            pytest.skip("mod_proxy_fdpass is unix only")
        # The crash fix this test needs (gh-1265, which also makes the
        # flusher= parameter work) is not on this branch: every
        # request would crash the child. It bumps the module magic
        # number, which is how its absence is detected, so the tests
        # skip (rather than fail) until that change lands.
        r = env.run([os.path.join(env.bin_dir, 'httpd'), "-V"])
        m = re.search(r"^Server's Module Magic Number: (\d+):(\d+)\s*$",
                      r.stdout, re.M)
        assert m, r.stdout
        if int(m.group(1)) == 20211221 and int(m.group(2)) < 38:
            pytest.skip("needs the mod_proxy_fdpass crash fix (gh-1265)")

        # fd:// URLs are interpreted relative to ServerRoot (see
        # proxy_fdpass_canon), so the fake external processes bind
        # their sockets there. Each ProxyPass entry must name the
        # socket exactly: anything after the matched path would be
        # appended to the socket path, so these are exact-path workers.
        # Workers are keyed by their backend URL, so every entry needs
        # its own socket for its flusher= parameter to be its own.
        fakers = [
            FdpassFaker(os.path.join(env.server_dir, name))
            for name in ("proxy_18_fdpass.sock",
                         "proxy_18_flusher.sock",
                         "proxy_18_badflush.sock")
        ]
        for f in fakers:
            f.start()
        faker, flusher_faker, badflush_faker = fakers

        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port, doc_root="htdocs",
                         with_ssl=False)
        conf.add([
            # no external process for this socket name: connect failure
            "ProxyPass /dead fd://proxy_18_nosuch.sock",
            # a flusher= parameter naming a provider that does not
            # exist; the connection is made before the flusher is
            # looked up, so this needs a listening socket too
            "ProxyPass /badflush fd://proxy_18_badflush.sock flusher=nosuch",
            # the default flush provider, named explicitly
            "ProxyPass /flusher fd://proxy_18_flusher.sock flusher=flush",
            "ProxyPass / fd://proxy_18_fdpass.sock",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker, flusher_faker, badflush_faker
        for f in fakers:
            f.stop()

    def test_proxy_18_01_flush_sends_headers_process_sends_body(self, env,
                                                                _class_scope):
        # the default flush provider sends the response headers with
        # keep-alive disabled, and the external process writes the
        # body to the client socket it was passed
        faker = _class_scope[0]
        # the framework's readiness probe after the restart already
        # reached the proxied "/", so count from here
        n = len(faker.received)

        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.response["status"] == 200
        assert r.response["body"] == FdpassFaker.BODY
        hdr = r.response["header"]
        assert hdr["connection"] == "close"
        # the headers are sent before the body exists, so there is no
        # Content-Length on the response
        assert "content-length" not in hdr

        assert len(faker.received) == n + 1
        rec = faker.received[-1]
        # the fd travels with one dummy byte
        assert rec["byte"] == b"\x00"
        assert rec["fd"] is not None

    def test_proxy_18_02_explicit_flusher_param(self, env, _class_scope):
        # naming the default provider explicitly behaves the same
        faker = _class_scope[1]
        n = len(faker.received)

        r = env.curl_get(env.mkurl("http", "test1", "/flusher"))
        assert r.response["status"] == 200
        assert r.response["body"] == FdpassFaker.BODY
        assert len(faker.received) == n + 1
        assert faker.received[-1]["fd"] is not None

    # without the fix's flusher worker lookup, 2.4.x serves this with
    # the default flush provider (200) instead of failing to find
    # 'nosuch' (500)
    @not_backported("gh-1265", "mod_proxy_fdpass flusher= worker parameter")
    def test_proxy_18_03_unknown_flusher(self, env, _class_scope):
        # a flusher= parameter naming no registered provider gives 500;
        # the connection to the external process is made before the
        # provider is looked up, but no socket is passed
        badflush_faker = _class_scope[2]
        r = env.curl_get(env.mkurl("http", "test1", "/badflush"))
        assert r.response["status"] == 500
        # the external process saw the connection, but no fd arrived
        assert len(badflush_faker.received) == 1
        assert badflush_faker.received[0]["fd"] is None
        env.httpd_error_log.ignore_recent(
            lognos=["AH01153"],
            matches=[r".*Unable to find configured flush provider.*"])

    def test_proxy_18_04_connect_failure(self, env, _class_scope):
        # no external process listening on the socket path: 500
        r = env.curl_get(env.mkurl("http", "test1", "/dead"))
        assert r.response["status"] == 500
        env.httpd_error_log.ignore_recent(
            lognos=["AH01152"],
            matches=[r".*Failed to connect to.*"])

    def test_proxy_18_05_every_request_get_its_own_socket(self, env,
                                                          _class_scope):
        # keep-alive is disabled, so two requests mean two client
        # connections passed to the external process, each with its
        # own body
        faker = _class_scope[0]
        n = len(faker.received)

        for _ in range(2):
            r = env.curl_get(env.mkurl("http", "test1", "/"))
            assert r.response["status"] == 200
            assert r.response["body"] == FdpassFaker.BODY

        assert len(faker.received) == n + 2
        assert all(rec["fd"] is not None for rec in faker.received[n:])
