#
# mod-h2 test suite
# frames a client sends after its own GOAWAY, in the same write
#
import re
import socket
import ssl
import struct

import pytest

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestGoawayData:

    PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
    FRAME_DATA = 0x00
    FRAME_HEADERS = 0x01
    FRAME_SETTINGS = 0x04
    FRAME_GOAWAY = 0x07
    FLAG_END_HEADERS = 0x04

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = H2Conf(env, extras={
            'base': [
                "AcceptFilter http none",
                "Timeout 2",
                "KeepAliveTimeout 2",
            ]
        })
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    @staticmethod
    def _frame(ftype, flags, sid, payload=b''):
        return len(payload).to_bytes(3, 'big') + bytes([ftype, flags]) \
            + struct.pack('>I', sid) + payload

    @staticmethod
    def _hblock(headers):
        # HPACK literal header fields without indexing, new name, no huffman
        block = b''
        for name, value in headers:
            n, v = name.encode(), value.encode()
            assert len(n) < 127 and len(v) < 127
            block += b'\x00' + bytes([len(n)]) + n + bytes([len(v)]) + v
        return block

    def _exchange(self, env, field_name):
        """Send, in a single write: a request on stream 1 that stays open,
        a GOAWAY, a request on stream 3 carrying the header field_name and
        a DATA frame on stream 3. Return the frames the server sent as
        (type, flags, stream id, payload) and whether the connection was
        closed by the server without a transport error."""
        authority = f"cgi.{env.http_tld}"
        req = [(':method', 'POST'), (':scheme', 'https'),
               (':path', '/'), (':authority', authority)]
        data = self.PREFACE + self._frame(self.FRAME_SETTINGS, 0, 0) \
            + self._frame(self.FRAME_HEADERS, self.FLAG_END_HEADERS, 1,
                          self._hblock(req)) \
            + self._frame(self.FRAME_GOAWAY, 0, 0, struct.pack('>II', 0, 0)) \
            + self._frame(self.FRAME_HEADERS, self.FLAG_END_HEADERS, 3,
                          self._hblock(req + [(field_name, 'v')])) \
            + self._frame(self.FRAME_DATA, 0, 3, b'abc')
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(['h2'])
        received = b''
        clean = True
        with socket.create_connection(('localhost', int(env.https_port)), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=authority) as sock:
                assert sock.selected_alpn_protocol() == 'h2'
                sock.sendall(data)
                try:
                    while True:
                        chunk = sock.recv(65536)
                        if not chunk:
                            break
                        received += chunk
                except OSError:
                    clean = False
        frames = []
        while len(received) >= 9:
            length = int.from_bytes(received[0:3], 'big')
            frames.append((received[3], received[4],
                           struct.unpack('>I', received[5:9])[0] & 0x7fffffff,
                           received[9:9 + length]))
            received = received[9 + length:]
        return frames, clean

    # A request with a malformed header field name, opened after the client
    # announced GOAWAY, is refused. DATA the client sends for that stream in
    # the same write is discarded cleanly; the connection is shut down in an
    # orderly way and the process serving it keeps running and answers the
    # next request.
    @pytest.mark.parametrize("field_name", ['x-a', 'x a'])
    def test_h2_116_01_data_after_goaway(self, env, field_name):
        pos = env.httpd_error_log.current_pos()
        frames, clean = self._exchange(env, field_name)
        # marker that only appears when the child process died
        died_mark = "exit " + "signal"
        died = env.httpd_error_log.wait_for(
            re.compile(r'.*(assertion\b.*\bfailed|%s)' % died_mark),
            pos, timeout=3)
        assert not died, "server process terminated serving the connection"
        assert clean, "connection ended with a transport error, not an orderly close"
        assert self.FRAME_SETTINGS in [f[0] for f in frames], f"no server reply: {frames}"
        # the child must still be serving
        r = env.curl_get(env.mkurl("https", "cgi", "/alive.json"), 5)
        assert r.response["status"] == 200
