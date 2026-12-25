#
# mod-h2 test suite
# responses that end without an EOS
#
import socket
import ssl
import struct
import time

import pytest

from pyhttpd.backport import not_backported

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestMissingEos:

    PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
    FRAME_DATA = 0x00
    FRAME_HEADERS = 0x01
    FRAME_RST_STREAM = 0x03
    FRAME_SETTINGS = 0x04
    FRAME_WINDOW_UPDATE = 0x08
    FLAG_END_STREAM = 0x01
    FLAG_END_HEADERS = 0x04
    SETTINGS_INITIAL_WINDOW_SIZE = 0x04

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = H2Conf(env)
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    @staticmethod
    def _frame(ftype, flags, sid, payload=b''):
        return len(payload).to_bytes(3, 'big') + bytes([ftype, flags]) \
            + struct.pack('>I', sid) + payload

    @classmethod
    def _get(cls, env, sid, path):
        # HPACK literal header fields without indexing, new name, no huffman
        block = b''
        for name, value in [(':method', 'GET'), (':scheme', 'https'),
                            (':authority', f"cgi.{env.http_tld}"), (':path', path)]:
            n, v = name.encode(), value.encode()
            assert len(n) < 127 and len(v) < 127
            block += b'\x00' + bytes([len(n)]) + n + bytes([len(v)]) + v
        return cls._frame(cls.FRAME_HEADERS, cls.FLAG_END_HEADERS | cls.FLAG_END_STREAM,
                          sid, block)

    @staticmethod
    def _read_frame(sock):
        def read(n):
            data = b''
            while len(data) < n:
                chunk = sock.recv(n - len(data))
                assert chunk, "server closed the connection"
                data += chunk
            return data

        head = read(9)
        return head[3], head[4], struct.unpack('>I', head[5:9])[0] & 0x7fffffff, \
            read(int.from_bytes(head[0:3], 'big'))

    # A handler fails in the middle of its response and leaves neither an EOS
    # nor an error bucket behind. The 8192 bytes it sent before fill the stream
    # window exactly. So the server has nothing left to send, and does not look
    # at the end of the output until the window opens again, long after the
    # handler is done. The client must get a RST_STREAM then and must not be
    # left waiting. The slow request on stream 3 keeps the server working on
    # the connection in the meantime.
    @not_backported("gh-1364", "reset of a stream whose output ends without EOS",
                    backported_in="2.4.73")
    def test_h2_118_01_reset_after_window_update(self, env):
        window = 8192
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(['h2'])
        with socket.create_connection(('localhost', int(env.https_port)), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=f"cgi.{env.http_tld}") as sock:
                assert sock.selected_alpn_protocol() == 'h2'
                sock.sendall(
                    self.PREFACE
                    + self._frame(self.FRAME_SETTINGS, 0, 0, struct.pack(
                        '>HI', self.SETTINGS_INITIAL_WINDOW_SIZE, window))
                    + self._get(env, 3, '/h2test/error?delay=2s')
                    + self._get(env, 5, '/h2test/error?body_error=timeout'
                                        '&error_bucket=0&error_delay=200ms'))
                received = 0
                while received < window:
                    ftype, flags, sid, payload = self._read_frame(sock)
                    if sid == 5:
                        assert ftype != self.FRAME_RST_STREAM, "reset too early"
                        if ftype == self.FRAME_DATA:
                            received += len(payload)
                # give the handler time to finish
                time.sleep(.5)
                sock.sendall(self._frame(self.FRAME_WINDOW_UPDATE, 0, 5,
                                         struct.pack('>I', 65535)))
                while True:
                    try:
                        ftype, flags, sid, payload = self._read_frame(sock)
                    except socket.timeout:
                        pytest.fail(f"no RST_STREAM after {received} bytes of DATA")
                    if sid == 5:
                        assert ftype == self.FRAME_RST_STREAM, \
                            f"unexpected frame type {ftype}, flags {flags}"
                        break
