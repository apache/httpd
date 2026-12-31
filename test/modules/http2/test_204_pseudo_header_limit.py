#
# mod-h2 test suite
# LimitRequestLine applied to request pseudo header fields, in any order
#
import socket
import struct

import pytest

from .env import H2Conf, H2TestEnv


@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestPseudoHeaderLimit:

    PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
    FRAME_HEADERS = 0x01
    FRAME_RST_STREAM = 0x03
    FRAME_SETTINGS = 0x04
    FRAME_PING = 0x06
    FRAME_GOAWAY = 0x07
    FLAG_ACK = 0x01
    FLAG_END_STREAM = 0x01
    FLAG_END_HEADERS = 0x04
    # HPACK, RFC 7541 appendix A: static table index 8 is ':status: 200'
    HPACK_STATUS_200 = 0x88

    LIMIT = 256

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = H2Conf(env, extras={
            'base': [
                f"LimitRequestLine {cls.LIMIT}",
            ]
        })
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    @staticmethod
    def _frame(ftype, flags, stream_id, payload=b''):
        return (struct.pack('>I', len(payload))[1:]
                + struct.pack('>BBI', ftype, flags, stream_id) + payload)

    @staticmethod
    def _hpack_int(value, prefix_bits):
        # RFC 7541, section 5.1, with all flag bits of the first octet 0
        limit = (1 << prefix_bits) - 1
        if value < limit:
            return bytes([value])
        out = [limit]
        value -= limit
        while value >= 128:
            out.append((value & 0x7f) | 0x80)
            value >>= 7
        out.append(value)
        return bytes(out)

    @classmethod
    def _hpack(cls, fields):
        # every field as 'literal without indexing, new name', no huffman.
        # This keeps the fields in exactly the order given.
        block = b''
        for name, value in fields:
            name, value = name.encode(), value.encode()
            block += (b'\x00' + cls._hpack_int(len(name), 7) + name
                      + cls._hpack_int(len(value), 7) + value)
        return block

    @classmethod
    def _request(cls, stream_id, fields):
        return cls._frame(cls.FRAME_HEADERS,
                          cls.FLAG_END_HEADERS | cls.FLAG_END_STREAM,
                          stream_id, cls._hpack(fields))

    @staticmethod
    def _recv_exact(sock, n):
        buf = b''
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    def _exchange(self, env, requests):
        # send the requests on one h2c connection, followed by a PING.
        # Returns (frames, alive): all frames received as (type, flags,
        # stream id, payload) and if the PING was answered, e.g. the
        # connection was still served after all requests were read.
        frames = []
        alive = False
        sock = socket.create_connection((env.http_addr, int(env.http_port)),
                                        timeout=5)
        try:
            data = self.PREFACE + self._frame(self.FRAME_SETTINGS, 0, 0)
            for req in requests:
                data += req
            data += self._frame(self.FRAME_PING, 0, 0, b'pseudohd')
            sock.sendall(data)
            done = set()
            want = {1 + 2 * i for i in range(len(requests))}
            while not (alive and done == want):
                try:
                    hd = self._recv_exact(sock, 9)
                    if hd is None:
                        break
                    length = struct.unpack('>I', b'\x00' + hd[:3])[0]
                    ftype, flags, sid = struct.unpack('>BBI', hd[3:])
                    payload = self._recv_exact(sock, length) if length else b''
                    if payload is None:
                        break
                except (socket.timeout, ConnectionError):
                    break
                frames.append((ftype, flags, sid & 0x7fffffff, payload))
                if ftype == self.FRAME_SETTINGS and not flags & self.FLAG_ACK:
                    sock.sendall(self._frame(self.FRAME_SETTINGS,
                                             self.FLAG_ACK, 0))
                elif ftype == self.FRAME_PING and flags & self.FLAG_ACK:
                    alive = True
                elif ftype in (self.FRAME_HEADERS, self.FRAME_RST_STREAM):
                    done.add(sid)
                elif ftype == self.FRAME_GOAWAY:
                    break
        finally:
            sock.close()
        return frames, alive

    def _fields(self, env, order, method='GET'):
        values = {
            ':method': method,
            ':scheme': 'http',
            ':path': '/hello.py',
            ':authority': f'cgi.{env.http_tld}:{env.http_port}',
        }
        return [(name, values[name]) for name in order]

    # a request with its pseudo header fields in any order is answered
    @pytest.mark.parametrize("order", [
        [':method', ':scheme', ':path', ':authority'],
        [':scheme', ':method', ':path', ':authority'],
        [':scheme', ':path', ':authority', ':method'],
    ], ids=['first', 'second', 'last'])
    def test_h2_204_01(self, env, order):
        """A :method pseudo header field is accepted at any position."""
        frames, alive = self._exchange(env, [
            self._request(1, self._fields(env, order)),
        ])
        assert alive, f'connection not served to the end: {frames}'
        heads = [f for f in frames if f[0] == self.FRAME_HEADERS and f[2] == 1]
        assert len(heads) == 1, f'{frames}'
        assert heads[0][3][0] == self.HPACK_STATUS_200, f'{frames}'

    # a :method longer than LimitRequestLine fails only its own stream,
    # wherever it appears among the pseudo header fields.
    @pytest.mark.parametrize("order", [
        [':method', ':scheme', ':path', ':authority'],
        [':scheme', ':method', ':path', ':authority'],
        [':scheme', ':path', ':authority', ':method'],
    ], ids=['first', 'second', 'last'])
    def test_h2_204_02(self, env, order):
        """A :method pseudo header field exceeding LimitRequestLine, at any
        position, gets its stream reset. A following request on the same
        connection is answered."""
        too_long = (self.LIMIT + 1) * 'X'
        frames, alive = self._exchange(env, [
            self._request(1, self._fields(env, order, method=too_long)),
            self._request(3, self._fields(env, order)),
        ])
        # the connection stayed up and was served to the end
        assert alive, f'connection not served to the end: {frames}'
        assert not [f for f in frames if f[0] == self.FRAME_GOAWAY], f'{frames}'
        # the stream with the over-long method was reset, without a response
        assert [f for f in frames
                if f[0] == self.FRAME_RST_STREAM and f[2] == 1], f'{frames}'
        assert not [f for f in frames
                    if f[0] == self.FRAME_HEADERS and f[2] == 1], f'{frames}'
        # the next request on the connection is answered normally
        heads = [f for f in frames if f[0] == self.FRAME_HEADERS and f[2] == 3]
        assert len(heads) == 1, f'{frames}'
        assert heads[0][3][0] == self.HPACK_STATUS_200, f'{frames}'

    # other pseudo header fields longer than LimitRequestLine get an error
    # response on their stream
    @pytest.mark.parametrize("name", [':path', ':scheme'])
    def test_h2_204_03(self, env, name):
        """A :path or :scheme pseudo header field exceeding LimitRequestLine,
        following a valid :method, is answered with an error response. A
        following request on the same connection is answered."""
        order = [n for n in [':method', ':scheme', ':path', ':authority']
                 if n != name] + [name]
        too_long = ('/' if name == ':path' else 'x') + self.LIMIT * 'x'
        fields = [(n, v if n != name else too_long)
                  for n, v in self._fields(env, order)]
        frames, alive = self._exchange(env, [
            self._request(1, fields),
            self._request(3, self._fields(env, order)),
        ])
        assert alive, f'connection not served to the end: {frames}'
        assert not [f for f in frames if f[0] == self.FRAME_GOAWAY], f'{frames}'
        heads = [f for f in frames if f[0] == self.FRAME_HEADERS and f[2] == 1]
        assert len(heads) == 1, f'{frames}'
        assert heads[0][3][0] != self.HPACK_STATUS_200, f'{frames}'
        heads = [f for f in frames if f[0] == self.FRAME_HEADERS and f[2] == 3]
        assert len(heads) == 1, f'{frames}'
        assert heads[0][3][0] == self.HPACK_STATUS_200, f'{frames}'
