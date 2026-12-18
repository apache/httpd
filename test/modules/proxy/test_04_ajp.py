import re
import socket
import struct

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf
from .env import TCPFaker

magic_numbers = b"\x41\x42"
send_headers_type = b"\x04"
send_chunk_type = b"\x03"
status_code_200 = b"\x00\xc8"
status_msg_ok = b"OK"
ajp_max_size = 8192


def ajp_packet_from_tomcat(body):
    return magic_numbers + len(body).to_bytes(2, "big") + body


class _AJPFaker(TCPFaker):

    @staticmethod
    def max_size_message(data):
        body = send_headers_type + b"\x00" * (ajp_max_size - 1)
        return ajp_packet_from_tomcat(body)

    @staticmethod
    def num_headers_len(data):
        # message_type(send_headers) + status_code_200 + len(inner_body)
        # + "OK"
        body = (send_headers_type
                + status_code_200
                + len(status_msg_ok).to_bytes(2, "big")
                + status_msg_ok
                + b"\x00")
        return ajp_packet_from_tomcat(body)

    @staticmethod
    def missing_null_terminator(data):
        # message_type(send_headers) + status_code_200 + len(inner_body)
        # + "OK" without null terminator
        body = (send_headers_type
                + status_code_200
                + len(status_msg_ok).to_bytes(2, "big")
                + status_msg_ok)
        return ajp_packet_from_tomcat(body)

    @staticmethod
    def tiny_body_chunk(data):
        # message_type(send_body_chunk) + chunk_size(0xffff),3 bytes total
        chunk_body = (send_chunk_type + b"\xff\xff")
        return ajp_packet_from_tomcat(chunk_body)


class TestProxyAjp:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_ajp"), "mod_proxy_ajp not available",
                    dep="mod_proxy_ajp",
                    detected=f"no mod_proxy_ajp.so in {env.libexec_dir}")
        faker = _AJPFaker("127.0.0.1", env.http_port2)
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            f"ProxyPass / ajp://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker
        faker.stop()

    def test_proxy_004_01(self, env, _class_scope):
        _class_scope._make_response = _AJPFaker.max_size_message
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.response["status"] == 503
        try:
            found = env.httpd_error_log.scan_recent(
                re.compile(r'.*AH01081:.*'), timeout=5)
        except TimeoutError:
            found = False

        assert found
        env.httpd_error_log.ignore_recent(
            lognos=["AH01081", "AH01080", "AH01031", "AH00878", "AH00992"])

    def test_proxy_004_02(self, env, _class_scope):
        _class_scope._make_response = _AJPFaker.tiny_body_chunk
        env.curl_get(env.mkurl("http", "test1", "/"))
        try:
            found = env.httpd_error_log.scan_recent(
                re.compile(r'.*ajp_parse_data: Message too small.*'),
                timeout=5)
        except TimeoutError:
            found = False

        assert found
        env.httpd_error_log.ignore_recent(
            lognos=["AH00893"],
            matches=[r'.*ajp_parse_data: Message too small.*'])

    def test_proxy_004_03(self, env, _class_scope):
        _class_scope._make_response = _AJPFaker.num_headers_len
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0

        _class_scope._make_response = _AJPFaker.missing_null_terminator
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0

        try:
            found = env.httpd_error_log.scan_recent(
                re.compile(r'.*AH03229: ajp_msg_get_uint16.*'), timeout=5)
        except TimeoutError:
            found = False
        assert found

        try:
            found = env.httpd_error_log.scan_recent(
                re.compile(r'.*AH03229: ajp_msg_get_string.*'), timeout=5)
        except TimeoutError:
            found = False
        assert found

        env.httpd_error_log.ignore_recent(
            lognos=["AH03229", "AH10405", "AH00985", "AH00893"])


class _SimpleAJPBackend(TCPFaker):
    """Minimal AJP/1.3 backend that responds with 200 OK and records
    everything it receives, so requests can be counted."""

    def __init__(self, host, port):
        super().__init__(host, port)
        self._received = []

    @property
    def forward_request_counts(self):
        """The number of FORWARD_REQUEST packets (prefix code 0x02)
        seen on each connection, at AJP packet boundaries."""
        counts = []
        for data in self._received:
            count = 0
            pos = 0
            while pos + 4 <= len(data):
                length = int.from_bytes(data[pos + 2:pos + 4], "big")
                if data[pos + 4:pos + 5] == b"\x02":
                    count += 1
                pos += 4 + length
            counts.append(count)
        return counts

    def _make_response(self, data):
        self._received.append(data)
        body = b"AJP OK"
        cl_val = str(len(body)).encode()

        # SEND_HEADERS packet  (prefix_code 4)
        sh = bytearray()
        sh.append(0x04)                              # type
        sh.extend(struct.pack(">H", 200))            # status code
        sh.extend(struct.pack(">H", 2))              # status-msg len
        sh.extend(b"OK\x00")                         # status msg + NUL
        sh.extend(struct.pack(">H", 2))              # num_headers
        # Content-Type  (coded 0xA001)
        sh.extend(struct.pack(">H", 0xA001))
        ct = b"text/plain"
        sh.extend(struct.pack(">H", len(ct)))
        sh.extend(ct + b"\x00")
        # Content-Length  (coded 0xA003)
        sh.extend(struct.pack(">H", 0xA003))
        sh.extend(struct.pack(">H", len(cl_val)))
        sh.extend(cl_val + b"\x00")
        pkt1 = magic_numbers + struct.pack(">H", len(sh)) + bytes(sh)

        # SEND_BODY_CHUNK packet  (prefix_code 3)
        sc = bytearray()
        sc.append(0x03)
        sc.extend(struct.pack(">H", len(body)))
        sc.extend(body + b"\x00")
        pkt2 = magic_numbers + struct.pack(">H", len(sc)) + bytes(sc)

        # END_RESPONSE packet  (prefix_code 5, reuse=0)
        er = bytearray([0x05, 0x00])
        pkt3 = magic_numbers + struct.pack(">H", len(er)) + bytes(er)

        return bytes(pkt1) + bytes(pkt2) + bytes(pkt3)


# A Transfer-Encoding value of ",chunked" must not be taken for chunked
# encoding when the request is forwarded over AJP: accepting it would
# allow a second request to be constructed from the body.
class TestAjpRequestSmuggling:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        env.require(env.has_shared_module("proxy_ajp"),
                    "need mod_proxy_ajp for this",
                    dep="mod_proxy_ajp",
                    detected=f"no mod_proxy_ajp.so in {env.libexec_dir}")

        faker = _SimpleAJPBackend("127.0.0.1", env.http_port2)
        faker.start()

        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port,
                         doc_root="htdocs", with_ssl=False)
        conf.add([
            "ProxyPreserveHost On",
            f"ProxyPass / ajp://127.0.0.1:{env.http_port2}/",
            f"ProxyPassReverse / ajp://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker
        faker.stop()

    def test_proxy_004_04_malformed_te_rejected(self, env, _class_scope):
        # Send requests with a malformed Transfer-Encoding header.
        # The value ",chunked" must not be accepted as chunked
        # encoding -- doing so would allow a second request to be
        # constructed from the body.
        faker = _class_scope

        url = env.mkurl("http", "test1", "/test")
        for _ in range(10):
            r = env.curl_raw([url], options=[
                "-H", "Transfer-Encoding: ,chunked",
                "--data-binary", "test_body_data",
            ])
            assert r.exit_code == 0, "curl failed on malformed TE"
            assert r.response is not None, "no response: server may have crashed"
            assert r.response["status"] in (400, 500), \
                f"unexpected status {r.response['status']}"

        # Each backend connection carries at most one FORWARD_REQUEST:
        # a request constructed from the body of another would arrive
        # as a second packet on the same connection.
        for count in faker.forward_request_counts:
            assert count <= 1, \
                "a backend connection carried more than one request"

        env.httpd_error_log.ignore_recent(
            lognos=["AH00957", "AH01106", "AH01114", "AH01075",
                    "AH00878", "AH00992", "AH01031", "AH10404",
                    "AH01080", "AH01081", "AH10396"]
        )


def _ajp_send_headers(status=200, status_msg=b"OK", headers=()):
    body = bytearray([0x04])
    body.extend(struct.pack(">H", status))
    if status_msg is None:
        body.extend(struct.pack(">H", 0xFFFF))
    else:
        body.extend(struct.pack(">H", len(status_msg)) + status_msg + b"\x00")
    body.extend(struct.pack(">H", len(headers)))
    for name, val in headers:
        if isinstance(name, int):
            body.extend(struct.pack(">H", name))
        else:
            body.extend(struct.pack(">H", len(name)) + name + b"\x00")
        body.extend(struct.pack(">H", len(val)) + val + b"\x00")
    return ajp_packet_from_tomcat(bytes(body))


def _ajp_body_chunk(data):
    return ajp_packet_from_tomcat(
        b"\x03" + struct.pack(">H", len(data)) + data + b"\x00"
    )


def _ajp_end_response(reuse=0):
    return ajp_packet_from_tomcat(bytes([0x05, reuse]))


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _recv_ajp_packet(sock):
    hdr = _recv_exact(sock, 4)
    if hdr is None:
        return None
    plen = struct.unpack(">H", hdr[2:4])[0]
    payload = _recv_exact(sock, plen) if plen else b""
    if payload is None:
        return None
    return payload


class _InteractiveAJPBackend(TCPFaker):
    """Per-test scripted AJP/1.3 backend over TCP."""

    def __init__(self, host, port):
        super().__init__(host, port)
        self.handler = None

    def _handle_connection(self, c, read_buffer):
        c.settimeout(3.0)
        try:
            if self.handler is not None:
                self.handler(c)
            else:
                _recv_ajp_packet(c)
                c.sendall(_ajp_send_headers(200, b"OK", [])
                          + _ajp_end_response(0))
        except OSError:
            pass
        try:
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class TestAjpProtocolHardening:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_ajp"),
                    "mod_proxy_ajp not available",
                    dep="mod_proxy_ajp",
                    detected=f"no mod_proxy_ajp.so in {env.libexec_dir}")
        faker = _InteractiveAJPBackend("127.0.0.1", env.http_port2)
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            "LogLevel proxy_ajp:trace4",
            f"ProxyPass / ajp://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker
        faker.stop()

    @skip_not_backported("trunk", "mod_proxy_ajp body chunk before headers")
    def test_proxy_004_05_body_before_headers_rejected(self, env, _class_scope):
        def handler(c):
            _recv_ajp_packet(c)
            c.sendall(
                _ajp_body_chunk(b"A" * 40)
                + _ajp_send_headers(200, b"OK",
                                    [(b"X-Marker", b"OVERWRITTEN_WIRE_BYTES")])
                + _ajp_end_response(0)
            )
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response["status"] == 503
        assert b"OVERWRITTEN_WIRE_BYTES" not in r.response["body"]
        env.httpd_error_log.ignore_recent(lognos=["AH00893"])

    @skip_not_backported("trunk", "mod_proxy_ajp END_RESPONSE validation")
    @pytest.mark.parametrize("case", ["truncated_end", "headerless_end"])
    def test_proxy_004_06_invalid_end_response_rejected(self, env, _class_scope, case):
        def handler(c):
            _recv_ajp_packet(c)
            if case == "truncated_end":
                c.sendall(_ajp_send_headers(200, b"OK", [])
                          + ajp_packet_from_tomcat(b"\x05"))
            else:
                c.sendall(_ajp_end_response(0))
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response["status"] == 503
        env.httpd_error_log.ignore_recent(lognos=["AH03229", "AH00893"])

    @skip_not_backported("trunk", "mod_proxy_ajp status_msg validation")
    def test_proxy_004_07_status_msg_handling(self, env, _class_scope):
        # Corrupt non-NUL status_msg must fail instead of desynchronizing into
        # reading num_headers from the status_msg payload.
        def handler_desync(c):
            _recv_ajp_packet(c)
            bad_hdr = ajp_packet_from_tomcat(b"\x04\x00\xc8\x00\x02\x00\x00X")
            c.sendall(bad_hdr + _ajp_end_response(0))
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler_desync
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response["status"] == 503
        env.httpd_error_log.ignore_recent(lognos=["AH03229", "AH00893"])

        # Valid AJP13 NULL status_msg (0xFFFF) must succeed without logging
        # a spurious AH03229 buffer overflow error.
        def handler_null_msg(c):
            _recv_ajp_packet(c)
            c.sendall(
                _ajp_send_headers(200, None, [(b"X-Test", b"null-msg-ok")])
                + _ajp_end_response(0)
            )
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler_null_msg
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response["status"] == 200
        assert r.response["header"].get("x-test") == "null-msg-ok"

    @skip_not_backported("trunk", "mod_proxy_ajp header bounds and NUL validation")
    @pytest.mark.parametrize("case", [
        "inflated_num_headers",
        "embedded_nul_name",
        "embedded_nul_value",
        "empty_header_name",
    ])
    def test_proxy_004_08_header_validation(self, env, _class_scope, case):
        def handler(c):
            _recv_ajp_packet(c)
            if case == "inflated_num_headers":
                pkt = ajp_packet_from_tomcat(
                    b"\x04\x00\xc8\x00\x02OK\x00\xff\xff"
                )
                c.sendall(pkt)
            elif case == "embedded_nul_name":
                c.sendall(
                    _ajp_send_headers(200, b"OK", [(b"X-Safe\x00Hidden", b"ok")])
                    + _ajp_end_response(0)
                )
            elif case == "embedded_nul_value":
                c.sendall(
                    _ajp_send_headers(200, b"OK", [(b"X-Safe", b"ok\x00hidden")])
                    + _ajp_end_response(0)
                )
            else:
                c.sendall(
                    _ajp_send_headers(200, b"OK", [(b"", b"val")])
                    + _ajp_end_response(0)
                )
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response["status"] == 503
        if case == "inflated_num_headers":
            assert env.httpd_error_log.scan_recent(
                re.compile(r'.*AH10405:.*'), timeout=5)
            try:
                found_65535 = env.httpd_error_log.scan_recent(
                    re.compile(r'.*Number of headers is = 65535.*'), timeout=0.2)
            except TimeoutError:
                found_65535 = False
            assert not found_65535
        env.httpd_error_log.ignore_recent(
            lognos=["AH10405", "AH03229", "AH00985", "AH00986", "AH00893"]
        )

    @skip_not_backported("trunk", "mod_proxy_ajp HTTP status code validation")
    @pytest.mark.parametrize("status", [0, 99, 1000, 65535])
    def test_proxy_004_09_invalid_status_code_rejected(self, env, _class_scope, status):
        def handler(c):
            _recv_ajp_packet(c)
            c.sendall(
                _ajp_send_headers(status, b"BAD", [])
                + _ajp_end_response(0)
            )
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response is not None
        assert r.response["status"] == 503
        env.httpd_error_log.ignore_recent(lognos=["AH00983", "AH00893"])

    def test_proxy_004_10_zero_length_packet(self, env, _class_scope):
        def handler(c):
            _recv_ajp_packet(c)
            c.sendall(b"\x41\x42\x00\x00")
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response["status"] == 503
        env.httpd_error_log.ignore_recent(
            lognos=["AH03229", "AH00993", "AH00878"]
        )

    @skip_not_backported("trunk", "mod_proxy_ajp GET_BODY_CHUNK EOS tracking")
    def test_proxy_004_11_repeated_get_body_chunk_terminates(self, env, _class_scope):
        replies = []

        def handler(c):
            _recv_ajp_packet(c)
            for _ in range(8):
                try:
                    c.sendall(ajp_packet_from_tomcat(b"\x06\x1f\xfa"))
                    pkt = _recv_ajp_packet(c)
                    if pkt is None:
                        break
                    replies.append(pkt)
                except OSError:
                    break
            try:
                c.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        _class_scope.handler = handler
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response["status"] == 503
        assert len(replies) == 1
        env.httpd_error_log.ignore_recent(lognos=["AH00893"])

    def test_proxy_004_12_valid_ajp_flows_preserved(self, env, _class_scope):
        # 1. Valid chunked POST upload pulled via GET_BODY_CHUNK until EOF.
        def handler_chunked(c):
            _recv_ajp_packet(c)
            collected = bytearray()
            for _ in range(8):
                c.sendall(ajp_packet_from_tomcat(b"\x06\x1f\xfa"))
                pkt = _recv_ajp_packet(c)
                if pkt is None or len(pkt) < 2:
                    break
                clen = struct.unpack(">H", pkt[:2])[0]
                if clen == 0:
                    break
                collected.extend(pkt[2:2 + clen])
            body = bytes(collected)
            c.sendall(
                _ajp_send_headers(200, b"OK", [(0xA001, b"text/plain")])
                + _ajp_body_chunk(body)
                + _ajp_end_response(0)
            )
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler_chunked
        r = env.curl_raw([env.mkurl("http", "test1", "/")], options=[
            "-X", "POST",
            "-H", "Transfer-Encoding: chunked",
            "--data-binary", "hello chunked ajp",
        ])
        assert r.exit_code == 0
        assert r.response["status"] == 200
        assert r.response["body"] == b"hello chunked ajp"

        # 2. Valid multi-chunk POST upload (> 8186 bytes) with Content-Length.
        expected_total = 20000

        def handler_multi_chunk(c):
            _recv_ajp_packet(c)
            collected = 0
            first = _recv_ajp_packet(c)
            if first and len(first) >= 2:
                collected += struct.unpack(">H", first[:2])[0]
            while collected < expected_total:
                c.sendall(ajp_packet_from_tomcat(b"\x06\x1f\xfa"))
                pkt = _recv_ajp_packet(c)
                if pkt is None or len(pkt) < 2:
                    break
                clen = struct.unpack(">H", pkt[:2])[0]
                if clen == 0:
                    break
                collected += clen
            reply = str(collected).encode()
            c.sendall(
                _ajp_send_headers(200, b"OK", [(0xA001, b"text/plain")])
                + _ajp_body_chunk(reply)
                + _ajp_end_response(0)
            )
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler_multi_chunk
        r = env.curl_raw([env.mkurl("http", "test1", "/")], options=[
            "-X", "POST",
            "--data-binary", "X" * expected_total,
        ])
        assert r.exit_code == 0
        assert r.response["status"] == 200
        assert r.response["body"] == str(expected_total).encode()

        # 3. Valid 0-byte flush before headers + empty response header value.
        def handler_flush_and_empty_val(c):
            _recv_ajp_packet(c)
            c.sendall(
                _ajp_body_chunk(b"")
                + _ajp_send_headers(200, b"OK", [(b"X-Empty", b"")])
                + _ajp_body_chunk(b"flushed")
                + _ajp_end_response(0)
            )
            c.shutdown(socket.SHUT_WR)

        _class_scope.handler = handler_flush_and_empty_val
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0
        assert r.response["status"] == 200
        assert "x-empty" in r.response["header"]
        assert r.response["body"] == b"flushed"
