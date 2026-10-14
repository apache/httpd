import re
import struct

import pytest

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
