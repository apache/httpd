import re

import pytest

from pyhttpd.conf import HttpdConf
from .env import TCPFaker


class _ManyHeadersBackend(TCPFaker):
    """Backend that answers with Content-Type + Content-Length + N short
    'X: y' headers, then a 5-byte body. Total header fields in the
    response = N + 2."""

    def __init__(self, host, port, n_headers):
        super().__init__(host, port)
        self._n = n_headers

    def _make_response(self, data):
        headers = b"".join(b"X: y\r\n" for _ in range(self._n))
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Length: 5\r\n"
            + headers +
            b"\r\n"
            b"Hello"
        )


class TestProxyResponseFields:
    """A backend must not be able to make the proxy retain an unbounded
    number of response headers: ap_proxy_read_headers() fails the
    request (502) once the response carries more than
    AP_MAX_PROXY_RESPONSE_FIELDS (1000) fields. A response below the
    cap is proxied unchanged."""

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs", with_ssl=False)
        conf.add([
            f"ProxyPass / http://127.0.0.1:{env.http_port2}/",
            f"ProxyPassReverse / http://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield

    def test_proxy_15_001_over_limit(self, env):
        # 1005 X-headers + Content-Type + Content-Length = 1007 fields,
        # over the 1000 cap: the proxy must answer 502 and log AH01137.
        faker = _ManyHeadersBackend("127.0.0.1", env.http_port2, 1005)
        faker.start()
        try:
            url = env.mkurl("http", "test1", "/")
            pos = env.httpd_error_log.current_pos()
            r = env.curl_get(url)
        finally:
            faker.stop()
        assert r.exit_code == 0
        assert r.response["status"] == 502, \
            f"expected 502 for 1007 backend response headers, got {r.response['status']}"
        found = env.httpd_error_log.wait_for(
            re.compile(r'.*AH01137.*'), pos, timeout=5)
        assert found, "Expected AH01137 in error log"
        env.httpd_error_log.ignore_recent(
            # AH01137/AH01106: this test's over-limit response.
            # AH00957/AH01114: the is_live() probe after apache_restart()
            # hits this vhost (it is the default vhost) before the faker
            # is started, so the backend connect is refused once.
            lognos=["AH01137", "AH01106", "AH00957", "AH01114"]
        )

    def test_proxy_15_002_under_limit(self, env):
        # 900 X-headers + Content-Type + Content-Length = 902 fields,
        # under the 1000 cap: the proxy must answer 200 with the body.
        faker = _ManyHeadersBackend("127.0.0.1", env.http_port2, 900)
        faker.start()
        try:
            url = env.mkurl("http", "test1", "/")
            r = env.curl_get(url)
        finally:
            faker.stop()
        assert r.exit_code == 0
        assert r.response["status"] == 200, \
            f"expected 200 for 902 backend response headers, got {r.response['status']}"
        assert r.response["body"] == b"Hello"
        env.httpd_error_log.ignore_recent(
            # AH00957/AH01114: the is_live() probe after apache_restart()
            # (see test_proxy_15_001_over_limit).
            lognos=["AH00957", "AH01114"]
        )
