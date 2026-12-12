import re
import pytest

from pyhttpd.conf import HttpdConf

from .env import TCPFaker


class TestForwardProxySsrf:
    """NULL dereference or SSRF in forward proxy configurations via
    unix: prefix in request URI."""

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        conf = HttpdConf(env)
        conf.start_vhost(domains=[env.d_forward], port=env.http_port)
        conf.add([
            "ProxyRequests On",
            "ProxyVia On",
            "LogLevel proxy:trace8",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    def test_proxy_011_01(self, env):
        """Forward proxy request with unix: prefix should not attempt
        to connect to a Unix Domain Socket (SSRF)."""
        start_pos = env.httpd_error_log.current_pos()
        url = f"unix:/tmp/test.sock|http://www.example.com/foo"
        env.curl_raw(url, options=[
            '-x', f'http://localhost:{env.http_port}',
            '--connect-timeout', '5', '--max-time', '10',
        ])
        found = env.httpd_error_log.wait_for(
            re.compile(r'.*attempt.*to.*connect.*to.*Unix.*'),
            start_pos, timeout=5)
        env.httpd_error_log.ignore_recent(
            lognos=["AH00898", "AH00961"],
            matches=[r'.*proxy:error.*', r'.*proxy_http:error.*',
                     r'.*:warn\].*', r'.*:error\].*'])
        assert not found, \
            "Forward proxy should not attempt Unix socket connection"


class TestProxyH2MalformedRequest:
    """Assertion failure in mod_proxy_http2 when a malformed raw request
    is proxied to an h2c backend with ProxyPreserveHost enabled."""

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        conf = HttpdConf(env, extras={
            'base': f"""
        Listen {env.http_port + 1}
        ProxyPreserveHost On
        ProxyPass /testproxy h2c://localhost:{env.http_port + 1}/
        ProxyPassReverse /testproxy http://localhost:{env.http_port + 1}/
        <VirtualHost *:{env.http_port + 1}>
        </VirtualHost>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def test_proxy_011_02(self, env):
        """Malformed request through h2c proxy should produce a log
        message about HTTP/0.9 with no host line, not an assertion
        failure or crash."""
        start_pos = env.httpd_error_log.current_pos()
        r = env.curl_raw(f"http://localhost:{env.http_port}/testproxy/a\r\n",
                         options=[
                             '--connect-timeout', '5', '--max-time', '10',
                         ])
        crash_found = env.httpd_error_log.wait_for(
            re.compile(r'.*exit signal Segmentation fault.*|.*Assertion.*failed.*'),
            start_pos, timeout=5)
        env.httpd_error_log.ignore_recent(
            matches=[r'.*proxy:error.*', r'.*proxy_http2:error.*',
                     r'.*:warn\].*', r'.*:error\].*',
                     r'.*HTTP/0.9 request.*'])
        assert not crash_found, \
            "Malformed h2c proxy request should not crash the server"


class TestProxyErrorPageXss:
    """Limited cross-site scripting in mod_proxy error page. When a proxy
    backend is unreachable, the error page should not reflect the request
    URI unescaped."""

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        conf = HttpdConf(env, extras={
            'base': f"""
        ProxyPass / http://localhost:19999/
        ProxyPassReverse / http://localhost:19999/
        LogLevel proxy:trace1
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def test_proxy_011_03(self, env):
        """Proxy error page should not echo the request URI unescaped."""
        request_uri = "http:%2f%2fgoogle.org"
        url = env.mkurl("http", "test1", f"/{request_uri}")
        r = env.curl_get(url)
        assert r.response["status"] in [404, 502, 503]
        body = r.response["body"].decode() if isinstance(
            r.response["body"], bytes) else r.response["body"]
        assert request_uri not in body, \
            "Request URI should not appear unescaped in proxy error page"
        env.httpd_error_log.ignore_recent(
            matches=[r'.*proxy:error.*', r'.*proxy_http:error.*',
                     r'.*:error\].*'])


class _RequestCapture(TCPFaker):
    """Backend that captures the raw bytes of every request it receives."""

    def __init__(self, host, port):
        super().__init__(host, port)
        self._all_requests = []

    @property
    def all_requests(self):
        return list(self._all_requests)

    def clear(self):
        self._all_requests.clear()

    def _make_response(self, data):
        self._all_requests.append(data)
        body = b"OK"
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Length: 2\r\n"
            b"\r\n"
            + body
        )


# A URL carrying encoded CRLFs must not smuggle a second request to the
# backend. RewriteRule [P] matches the decoded URI, so mod_rewrite rejects
# the rewritten query string with 403 (AH10410) before the request is
# forwarded. ProxyPassMatch/LocationMatch nocanon match the unparsed URI,
# so the CRLFs reach the backend still percent-encoded.
class TestRewriteProxyCrlf:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        faker = _RequestCapture("127.0.0.1", env.http_port2)
        faker.start()

        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"],
                         port=env.http_port,
                         doc_root="htdocs", with_ssl=False)
        conf.add([
            "RewriteEngine on",
            f'RewriteRule "^/here/(.*)$"'
            f' "http://127.0.0.1:{env.http_port2}'
            f'/elsewhere?$1" [P]',
            f"ProxyPassReverse /here/"
            f" http://127.0.0.1:{env.http_port2}/",
            "",
            f'ProxyPassMatch "^/here2/(.*)$"'
            f' "http://127.0.0.1:{env.http_port2}'
            f'/elsewhere2?$1" nocanon',
            f"ProxyPassReverse /here2/"
            f" http://127.0.0.1:{env.http_port2}/",
            "",
            f'<LocationMatch "^/here3/(.*)$">',
            f'    ProxyPassMatch'
            f' "http://127.0.0.1:{env.http_port2}'
            f'/elsewhere3?$1" nocanon',
            f'    ProxyPassReverse'
            f' "http://127.0.0.1:{env.http_port2}/"',
            f'</LocationMatch>',
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker
        faker.stop()

    @staticmethod
    def _assert_no_extra_request(faker, label):
        """Check that no backend request contains a second GET line
        that would indicate a separate request was constructed from
        encoded control characters in the URL."""
        for req in faker.all_requests:
            # A legitimate request has exactly one request line.
            # A second "GET /secret" proves the encoded CRLF created
            # a separate request.
            assert b"GET /secret" not in req, \
                f"Backend received a separate request via {label}"

    SMUGGLE_URL = ("/here{suffix}/a%20HTTP/1.1%0d%0aHost:%20localhost"
                   "%0d%0a%0d%0aGET%20/secret")

    def test_proxy_011_04_rewrite_crlf_rejected(self, env, _class_scope):
        """RewriteRule [P] matches the decoded URI, so the rewritten query
        string holds decoded control characters. mod_rewrite rejects it
        with 403 (AH10410) before anything reaches the backend."""
        faker = _class_scope
        faker.clear()
        start_pos = env.httpd_error_log.current_pos()
        url = env.mkurl("http", "test1", self.SMUGGLE_URL.format(suffix=""))
        r = env.curl_get(url)
        assert r.response["status"] == 403, \
            "Rewritten query string with control characters should be " \
            "rejected with 403"
        assert faker.all_requests == [], \
            "Nothing should reach the backend through RewriteRule [P]"
        # The 403 must come from the query-string check, not something
        # else on the way.
        found = env.httpd_error_log.wait_for(
            re.compile(r".*AH10410.*Rewritten query string.*"),
            start_pos, timeout=5)
        assert found, "403 should be the AH10410 query string rejection"
        # AH10410 is the expected rejection, not an error to investigate.
        env.httpd_error_log.ignore_recent(
            lognos=["AH01106", "AH01114", "AH00957", "AH01144",
                    "AH00898", "AH10410"]
        )

    def test_proxy_011_05_passmatch_crlf_no_smuggle(self, env, _class_scope):
        """ProxyPassMatch nocanon matches the unparsed URI, so the request
        is forwarded with the CRLFs still percent-encoded and no second
        request is constructed."""
        faker = _class_scope
        faker.clear()
        url = env.mkurl("http", "test1", self.SMUGGLE_URL.format(suffix="2"))
        r = env.curl_get(url)
        assert r.response["status"] == 200
        # Exactly one request must have reached the backend, so the
        # no-smuggle assert below is not vacuous.
        assert len(faker.all_requests) == 1, \
            "Expected exactly one request at the backend via " \
            "ProxyPassMatch"
        # curl may re-encode the URI with upper- or lower-case hex, so
        # compare case-insensitively.
        assert b"%0d%0a" in faker.all_requests[0].lower(), \
            "CRLFs should reach the backend still percent-encoded"
        self._assert_no_extra_request(faker, "ProxyPassMatch")
        env.httpd_error_log.ignore_recent(
            lognos=["AH01106", "AH01114", "AH00957", "AH01144",
                    "AH00898"]
        )

    def test_proxy_011_06_locmatch_crlf_no_smuggle(self, env, _class_scope):
        """LocationMatch with ProxyPassMatch nocanon matches the unparsed
        URI, so the request is forwarded with the CRLFs still
        percent-encoded and no second request is constructed."""
        faker = _class_scope
        faker.clear()
        url = env.mkurl("http", "test1", self.SMUGGLE_URL.format(suffix="3"))
        r = env.curl_get(url)
        assert r.response["status"] == 200
        # Exactly one request must have reached the backend, so the
        # no-smuggle assert below is not vacuous.
        assert len(faker.all_requests) == 1, \
            "Expected exactly one request at the backend via LocationMatch"
        # curl may re-encode the URI with upper- or lower-case hex, so
        # compare case-insensitively.
        assert b"%0d%0a" in faker.all_requests[0].lower(), \
            "CRLFs should reach the backend still percent-encoded"
        self._assert_no_extra_request(faker, "LocationMatch")
        env.httpd_error_log.ignore_recent(
            lognos=["AH01106", "AH01114", "AH00957", "AH01144",
                    "AH00898"]
        )
