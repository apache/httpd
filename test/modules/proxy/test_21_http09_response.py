"""Backend responses without a status line (HTTP/0.9): rejected, unless the
allow-proxy-response-0.9 environment variable is set.
"""
import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

from .backend_fakers import Backend, http_request

RESPONSES = {
    "http09": b"<html>Hello</html>\r\n",
    # a server of another protocol
    "smtp": b"220 localhost ESMTP\r\n",
    # the end of a previous response, then the one to this request
    "desync": (b"end of the previous body\r\n"
               b"HTTP/1.1 200 OK\r\n"
               b"Content-Length: 5\r\n"
               b"\r\n"
               b"Hello"),
}


class RawBackend(Backend):
    """A backend answering every request with the given bytes."""

    def __init__(self, host, response):
        super().__init__(host)
        self.response = response

    def _make_response(self, data):
        self.requests += 1
        return self.response


class TestProxyHttp09Response:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        cls.host = f"test1.{env.http_tld}"
        backends = {name: RawBackend("127.0.0.1", response)
                    for name, response in RESPONSES.items()}
        conf = HttpdConf(env)
        conf.start_vhost(domains=[cls.host], port=env.http_port)
        for name, backend in backends.items():
            conf.add([
                f"ProxyPass /{name}/ http://127.0.0.1:{backend.port}/",
                f"ProxyPass /allowed/{name}/ http://127.0.0.1:{backend.port}/",
            ])
        conf.add([
            "<Location /allowed/>",
            "  SetEnv allow-proxy-response-0.9 1",
            "</Location>",
        ])
        conf.end_vhost()
        conf.install()
        for backend in backends.values():
            backend.start()
        assert env.apache_restart() == 0
        yield
        for backend in backends.values():
            backend.stop()

    @pytest.mark.parametrize("name", list(RESPONSES))
    @not_backported("gh-1374", "HTTP/0.9 responses rejected by default")
    def test_proxy_21_01(self, env, name):
        r = http_request(env.http_port, self.host, f"/{name}/")
        assert r.status == 502
        first_line = RESPONSES[name].split(b"\r\n")[0]
        assert first_line not in r.body
        env.httpd_error_log.ignore_recent(lognos=["AH00898"])

    @pytest.mark.parametrize("name", list(RESPONSES))
    def test_proxy_21_02(self, env, name):
        r = http_request(env.http_port, self.host, f"/allowed/{name}/")
        assert r.status == 200
        # the end of the first line is lost
        first_line, rest = RESPONSES[name].split(b"\r\n", 1)
        assert r.body == first_line + rest
