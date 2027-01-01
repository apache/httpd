import pytest

from pyhttpd.conf import HttpdConf
from .env import TCPFaker


# The Set-Cookie header of the backend, and what the client gets with
#   ProxyPassReverseCookiePath /app /longer/public/path
#   ProxyPassReverseCookieDomain backend.example f.example
# The new path is longer and the new domain shorter than what they replace.
COOKIES = [
    # both mapped, in either order, with and without something after them
    ("a=b; Path=/app; Domain=backend.example; Secure",
     "a=b; Path=/longer/public/path; Domain=f.example; Secure"),
    ("a=b; Domain=backend.example; Path=/app; Secure",
     "a=b; Domain=f.example; Path=/longer/public/path; Secure"),
    ("a=b; Path=/app; Domain=backend.example",
     "a=b; Path=/longer/public/path; Domain=f.example"),
    ("a=b; Domain=backend.example; Path=/app",
     "a=b; Domain=f.example; Path=/longer/public/path"),
    # a path below the internal one is replaced as a whole
    ("a=b; Path=/app/sub; HttpOnly",
     "a=b; Path=/longer/public/path; HttpOnly"),
    # only the path is mapped
    ("a=b; Path=/app", "a=b; Path=/longer/public/path"),
    ("a=b; Domain=other.example; Path=/app; Secure",
     "a=b; Domain=other.example; Path=/longer/public/path; Secure"),
    # only the domain is mapped
    ("a=b; Domain=backend.example", "a=b; Domain=f.example"),
    ("a=b; Path=/other; Domain=backend.example; Secure",
     "a=b; Path=/other; Domain=f.example; Secure"),
    # nothing is mapped
    ("a=b; Path=/other; Domain=other.example",
     "a=b; Path=/other; Domain=other.example"),
    ("a=b", "a=b"),
]


# Backend answering /<index> with the Set-Cookie header of COOKIES[index]
class _CookieFaker(TCPFaker):

    def _make_response(self, data):
        path = data.split(b"\r\n")[0].decode("latin-1").split(" ")[1]
        cookie = COOKIES[int(path.rsplit("/", 1)[1])][0]
        return ("HTTP/1.1 200 OK\r\n"
                f"Set-Cookie: {cookie}\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n"
                "\r\n").encode()


class TestProxyReverseCookie:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        faker = _CookieFaker("127.0.0.1", env.http_port2)
        faker.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs", with_ssl=False)
        conf.add([
            f"ProxyPass /cookie/ http://127.0.0.1:{env.http_port2}/",
            "ProxyPassReverseCookiePath /app /longer/public/path",
            "ProxyPassReverseCookieDomain backend.example f.example",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        faker.stop()

    # the path and the domain of a cookie from the backend are mapped,
    # and the rest of the Set-Cookie header is kept
    @pytest.mark.parametrize("index", range(len(COOKIES)))
    def test_proxy_21_001(self, env, index):
        r = env.curl_get(env.mkurl("http", "test1", f"/cookie/{index}"))
        assert r.response["status"] == 200, f"{r}"
        assert r.response["header"]["set-cookie"] == COOKIES[index][1]
