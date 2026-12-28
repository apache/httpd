"""A response that breaks off before the client got any of it: the client gets
a proper error response instead, and only that.

An output filter (mod_buffer, mod_deflate) holds the start of the response
back until the backend's failure is known, so that both reach the core in one
go.
"""
import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf
from .backend_fakers import AjpBackend, Backend, RawClient

_BODY = b"PARTIAL" * 20
_ERRDOC = "The local error document"
# what the backends' failures log
_LOGNOS = ["AH00893", "AH00992", "AH01030", "AH10736"]


class _ScgiBackend(Backend):
    """An SCGI backend whose response is shorter than its Content-Length."""

    def _make_response(self, data):
        self.requests += 1
        return (b"Status: 200 OK\r\n"
                b"Content-Type: application/x-test\r\n"
                b"Content-Length: 1000\r\n"
                b"\r\n" + _BODY)


def _require(env, module):
    env.require(env.has_shared_module(module),
                f"mod_{module} not available", dep=f"mod_{module}",
                detected=f"no mod_{module}.so in {env.libexec_dir}")


class TestHeldBackResponse:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        with open(f"{env.server_docs_dir}/errdoc-502.txt", "w") as fd:
            fd.write(_ERRDOC)
        # a type that no filter of the base configuration applies to
        ajp = AjpBackend("127.0.0.1", body=_BODY, end=False, headers=[
            ("Content-Type", "application/x-test"), ("X-Backend", "1")])
        scgi = _ScgiBackend("127.0.0.1")
        conf = HttpdConf(env)
        for name, errdoc in [("test1", '"errdoc-502"'),
                             ("test2", "/errdoc-502.txt"),
                             ("test3", "/buffer/errdoc")]:
            conf.start_vhost(domains=[f"{name}.{env.http_tld}"],
                             port=env.http_port, doc_root="htdocs")
            conf.add(f"ErrorDocument 502 {errdoc}")
            for module in ["buffer", "deflate"]:
                if not env.has_shared_module(module):
                    continue
                conf.add([
                    f"<Location /{module}/>",
                    f"  SetOutputFilter {module.upper()}",
                    "</Location>",
                ])
                if env.has_shared_module("proxy_ajp"):
                    conf.add(f"ProxyPass /{module}/ ajp://127.0.0.1:{ajp.port}/")
            if env.has_shared_module("proxy_scgi"):
                conf.add(f"ProxyPass /scgi/ scgi://127.0.0.1:{scgi.port}/")
            conf.end_vhost()
        conf.install()
        try:
            ajp.start()
            scgi.start()
            assert env.apache_restart() == 0
            yield
        finally:
            ajp.stop()
            scgi.stop()

    @staticmethod
    def _check(env, name, path, body, method="GET"):
        """The error response comes with the given body and nothing after it:
        the connection can be used for another request."""
        client = RawClient(env.http_port, f"{name}.{env.http_tld}")
        try:
            r = client.request(path, method,
                               headers={"Accept-Encoding": "gzip"})
            env.httpd_error_log.ignore_recent(lognos=_LOGNOS)
            assert r, "no response"
            assert r.status == 502
            assert r.body == body
            assert "x-backend" not in r.headers
            assert "content-encoding" not in r.headers
            assert not r.closed
            r = client.request("/errdoc-502.txt",
                               headers={"Connection": "close"})
            assert r, "no response to the second request"
            assert r.status == 200
        finally:
            client.close()

    @pytest.mark.parametrize("module", ["buffer", "deflate"])
    def test_proxy_19_01_text(self, env, module):
        _require(env, "proxy_ajp")
        _require(env, module)
        self._check(env, "test1", f"/{module}/x", b"errdoc-502")

    # the same status as for a GET
    def test_proxy_19_02_head(self, env):
        _require(env, "proxy_ajp")
        _require(env, "buffer")
        self._check(env, "test1", "/buffer/x", b"", method="HEAD")

    # an ErrorDocument that is an internal redirect is the only response
    # too. The SCGI response fails without a part of it in the same go; on
    # 2.4.x, which does not enforce the Content-Length, it does not fail.
    @pytest.mark.parametrize("path, modules", [
        pytest.param("/scgi/x", ["proxy_scgi"], id="scgi",
                     marks=not_backported("gh-1253", "CGI-like Content-Length")),
        pytest.param("/buffer/x", ["proxy_ajp", "buffer"], id="buffer"),
    ])
    def test_proxy_19_03_redirect(self, env, path, modules):
        for module in modules:
            _require(env, module)
        self._check(env, "test2", path, _ERRDOC.encode())

    # the ErrorDocument fails in the same way: one error page, not one for
    # each of the attempts
    def test_proxy_19_04_recursive(self, env):
        _require(env, "proxy_ajp")
        _require(env, "buffer")
        client = RawClient(env.http_port, f"test3.{env.http_tld}")
        try:
            r = client.request("/buffer/x", headers={"Connection": "close"})
        finally:
            client.close()
        env.httpd_error_log.ignore_recent(lognos=["AH00124"] + _LOGNOS)
        assert r, "no response"
        assert r.status == 502
        assert r.body.count(b"<title>") == 1
