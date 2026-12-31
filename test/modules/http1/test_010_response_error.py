"""A RESPONSE bucket passed by a handler (ap_basic_http_header), followed
by an ERROR bucket in the same brigade: nothing of the response has been
sent yet, so the client gets a proper error response instead of it, and
only that. The same for a header-only status, whose ERROR must not just
be dropped with the body.
"""
import http.client

import pytest

from pyhttpd.backport import not_backported

from .env import H1Conf


class TestResponseError:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        H1Conf(env).add_vhost_cgi().install()
        assert env.apache_restart() == 0

    @staticmethod
    def _request(env, path, method="GET"):
        """One request, then another on the same connection: the first
        response is complete and nothing of a second one precedes the
        answer to the second request."""
        conn = http.client.HTTPConnection("127.0.0.1", env.http_port,
                                          timeout=5)
        try:
            conn.request(method, path,
                         headers={"Host": f"cgi.{env.http_tld}"})
            resp = conn.getresponse()
            status, body = resp.status, resp.read()
            conn.request("GET", "/h1test/response",
                         headers={"Host": f"cgi.{env.http_tld}"})
            resp2 = conn.getresponse()
            status2, body2 = resp2.status, resp2.read()
            assert b"PARTIAL" in body2
        finally:
            conn.close()
        return status, body, status2

    def test_h1_010_01_complete(self, env):
        status, body, status2 = self._request(env, "/h1test/response")
        assert status == 200
        assert b"PARTIAL" in body
        assert status2 == 200

    @not_backported("gh-1376", "RESPONSE bucket followed by ERROR")
    @pytest.mark.parametrize("path, method", [
        ("/h1test/response?error=502", "GET"),
        ("/h1test/response?error=502", "HEAD"),
        ("/h1test/response?status=204&error=502", "GET"),
    ])
    def test_h1_010_02_error(self, env, path, method):
        status, body, status2 = self._request(env, path, method)
        assert status == 502
        assert b"PARTIAL" not in body
        assert status2 == 200
