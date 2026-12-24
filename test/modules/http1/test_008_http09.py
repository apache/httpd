import socket

import pytest

from pyhttpd.backport import not_backported

from .env import H1Conf

rejected_by_default = not_backported("gh-1292", "HTTP/0.9 rejected by default")


class TestHttp09:

    @staticmethod
    def _get(port) -> bytes:
        with socket.create_connection(("localhost", int(port)), timeout=10) as sock:
            sock.sendall(b"GET /index.html\r\n\r\n")
            response = b""
            while data := sock.recv(4096):
                response += data
        return response

    def _check(self, env, port, allowed):
        response = self._get(port)
        if allowed:
            # the file, without a status line
            assert not response.startswith(b"HTTP/"), f"{response}"
            with open(f"{env.server_docs_dir}/index.html", "rb") as fd:
                assert response.endswith(fd.read()), f"{response}"
        else:
            assert response.startswith(b"HTTP/1.1 400 "), f"{response}"

    @pytest.mark.parametrize(["options", "allowed"], [
        pytest.param(None, False, marks=rejected_by_default),
        pytest.param("Strict", False, marks=rejected_by_default),
        pytest.param("Unsafe", False, marks=rejected_by_default),
        ["Require1.0", False],
        ["Allow0.9", True],
        ["Unsafe Allow0.9", True],
    ])
    def test_h1_008_01(self, env, options, allowed):
        conf = H1Conf(env)
        if options:
            conf.add(f"HttpProtocolOptions {options}")
        conf.install()
        assert env.apache_restart() == 0
        self._check(env, env.http_port, allowed)

    @pytest.mark.parametrize(["server", "vhost", "allowed"], [
        pytest.param(None, "Strict", False, marks=rejected_by_default),
        [None, "Allow0.9", True],
        ["Allow0.9", None, True],
        ["Allow0.9", "Strict", True],
        ["Allow0.9", "Require1.0", False],
        ["Require1.0", "Allow0.9", True],
    ])
    def test_h1_008_02(self, env, server, vhost, allowed):
        # a virtual host uses the option of the main server unless it has its own
        conf = H1Conf(env)
        if server:
            conf.add(f"HttpProtocolOptions {server}")
        conf.add(f"<VirtualHost *:{env.http_port}>")
        if vhost:
            conf.add(f"HttpProtocolOptions {vhost}")
        conf.add("</VirtualHost>")
        conf.install()
        assert env.apache_restart() == 0
        self._check(env, env.http_port, allowed)
