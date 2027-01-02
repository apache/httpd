import gzip
import os
import socket

import pytest

from pyhttpd.backport import not_backported, skip_not_backported

from .env import H1Conf

NOT_BACKPORTED = not_backported("gh-1363",
                                "validate all Transfer-Encoding response rows")
SKIP_NOT_BACKPORTED = skip_not_backported(
    "gh-1363", "validate all Transfer-Encoding response rows"
)


class TestResponseTransferEncoding:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("headers"),
                    "mod_headers not available", dep="mod_headers")
        te_dir = os.path.join(env.server_dir, "htdocs", "cgi", "te")
        os.makedirs(te_dir, exist_ok=True)
        with open(os.path.join(te_dir, "bad.txt"), "wb") as fd:
            fd.write(b"5\r\nhello\r\n0\r\n\r\n")
        gz = gzip.compress(b"hello-multi-te")
        chunked_gz = f"{len(gz):x}\r\n".encode() + gz + b"\r\n0\r\n\r\n"
        with open(os.path.join(te_dir, "good.txt"), "wb") as fd:
            fd.write(chunked_gz)
        conf = H1Conf(env, extras={
            f"cgi.{env.http_tld}": [
                "<Location /te/bad.txt>",
                "    Header add Transfer-Encoding chunked",
                "    Header add Transfer-Encoding gzip",
                "</Location>",
                "<Location /te/good.txt>",
                "    Header add Transfer-Encoding gzip",
                "    Header add Transfer-Encoding chunked",
                "</Location>",
            ],
        })
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0

    @staticmethod
    def _raw_get(env, path):
        with socket.create_connection(("127.0.0.1", int(env.http_port)),
                                      timeout=5) as sock:
            sock.sendall((f"GET {path} HTTP/1.1\r\n"
                          f"Host: cgi.{env.http_tld}\r\n"
                          f"Connection: close\r\n\r\n").encode())
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        return data

    # chunked followed by gzip in separate rows is invalid (chunked not final)
    @NOT_BACKPORTED
    def test_h1_011_01_non_final_chunked_rejected(self, env):
        raw = self._raw_get(env, "/te/bad.txt")
        env.httpd_error_log.ignore_recent(lognos=["AH02429"])
        assert raw.startswith(b"HTTP/1.1 500 "), f"expected 500, got: {raw[:220]!r}"

    # gzip followed by chunked in separate rows is valid and must not be
    # rejected or double-chunked by ap_h1_set_keepalive()
    @SKIP_NOT_BACKPORTED
    def test_h1_011_02_valid_multi_row_te_not_double_chunked(self, env):
        raw = self._raw_get(env, "/te/good.txt")
        assert raw.startswith(b"HTTP/1.1 200 "), f"expected 200, got: {raw[:220]!r}"
        head, body = raw.split(b"\r\n\r\n", 1)
        assert head.lower().count(b"chunked") == 1, f"duplicate chunked: {head!r}"
        size_line, rest = body.split(b"\r\n", 1)
        n = int(size_line, 16)
        assert gzip.decompress(rest[:n]) == b"hello-multi-te"
