"""mod_proxy_ftp must parse the PASV reply without reading past its end."""

import socket

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf
from .env import TCPFaker


REPLIES = {
    b"USER": b"230 logged in",
    b"CWD": b"250 ok",
    b"TYPE": b"200 ok",
    b"SIZE": b"213 5",
    b"MDTM": b"550 no",
    b"EPSV": b"500 no",
    b"PORT": b"500 no",
    b"QUIT": b"221 bye",
}


# FTP backend sending the PASV reply of the current test, then the
# 5 byte file over the data connection on RETR.
class _FtpFaker(TCPFaker):

    def __init__(self, host, port):
        super().__init__(host, port)
        self.pasv = None

    def _handle_connection(self, c, read_buffer):
        c.settimeout(5)
        with socket.create_server((self._host, 0)) as data:
            data.settimeout(5)
            port = data.getsockname()[1]
            addr = f"127,0,0,1,{port >> 8},{port & 0xff}"
            c.sendall(b"220 ready\r\n")
            for line in c.makefile("rb"):
                cmd = line.split()[0].upper() if line.strip() else b""
                if cmd == b"PASV":
                    reply = self.pasv.format(addr=addr).encode()
                elif cmd == b"RETR":
                    c.sendall(b"150 sending\r\n")
                    d, _ = data.accept()
                    d.sendall(b"Hello")
                    d.close()
                    reply = b"226 done"
                else:
                    reply = REPLIES.get(cmd, b"502 no")
                c.sendall(reply + b"\r\n")
                if cmd == b"QUIT":
                    break


class TestProxyFtpPasv:

    @pytest.fixture(scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_ftp"), "mod_proxy_ftp not available",
                    dep="mod_proxy_ftp",
                    detected=f"no mod_proxy_ftp.so in {env.libexec_dir}")
        faker = _FtpFaker("127.0.0.1", env.http_port2)
        faker.start()
        mod_path = (f"{env.libexec_dir}/mod_proxy_ftp.so"
                    .replace('\\', '/'))
        conf = HttpdConf(env)
        conf.add([
            "<IfModule !proxy_ftp_module>",
            f'    LoadModule proxy_ftp_module "{mod_path}"',
            "</IfModule>",
        ])
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            f"ProxyPass /ftp/ ftp://127.0.0.1:{env.http_port2}/",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield faker
        faker.stop()

    # the address is found in parentheses or after a '='
    @pytest.mark.parametrize("pasv", [
        "227 Entering Passive Mode ({addr}).",
        "227 Entering ={addr}",
    ])
    def test_proxy_18_01(self, env, _class_scope, pasv):
        _class_scope.pasv = pasv
        r = env.curl_get(env.mkurl("http", "test1", "/ftp/file.txt"))
        assert r.response["status"] == 200
        assert r.response["body"] == b"Hello"

    # a reply without a space is not parsed, and must not be read past
    @skip_not_backported("gh-1277", "over-read of a PASV reply without a space")
    @pytest.mark.parametrize("pasv", [
        "227 ({addr})",
        "227 ={addr}",
        "227 x",
    ])
    def test_proxy_18_02(self, env, _class_scope, pasv):
        _class_scope.pasv = pasv
        r = env.curl_get(env.mkurl("http", "test1", "/ftp/file.txt"))
        assert r.response is not None, f"{r}"
        # the PORT fallback fails too, binding the data socket or at the backend
        assert r.response["status"] in (500, 502)
        env.httpd_error_log.ignore_recent(lognos=["AH01051", "AH00898"])
