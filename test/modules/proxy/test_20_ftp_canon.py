"""URL canonicalization checks in mod_proxy_ftp: percent-encoded NUL (%00)
must be rejected with 400 Bad Request rather than decoded to an embedded NUL
and silently truncating the URL, while double-encoded %2500 (literal "%00")
and normal FTP URLs continue to work.
"""
import socket
import threading

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf
from .backend_fakers import Backend, http_request

NOT_BACKPORTED = not_backported(
    "gh-1389", "rejecting percent-encoded NUL in mod_proxy_ftp URLs",
    backported_in="2.4.73"
)


class _FtpBackend(Backend):
    """Minimal EPSV-capable FTP backend that serves an in-memory file map
    and records received commands and connection counts."""

    threaded = True

    def __init__(self, host, files):
        super().__init__(host)
        self.files = dict(files)
        self._lock = threading.Lock()
        self.commands = []

    def reset_stats(self):
        with self._lock:
            self.connections = 0
            self.commands.clear()

    def snapshot_stats(self):
        with self._lock:
            return self.connections, list(self.commands)

    def _handle_connection(self, c, read_buffer):
        with self._lock:
            self.connections += 1
        c.settimeout(5.0)
        data_listen = None
        buf = b""
        try:
            c.sendall(b"220 ready\r\n")
            while not self._done:
                while b"\r\n" not in buf:
                    chunk = c.recv(read_buffer)
                    if not chunk:
                        return
                    buf += chunk
                raw_line, buf = buf.split(b"\r\n", 1)
                line = raw_line.decode("latin-1")
                with self._lock:
                    self.commands.append(line)
                parts = line.split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""

                if cmd == "USER":
                    c.sendall(b"331 password required\r\n")
                elif cmd == "PASS":
                    c.sendall(b"230 logged in\r\n")
                elif cmd == "PWD":
                    c.sendall(b'257 "/"\r\n')
                elif cmd == "CWD":
                    c.sendall(b"250 directory changed\r\n")
                elif cmd == "TYPE":
                    c.sendall(b"200 type set\r\n")
                elif cmd == "EPSV":
                    if data_listen is not None:
                        data_listen.close()
                    data_listen = socket.socket(socket.AF_INET,
                                                socket.SOCK_STREAM)
                    data_listen.setsockopt(socket.SOL_SOCKET,
                                           socket.SO_REUSEADDR, 1)
                    data_listen.bind(("127.0.0.1", 0))
                    data_listen.listen(1)
                    data_listen.settimeout(5.0)
                    dport = data_listen.getsockname()[1]
                    c.sendall(
                        f"229 Entering Extended Passive Mode (|||{dport}|)\r\n"
                        .encode("ascii")
                    )
                elif cmd == "SIZE":
                    if arg in self.files:
                        c.sendall(f"213 {len(self.files[arg])}\r\n"
                                  .encode("ascii"))
                    else:
                        c.sendall(b"550 not found\r\n")
                elif cmd == "MDTM":
                    c.sendall(b"502 not implemented\r\n")
                elif cmd in ("RETR", "LIST"):
                    if cmd == "RETR" and arg not in self.files:
                        c.sendall(b"550 not found\r\n")
                        continue
                    payload = self.files[arg] if cmd == "RETR" else b""
                    c.sendall(b"150 opening data connection\r\n")
                    assert data_listen is not None
                    dc, _ = data_listen.accept()
                    try:
                        dc.sendall(payload)
                        try:
                            dc.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                    finally:
                        dc.close()
                        data_listen.close()
                        data_listen = None
                    c.sendall(b"226 transfer complete\r\n")
                elif cmd == "QUIT":
                    c.sendall(b"221 bye\r\n")
                    return
                else:
                    c.sendall(b"502 not implemented\r\n")
        except OSError:
            pass
        finally:
            if data_listen is not None:
                data_listen.close()


class TestProxyFtpCanon:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_ftp"),
                    "mod_proxy_ftp not available",
                    dep="mod_proxy_ftp",
                    detected=f"no mod_proxy_ftp.so in {env.libexec_dir}")
        ftp = _FtpBackend("127.0.0.1", {
            "hello": b"truncated-target",
            "hello.txt": b"hello-txt",
            "hello%00.txt": b"literal-pct00",
        })
        conf = HttpdConf(env)
        conf.start_vhost(domains=[env.d_forward], port=env.http_port)
        conf.add([
            "ProxyRequests On",
        ])
        conf.end_vhost()
        conf.start_vhost(domains=[env.d_reverse], port=env.http_port)
        conf.add([
            f"ProxyPass /ftp/ ftp://127.0.0.1:{ftp.port}/",
            f"ProxyPass /ftp-baduser/ ftp://alice%00bob:secret@127.0.0.1:{ftp.port}/",
            f"ProxyPass /ftp-badpass/ ftp://alice:pass%00word@127.0.0.1:{ftp.port}/",
            f"ProxyPass /ftp-pctuser/ ftp://alice%2500:pass%2500@127.0.0.1:{ftp.port}/",
        ])
        conf.end_vhost()
        conf.start_vhost(domains=[env.d_mixed], port=env.http_port)
        conf.add([
            "AllowEncodedSlashes NoDecode",
            f"ProxyPass /ftp/ ftp://127.0.0.1:{ftp.port}/",
        ])
        conf.end_vhost()
        conf.install()
        try:
            ftp.start()
            assert env.apache_restart() == 0
            yield ftp
        finally:
            ftp.stop()

    @pytest.fixture
    def ftp(self, _class_scope):
        _class_scope.reset_stats()
        return _class_scope

    @NOT_BACKPORTED
    @pytest.mark.parametrize("target", [
        pytest.param("/hello%00.txt", id="path-middle"),
        pytest.param("/%00hello.txt", id="path-leading"),
        pytest.param("/hello%00", id="path-trailing"),
        pytest.param("/dir%00bad/hello.txt", id="path-dir-segment"),
        pytest.param("/hello%00.txt;type=i", id="path-before-parm"),
        pytest.param("/hello.txt;type=i%00", id="parm-trailing"),
        pytest.param("/hello.txt;%00", id="parm-only"),
        pytest.param("/hello.txt?a=%00", id="forward-query"),
    ])
    def test_proxy_20_01_forward_rejects_encoded_nul_path(self, env, ftp, target):
        url = f"ftp://127.0.0.1:{ftp.port}{target}"
        r = http_request(env.http_port, env.d_forward, url)
        assert r is not None
        assert r.status == 400, f"{url} -> {r.status} ({r.body!r})"
        conns, cmds = ftp.snapshot_stats()
        assert conns == 0, f"backend contacted for rejected URL {url}: {cmds}"

    @NOT_BACKPORTED
    @pytest.mark.parametrize("path", [
        pytest.param("/ftp-baduser/hello.txt", id="user"),
        pytest.param("/ftp-badpass/hello.txt", id="password"),
    ])
    def test_proxy_20_02_rejects_encoded_nul_userinfo(self, env, ftp, path):
        r = http_request(env.http_port, env.d_reverse, path)
        assert r is not None
        assert r.status == 400, f"{path} -> {r.status} ({r.body!r})"
        conns, cmds = ftp.snapshot_stats()
        assert conns == 0, f"backend contacted for rejected URL {path}: {cmds}"

    @pytest.mark.parametrize("target", [
        pytest.param("/hello%0", id="truncated-escape"),
        pytest.param("/hello%ZZ", id="non-hex-escape"),
    ])
    def test_proxy_20_03_forward_rejects_malformed_percent(self, env, ftp, target):
        url = f"ftp://127.0.0.1:{ftp.port}{target}"
        r = http_request(env.http_port, env.d_forward, url)
        env.httpd_error_log.ignore_recent(lognos=["AH10244"])
        assert r is not None
        assert r.status == 400, f"{url} -> {r.status}"
        conns, _ = ftp.snapshot_stats()
        assert conns == 0

    @pytest.mark.parametrize("target, expected_body, expected_cmd", [
        pytest.param("/hello.txt", b"hello-txt", "RETR hello.txt", id="plain"),
        pytest.param("/hello%2500.txt", b"literal-pct00", "RETR hello%00.txt",
                     id="double-encoded-nul"),
        pytest.param("/hello.txt;type=a", b"hello-txt", "TYPE A",
                     id="type-ascii"),
        pytest.param("/%2fhello.txt", b"hello-txt", "CWD /",
                     id="encoded-slash-lower"),
        pytest.param("/%2Fhello.txt", b"hello-txt", "CWD /",
                     id="encoded-slash-upper"),
    ])
    def test_proxy_20_04_forward_valid_urls(self, env, ftp, target,
                                            expected_body, expected_cmd):
        url = f"ftp://127.0.0.1:{ftp.port}{target}"
        r = http_request(env.http_port, env.d_forward, url)
        assert r is not None
        assert r.status == 200, f"{url} -> {r.status} ({r.body!r})"
        assert r.body == expected_body
        _, cmds = ftp.snapshot_stats()
        assert expected_cmd in cmds, cmds

    def test_proxy_20_05_forward_empty_path_and_query(self, env, ftp):
        r = http_request(env.http_port, env.d_forward,
                         f"ftp://127.0.0.1:{ftp.port}/")
        assert r is not None
        assert r.status == 200, r.status
        assert b"Directory of" in r.body
        _, cmds = ftp.snapshot_stats()
        assert "LIST -lag" in cmds, cmds

        ftp.reset_stats()
        r = http_request(env.http_port, env.d_forward,
                         f"ftp://127.0.0.1:{ftp.port}/hello.txt?a=%2500")
        assert r is not None
        assert r.status == 200, r.status
        assert r.body == b"hello-txt"

    def test_proxy_20_06_reverse_proxy_valid_and_double_encoded(self, env, ftp):
        r = http_request(env.http_port, env.d_reverse, "/ftp/hello.txt")
        assert r is not None
        assert r.status == 200
        assert r.body == b"hello-txt"

        ftp.reset_stats()
        r = http_request(env.http_port, env.d_reverse, "/ftp/hello%2500.txt")
        assert r is not None
        assert r.status == 200, f"status={r.status}, body={r.body!r}"
        assert r.body == b"literal-pct00"
        _, cmds = ftp.snapshot_stats()
        assert "RETR hello%00.txt" in cmds, cmds

        ftp.reset_stats()
        r = http_request(env.http_port, env.d_reverse, "/ftp/hello.txt?a=%2500")
        assert r is not None
        assert r.status == 200, f"status={r.status}"
        assert r.body == b"hello-txt"

        ftp.reset_stats()
        r = http_request(env.http_port, env.d_reverse, "/ftp-pctuser/hello.txt")
        assert r is not None
        assert r.status == 200, f"status={r.status}"
        assert r.body == b"hello-txt"

    @pytest.mark.parametrize("path, expected_status", [
        pytest.param("/ftp/hello%00.txt", 404, id="reverse-path-nul"),
        pytest.param("/ftp/hello.txt?a=%00", 400, id="reverse-query-nul",
                     marks=NOT_BACKPORTED),
        pytest.param("/ftp/hello.txt;type=i?a=%00", 400,
                     id="reverse-parm-query-nul", marks=NOT_BACKPORTED),
    ])
    def test_proxy_20_07_reverse_proxy_rejects_encoded_nul(self, env, ftp,
                                                           path, expected_status):
        r = http_request(env.http_port, env.d_reverse, path)
        assert r is not None
        assert r.status == expected_status, f"{path} -> {r.status}"
        conns, cmds = ftp.snapshot_stats()
        assert conns == 0, f"backend contacted for rejected {path}: {cmds}"

    def test_proxy_20_08_reverse_proxy_nodecode_slashes(self, env, ftp):
        r = http_request(env.http_port, env.d_mixed, "/ftp/hello%2500.txt")
        assert r is not None
        assert r.status == 200, f"status={r.status}"
        assert r.body == b"literal-pct00"
        _, cmds = ftp.snapshot_stats()
        assert "RETR hello%00.txt" in cmds, cmds

        ftp.reset_stats()
        r = http_request(env.http_port, env.d_mixed, "/ftp/%2fhello.txt")
        assert r is not None
        assert r.status == 200, f"status={r.status}"
        assert r.body == b"hello-txt"
        _, cmds = ftp.snapshot_stats()
        assert "CWD /" in cmds, cmds
