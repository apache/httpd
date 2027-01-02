import socket
import threading
from email.utils import parsedate_to_datetime

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf


class FtpFaker:
    """Minimal fake FTP server for testing mod_proxy_ftp protocol handling."""

    DEFAULT_LIST = (
        b"-rw-r--r-- 1 ftp ftp 12 Jan 02 03:04 hello.txt\r\n"
        b"drwxr-xr-x 2 ftp ftp 4096 Jan 02 03:04 subdir\r\n"
    )
    DEFAULT_FILE = b"hello world\n"

    def __init__(self):
        self._sock = None
        self._thread = None
        self._done = False
        self.port = 0
        self.reset()

    def reset(self):
        self.banner = b"220 Fake FTP ready\r\n"
        self.banner_hold_event = None
        self.login_reply = b"230 Logged in\r\n"
        self.epsv_reply = None
        self.pasv_reply = None
        self.port_reply = b"502 PORT not implemented\r\n"
        self.pwd_reply = b'257 "/" is current directory\r\n'
        self.size_reply = None
        self.mdtm_reply = b"213 20260102030405\r\n"
        self.file_data = self.DEFAULT_FILE
        self.list_data = self.DEFAULT_LIST
        self.commands = []
        self.data_connections = 0

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self):
        self._done = True
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _serve(self):
        while not self._done:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_ctrl, args=(conn,),
                                 daemon=True)
            t.start()

    def _open_data_listener(self):
        dsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        dsock.bind(("127.0.0.1", 0))
        dsock.listen(1)
        dsock.settimeout(5.0)
        return dsock, dsock.getsockname()[1]

    def _send_data(self, dsock, payload):
        if dsock is None:
            return
        try:
            dconn, _ = dsock.accept()
            self.data_connections += 1
            try:
                dconn.sendall(payload)
            finally:
                dconn.close()
        except OSError:
            pass
        finally:
            try:
                dsock.close()
            except OSError:
                pass

    def _handle_ctrl(self, conn):
        dsock = None
        try:
            conn.settimeout(5.0)
            conn.sendall(self.banner)
            if not self.banner.startswith(b"220"):
                if self.banner_hold_event is not None:
                    self.banner_hold_event.wait(timeout=5.0)
                return
            with conn.makefile("rwb", buffering=0) as f:
                while not self._done:
                    raw = f.readline()
                    if not raw:
                        break
                    line = raw.decode("latin-1").rstrip("\r\n")
                    self.commands.append(line)
                    upper = line.upper()

                    if upper.startswith("USER "):
                        conn.sendall(b"331 Password required\r\n")
                    elif upper.startswith("PASS "):
                        conn.sendall(self.login_reply)
                    elif upper.startswith("CWD "):
                        conn.sendall(b"250 CWD ok\r\n")
                    elif upper == "PWD":
                        conn.sendall(self.pwd_reply)
                    elif upper.startswith("TYPE "):
                        conn.sendall(b"200 Type set\r\n")
                    elif upper == "EPSV":
                        if self.epsv_reply is not None:
                            if callable(self.epsv_reply):
                                if dsock is not None:
                                    dsock.close()
                                dsock, dport = self._open_data_listener()
                                conn.sendall(self.epsv_reply(dport))
                            else:
                                conn.sendall(self.epsv_reply)
                        else:
                            if dsock is not None:
                                dsock.close()
                            dsock, dport = self._open_data_listener()
                            conn.sendall(
                                f"229 Entering Extended Passive Mode (|||{dport}|)\r\n"
                                .encode("ascii")
                            )
                    elif upper == "PASV":
                        if self.pasv_reply is not None:
                            if callable(self.pasv_reply):
                                if dsock is not None:
                                    dsock.close()
                                dsock, dport = self._open_data_listener()
                                conn.sendall(self.pasv_reply(dport))
                            else:
                                conn.sendall(self.pasv_reply)
                        else:
                            if dsock is not None:
                                dsock.close()
                            dsock, dport = self._open_data_listener()
                            p1, p0 = divmod(dport, 256)
                            conn.sendall(
                                f"227 Entering Passive Mode (127,0,0,1,{p1},{p0})\r\n"
                                .encode("ascii")
                            )
                    elif upper.startswith("PORT "):
                        conn.sendall(self.port_reply)
                    elif upper.startswith("SIZE "):
                        if self.size_reply is not None:
                            conn.sendall(self.size_reply)
                        else:
                            conn.sendall(
                                f"213 {len(self.file_data)}\r\n".encode("ascii")
                            )
                    elif upper.startswith("MDTM "):
                        conn.sendall(self.mdtm_reply)
                    elif upper.startswith("RETR "):
                        conn.sendall(b"150 Opening data connection\r\n")
                        self._send_data(dsock, self.file_data)
                        dsock = None
                        conn.sendall(b"226 Transfer complete\r\n")
                    elif upper.startswith("LIST"):
                        conn.sendall(b"150 Opening directory listing\r\n")
                        self._send_data(dsock, self.list_data)
                        dsock = None
                        conn.sendall(b"226 Listing complete\r\n")
                    elif upper == "QUIT":
                        conn.sendall(b"221 Goodbye\r\n")
                        break
                    else:
                        conn.sendall(b"500 Unknown command\r\n")
        except OSError:
            pass
        finally:
            if dsock is not None:
                try:
                    dsock.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass


def _raw_http_request(host, port, request_bytes, timeout=10):
    """Send a raw HTTP/1.1 request and return (status_code, headers_dict, body)."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(request_bytes)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    assert raw, "empty response from httpd (possible crash)"
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, body


@pytest.fixture(scope="class")
def ftp_env(env):
    env.require(env.has_shared_module("proxy_ftp"), "mod_proxy_ftp not available",
                dep="mod_proxy_ftp",
                detected=f"no mod_proxy_ftp.so in {env.libexec_dir}")
    fakers = []
    try:
        faker = FtpFaker()
        faker.start()
        fakers.append(faker)

        conf = HttpdConf(env)
        conf.start_vhost(domains=[env.d_forward], port=env.http_port, with_ssl=False)
        conf.add([
            "ProxyRequests On",
            "LogLevel proxy_ftp:trace4",
        ])
        conf.end_vhost()
        conf.start_vhost(domains=[env.d_reverse], port=env.http_port, with_ssl=False)
        # AllowEncodedSlashes On + MergeSlashes Off keep %5c / %5c%5c backslash
        # filenames intact on platforms with CASE_BLIND_FILESYSTEM (e.g. Win32).
        conf.add([
            "AllowEncodedSlashes On",
            "MergeSlashes Off",
            "LogLevel proxy_ftp:trace4",
            f"ProxyPass /ftp/ ftp://127.0.0.1:{faker.port}/",
        ])
        if (env.has_shared_module("proxy_balancer")
                and env.has_shared_module("lbmethod_byrequests")):
            retry_busy = FtpFaker()
            retry_busy.banner = b"120 Service ready in 5 minutes\r\n"
            retry_ok = FtpFaker()
            fail_busy = FtpFaker()
            fail_busy.banner = b"120 Service ready in 5 minutes\r\n"
            fail_err = FtpFaker()
            fail_err.banner = b"421 Service not available\r\n"
            both_a = FtpFaker()
            both_a.banner = b"120 Service ready in 5 minutes\r\n"
            both_b = FtpFaker()
            both_b.banner = b"120 Service ready in 10 minutes\r\n"
            for f in (retry_busy, retry_ok, fail_busy, fail_err, both_a, both_b):
                f.start()
                fakers.append(f)
            conf.add([
                "<Proxy balancer://ftp-retry>",
                f"  BalancerMember ftp://127.0.0.1:{retry_busy.port}",
                f"  BalancerMember ftp://127.0.0.1:{retry_ok.port}",
                "  ProxySet lbmethod=byrequests",
                "</Proxy>",
                "ProxyPass /ftp-retry/ balancer://ftp-retry/",
                "<Proxy balancer://ftp-fail>",
                f"  BalancerMember ftp://127.0.0.1:{fail_busy.port}",
                f"  BalancerMember ftp://127.0.0.1:{fail_err.port}",
                "  ProxySet lbmethod=byrequests",
                "</Proxy>",
                "ProxyPass /ftp-fail/ balancer://ftp-fail/",
                "<Proxy balancer://ftp-both120>",
                f"  BalancerMember ftp://127.0.0.1:{both_a.port}",
                f"  BalancerMember ftp://127.0.0.1:{both_b.port}",
                "  ProxySet lbmethod=byrequests",
                "</Proxy>",
                "ProxyPass /ftp-both120/ balancer://ftp-both120/",
            ])
        conf.end_vhost()
        conf.install()

        assert env.apache_restart() == 0
        yield faker
    finally:
        for f in fakers:
            f.stop()


class TestProxyFtp:

    # Basic file retrieval over reverse proxy (portable MDTM Last-Modified
    # requires gh-1289 on win32 where HAVE_TIMEGM/HAVE_GMTOFF are absent).
    @not_backported("gh-1289", "mod_proxy_ftp portable MDTM", platform="win32",
                    backported_in="2.4.73")
    def test_proxy_18_01_basic(self, env, ftp_env):
        ftp_env.reset()
        r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
        assert r.response is not None
        assert r.response["status"] == 200
        assert r.response["body"] == FtpFaker.DEFAULT_FILE
        assert r.response["header"].get("content-length") == str(len(FtpFaker.DEFAULT_FILE))
        assert r.response["header"].get("last-modified") == "Fri, 02 Jan 2026 03:04:05 GMT"

    # Directory listing over reverse proxy; split from basic file GET because
    # unpatched 2.4.x passes NULL to memchr() on FLUSH metadata buckets and
    # aborts under UBSan.
    @skip_not_backported("gh-1289", "mod_proxy_ftp directory listing metadata buckets",
                         backported_in="2.4.73")
    def test_proxy_18_01_dir_listing(self, env, ftp_env):
        ftp_env.reset()
        r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/")
        assert r.response is not None
        assert r.response["status"] == 200
        assert b"hello.txt" in r.response["body"]
        assert b"</html>" in r.response["body"]

    # Forward-proxy request for "ftp://host:port" with no path component.
    # apr_uri_unparse(..., OMITSITEPART | OMITQUERY) returns "", so
    # proxy_send_dir_filter must not read path[1] past the empty string.
    @skip_not_backported("gh-1289", "mod_proxy_ftp empty path and metadata buckets",
                         backported_in="2.4.73")
    def test_proxy_18_02_forward_empty_path(self, env, ftp_env):
        ftp_env.reset()
        req = (
            f"GET ftp://127.0.0.1:{ftp_env.port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{ftp_env.port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        status, _, body = _raw_http_request("127.0.0.1", env.http_port, req)
        assert status == 200
        assert b"hello.txt" in body
        assert b"</html>" in body

    # Trailing backslash in URI must not cause ftp_check_globbingchars() to
    # read past the terminating NUL, and an escaped wildcard must not be
    # misclassified as an unescaped glob pattern.
    @skip_not_backported("gh-1289", "mod_proxy_ftp escaped globbing and trailing backslash",
                         backported_in="2.4.73")
    def test_proxy_18_03_trailing_backslash_and_escaped_glob(self, env, ftp_env):
        ftp_env.reset()
        req = (
            f"GET /ftp/trailing%5c HTTP/1.1\r\n"
            f"Host: {env.d_reverse}:{env.http_port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        status, _, body = _raw_http_request("127.0.0.1", env.http_port, req)
        assert status == 200
        assert body == FtpFaker.DEFAULT_FILE
        assert r"RETR trailing\\" in ftp_env.commands

        # Escaped wildcard (\*) should be treated as a literal filename (RETR)
        # with both the backslash and '*' escaped so servers cannot expand '*'.
        ftp_env.reset()
        req = (
            f"GET /ftp/literal%5c* HTTP/1.1\r\n"
            f"Host: {env.d_reverse}:{env.http_port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        status, _, body = _raw_http_request("127.0.0.1", env.http_port, req)
        assert status == 200
        assert body == FtpFaker.DEFAULT_FILE
        assert r"RETR literal\\\*" in ftp_env.commands

        # Escaped backslash followed by unescaped '*' (\\*) is still a wildcard (LIST).
        ftp_env.reset()
        req = (
            f"GET /ftp/wild%5c%5c* HTTP/1.1\r\n"
            f"Host: {env.d_reverse}:{env.http_port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        status, _, body = _raw_http_request("127.0.0.1", env.http_port, req)
        assert status == 200
        assert any(cmd.startswith("LIST") for cmd in ftp_env.commands)
        assert not any(cmd.startswith("RETR ") for cmd in ftp_env.commands)

        # Directory listing whose path ends with %5c also hits
        # ftp_check_globbingchars(reldir) inside proxy_send_dir_filter().
        ftp_env.reset()
        req = (
            f"GET /ftp/dir%5c;type=d HTTP/1.1\r\n"
            f"Host: {env.d_reverse}:{env.http_port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        status, _, body = _raw_http_request("127.0.0.1", env.http_port, req)
        assert status == 200
        assert b"hello.txt" in body
        assert b"</html>" in body

    # FTP 120 Retry-After calculation must not overflow signed integer arithmetic
    # and must emit Retry-After via err_headers_out on 503 responses.
    @skip_not_backported("gh-1289", "mod_proxy_ftp 120 Retry-After handling",
                         backported_in="2.4.73")
    def test_proxy_18_04_retry_after_overflow(self, env, ftp_env):
        try:
            ftp_env.reset()
            ftp_env.banner = b"120 Service ready in 999999999999999999 minutes\r\n"
            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
            assert r.response is not None
            assert r.response["status"] == 503
            assert "retry-after" not in r.response["header"]

            ftp_env.reset()
            ftp_env.banner = b"120 Service ready in 5 minutes\r\n"
            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
            assert r.response is not None
            assert r.response["status"] == 503
            assert r.response["header"].get("retry-after") == "300"
        finally:
            env.httpd_error_log.ignore_recent(lognos=["AH00898"])

    # Balancer failover after FTP 120 must still retry the next member and
    # must not leak the first member's Retry-After header into either a
    # successful retry or a different final error.
    @skip_not_backported("gh-1252", "mod_proxy response state restored before a retry")
    def test_proxy_18_04_retry_after_balancer_failover(self, env, ftp_env):
        env.require(env.has_shared_module("proxy_balancer"),
                    "mod_proxy_balancer not available",
                    dep="mod_proxy_balancer",
                    detected=f"no mod_proxy_balancer.so in {env.libexec_dir}")
        env.require(env.has_shared_module("lbmethod_byrequests"),
                    "mod_lbmethod_byrequests not available",
                    dep="mod_lbmethod_byrequests",
                    detected=f"no mod_lbmethod_byrequests.so in {env.libexec_dir}")
        try:
            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp-retry/hello.txt")
            assert r.response is not None
            assert r.response["status"] == 200
            assert r.response["body"] == FtpFaker.DEFAULT_FILE
            assert "retry-after" not in r.response["header"]

            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp-fail/hello.txt")
            assert r.response is not None
            assert r.response["status"] == 502
            assert "retry-after" not in r.response["header"]

            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp-both120/hello.txt")
            assert r.response is not None
            assert r.response["status"] == 503
            assert r.response["header"].get("retry-after") == "600"
        finally:
            env.httpd_error_log.ignore_recent(lognos=["AH00898"])

    # Invalid MDTM timestamps and overflowing SIZE responses must be ignored
    # rather than emitting invalid Last-Modified or Content-Length headers.
    @not_backported("gh-1289", "mod_proxy_ftp MDTM and SIZE validation", backported_in="2.4.73")
    def test_proxy_18_05_mdtm_and_size_validation(self, env, ftp_env):
        for bad_mdtm in (
            b"213 00000000000000\r\n",
            b"213 99999999999999\r\n",
            b"213 99991231235960\r\n",
            b"213 19691231235959\r\n",
            b"213 19700101000000\r\n",
            b"213 20260229000000\r\n",
            b"213 20260231000000\r\n",
        ):
            ftp_env.reset()
            ftp_env.mdtm_reply = bad_mdtm
            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
            assert r.response is not None
            assert r.response["status"] == 200
            assert "last-modified" not in r.response["header"]

        # Valid leap-day MDTM must emit the exact GMT Last-Modified header.
        ftp_env.reset()
        ftp_env.mdtm_reply = b"213 20240229120000\r\n"
        r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
        assert r.response is not None
        assert r.response["status"] == 200
        assert r.response["header"].get("last-modified") == "Thu, 29 Feb 2024 12:00:00 GMT"

        ftp_env.reset()
        ftp_env.size_reply = b"213 999999999999999999999999999999\r\n"
        r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
        assert r.response is not None
        assert r.response["status"] == 200
        assert r.response["body"] == FtpFaker.DEFAULT_FILE
        cl = r.response["header"].get("content-length")
        assert cl is None or cl == str(len(FtpFaker.DEFAULT_FILE))

    # The headers of a HEAD response.
    @skip_not_backported("gh-1408", "mod_proxy_ftp HEAD response", backported_in="2.4.73")
    def test_proxy_18_06_head(self, env, ftp_env):
        ftp_env.reset()
        for _ in range(5):
            status, headers, body = _raw_http_request(
                "127.0.0.1", env.http_port,
                (f"HEAD /ftp/hello.txt HTTP/1.1\r\n"
                 f"Host: {env.d_reverse}:{env.http_port}\r\n"
                 f"Connection: close\r\n\r\n").encode("ascii"))
            assert status == 200
            assert body == b""
            assert parsedate_to_datetime(headers["date"]).year >= 2026

    def _get_then_next(self, env, path, method="GET"):
        """Send a request followed by one for next.txt on the same connection,
        return the status and headers of the first response, and the rest."""
        return _raw_http_request(
            "127.0.0.1", env.http_port,
            (f"{method} {path} HTTP/1.1\r\n"
             f"Host: {env.d_reverse}:{env.http_port}\r\n\r\n"
             f"GET /next.txt HTTP/1.1\r\n"
             f"Host: {env.d_reverse}:{env.http_port}\r\n"
             f"Connection: close\r\n\r\n").encode("ascii"))

    # The body sent matches the Content-Length, whether the FTP server sends a
    # file of the size it gave, a longer or a shorter one.
    @skip_not_backported("gh-1408", "mod_proxy_ftp Content-Length", backported_in="2.4.73")
    @pytest.mark.parametrize("size, sent", [
        (5, 5), (100000, 100000), (0, 0),
        (5, 40), (50000, 100000), (0, 5),
        (40, 5), (100000, 50000),
    ])
    def test_proxy_18_07_length(self, env, ftp_env, size, sent):
        ftp_env.reset()
        ftp_env.file_data = (b"hello" * (sent // 5 + 1))[:sent]
        ftp_env.size_reply = f"213 {size}\r\n".encode("ascii")
        status, headers, rest = self._get_then_next(env, "/ftp/hello.txt")
        assert status == 200
        assert headers["content-length"] == str(size)
        if sent >= size:
            assert rest[:size] == ftp_env.file_data[:size]
            assert rest[size:].startswith(b"HTTP/1.1 404 ")
            if sent > size:
                env.httpd_error_log.ignore_recent(lognos=["AH10737"])
        else:
            assert rest == ftp_env.file_data
            env.httpd_error_log.ignore_recent(lognos=["AH10736"])

    # Nothing sent at all while the size is not zero: an error response.
    @skip_not_backported("gh-1408", "mod_proxy_ftp Content-Length", backported_in="2.4.73")
    def test_proxy_18_08_length_no_body(self, env, ftp_env):
        ftp_env.reset()
        ftp_env.file_data = b""
        ftp_env.size_reply = b"213 40\r\n"
        status, headers, _ = self._get_then_next(env, "/ftp/hello.txt")
        assert status == 502
        assert headers.get("content-length") != "40"
        env.httpd_error_log.ignore_recent(lognos=["AH10736"])

    # Without a usable size, the response has no Content-Length.
    @skip_not_backported("gh-1408", "mod_proxy_ftp Content-Length", backported_in="2.4.73")
    @pytest.mark.parametrize("reply", [b"500 Unknown command", b"213 x", b"213 " + b"9" * 40])
    def test_proxy_18_09_no_length(self, env, ftp_env, reply):
        ftp_env.reset()
        ftp_env.size_reply = reply + b"\r\n"
        status, headers, rest = self._get_then_next(env, "/ftp/hello.txt")
        assert status == 200
        assert "content-length" not in headers
        assert headers["transfer-encoding"] == "chunked"
        assert rest.startswith(b"c\r\nhello world\n\r\n0\r\n\r\nHTTP/1.1 404 ")

    # A HEAD response has the size of the file.
    @skip_not_backported("gh-1408", "mod_proxy_ftp Content-Length", backported_in="2.4.73")
    def test_proxy_18_10_length_head(self, env, ftp_env):
        ftp_env.reset()
        ftp_env.size_reply = b"213 40\r\n"
        status, headers, rest = self._get_then_next(env, "/ftp/hello.txt", method="HEAD")
        assert status == 200
        assert headers["content-length"] == "40"
        assert rest.startswith(b"HTTP/1.1 404 ")

    # Short continuation lines in multi-line replies must not read past the
    # terminating NUL into stale bytes of the previous response line.
    @skip_not_backported("trunk", "mod_proxy_ftp multi-line reply parsing")
    def test_proxy_18_11_multiline_short_continuation(self, env, ftp_env):
        # First line fills MAX_LINE_LEN - 1 (79) bytes before any newline so
        # proxy_ftp_command does not strip at line 1 before continuation bytes
        # are appended.
        line1 = b"230-" + (b"A" * 59) + b"UNIQUE_TAIL_MARK" + b"ZZZZZ\r\n"

        ftp_env.reset()
        ftp_env.login_reply = line1 + b"\n230 Logged in\r\n"
        r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/")
        assert r.response is not None
        assert r.response["status"] == 200
        assert r.response["body"].count(b"UNIQUE_TAIL_MARK") == 1

        ftp_env.reset()
        ftp_env.login_reply = line1 + b"hi\r\n230 Logged in\r\n"
        r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/")
        assert r.response is not None
        assert r.response["status"] == 200
        assert r.response["body"].count(b"UNIQUE_TAIL_MARK") == 1
        assert b"UNIQUE_TAIL_MARKhi" in r.response["body"]

    # Non-FTP banners with '-' at index 3 must be rejected immediately rather
    # than entering the multi-line loop, and unbounded multi-line or overlong
    # control replies must fail closed with 502.
    @skip_not_backported("trunk", "mod_proxy_ftp malformed and unbounded control replies")
    def test_proxy_18_12_malformed_and_unbounded_control_replies(self, env, ftp_env):
        hold = threading.Event()
        try:
            ftp_env.reset()
            ftp_env.banner = b"SSH-2.0-FakeServer\r\n"
            ftp_env.banner_hold_event = hold
            req = (
                f"GET /ftp/hello.txt HTTP/1.1\r\n"
                f"Host: {env.d_reverse}:{env.http_port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            status, _, _ = _raw_http_request("127.0.0.1", env.http_port, req,
                                             timeout=2.0)
            assert status == 502

            ftp_env.reset()
            ftp_env.banner = (b"220-start\r\n"
                              + (b" continuation\r\n" * 1100)
                              + b"220 Ready\r\n")
            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
            assert r.response is not None
            assert r.response["status"] == 502

            ftp_env.reset()
            ftp_env.banner = b"220 " + (b"X" * (70 * 1024)) + b"\r\n"
            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
            assert r.response is not None
            assert r.response["status"] == 502
        finally:
            hold.set()
            env.httpd_error_log.ignore_recent(lognos=["AH00898"])

    # EPSV replies must use an RFC 2428 delimiter in ASCII 33..126 and an
    # unsigned decimal port without leading whitespace or signs.
    @pytest.mark.parametrize("make_epsv,expect_ok", [
        pytest.param(lambda p: f"229 Entering (   {p} )\r\n".encode("ascii"),
                     False,
                     marks=skip_not_backported("trunk", "mod_proxy_ftp strict EPSV reply parsing")),
        pytest.param(lambda p: f"229 Entering (||| +{p}|)\r\n".encode("ascii"),
                     False,
                     marks=skip_not_backported("trunk", "mod_proxy_ftp strict EPSV reply parsing")),
        pytest.param(lambda p: f"229 Entering (||| {p}|)\r\n".encode("ascii"),
                     False,
                     marks=skip_not_backported("trunk", "mod_proxy_ftp strict EPSV reply parsing")),
        pytest.param(lambda p: (b"229 Entering (" + bytes([1, 1, 1])
                                + str(p).encode("ascii") + bytes([1]) + b")\r\n"),
                     False,
                     marks=skip_not_backported("trunk", "mod_proxy_ftp strict EPSV reply parsing")),
        (lambda p: f"229 Entering (!!!{p}!)\r\n".encode("ascii"), True),
    ])
    def test_proxy_18_13_epsv_strict_rfc2428(self, env, ftp_env, make_epsv, expect_ok):
        try:
            ftp_env.reset()
            ftp_env.epsv_reply = make_epsv
            ftp_env.pasv_reply = b"500 PASV disabled\r\n"
            r = env.curl_get(f"http://{env.d_reverse}:{env.http_port}/ftp/hello.txt")
            assert r.response is not None
            if expect_ok:
                assert r.response["status"] == 200
                assert r.response["body"] == FtpFaker.DEFAULT_FILE
                assert ftp_env.data_connections == 1
            else:
                assert r.response["status"] == 502
                assert ftp_env.data_connections == 0
        finally:
            env.httpd_error_log.ignore_recent(lognos=["AH00898"])
