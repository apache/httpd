import gzip
import os
import socket
import sys
import threading
import time

import pytest

from pyhttpd.conf import HttpdConf

from .env import FiltersTestEnv

# Large enough to span several of ef_unified_filter's internal 4096-byte
# read buffers, so a filter that only flushes once at the end (the OOM
# regression) is distinguishable from one that streams as it goes.
LARGE_SIZE = 512 * 1024

# A hung connection would only close at KeepAliveTimeout (default 5s); an
# aborted one closes right away, so this bound catches a hang comfortably.
ABORT_TIMEOUT = 3

# Big enough that a filter reading only part of it (head -c MIDSTREAM_CUTOFF)
# still crosses the flush threshold well before it dies and EPIPEs us.
MIDSTREAM_SIZE = 4 * 1024 * 1024
MIDSTREAM_CUTOFF = 1024 * 1024

class TestModExtFilters:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1")

        # --- ext_filter test data ---
        ext_dir = os.path.join(doc_dir, "extfiltertest")
        os.makedirs(ext_dir, exist_ok=True)
        with open(os.path.join(ext_dir, "hello.txt.crap"), "w") as f:
            f.write("crap not allowed during worktime\n"
                    "recycling can save the earth\n")
        with open(os.path.join(ext_dir, "large.bin"), "wb") as f:
            chunk = bytes(range(256)) * 1024
            for _ in range(LARGE_SIZE // len(chunk)):
                f.write(chunk)
        with open(os.path.join(ext_dir, "midstream.bin"), "wb") as f:
            chunk = bytes(range(256)) * 1024
            for _ in range(MIDSTREAM_SIZE // len(chunk)):
                f.write(chunk)

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="/usr/bin/grep is not available on Windows")
    def test_mod_ext_filter_005_01(self, env):
        """ExtFilterDefine with grep keeps only matching lines."""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            ExtFilterDefine grepfilter cmd="/usr/bin/grep crap"
            <Location "/extfiltertest/">
                SetOutputFilter grepfilter
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        url = env.mkurl("http", "test1", "/extfiltertest/hello.txt.crap")
        r = env.curl_get(url)
        assert r.response, "no response"
        assert r.response["status"] == 200
        body = r.response["body"].decode()
        assert "crap not allowed during worktime" in body, \
            f"line containing 'crap' should survive the filter: {body!r}"
        assert "recycling can save the earth" not in body, \
            f"line without 'crap' should be removed by grep: {body!r}"

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="/usr/bin/cat is not available on Windows")
    def test_mod_ext_filter_005_02_streams_output(self, env):
        """BZ 69589: an output filter must stream, not buffer the whole
        body before the first byte, or large files OOM the server."""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            ExtFilterDefine passthru cmd="/usr/bin/cat"
            <Location "/extfiltertest/large.bin">
                SetOutputFilter passthru
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

        src_path = os.path.join(env.server_dir, "htdocs", "test1",
                                "extfiltertest", "large.bin")
        with open(src_path, "rb") as f:
            expected = f.read()

        req = (f"GET /extfiltertest/large.bin HTTP/1.1\r\n"
               f"Host: test1.{env.http_tld}\r\n"
               f"Connection: close\r\n\r\n").encode()
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=30) as s:
            s.sendall(req)
            resp = b""
            while True:
                data = s.recv(65536)
                if not data:
                    break
                resp += data

        head, _, rest = resp.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        assert status == 200, f"unexpected status, headers: {head!r}"
        assert b"transfer-encoding: chunked" in head.lower(), \
            f"expected chunked response (size not known upfront), got: {head!r}"

        body, n_chunks = b"", 0
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            size = int(size_line.split(b";")[0], 16)
            if size == 0:
                break
            n_chunks += 1
            body += rest[:size]
            rest = rest[size + 2:]

        assert body == expected, "streamed body does not match the source file"
        assert n_chunks > 1, \
            f"response was not streamed incrementally, got {n_chunks} chunk(s)"

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="/usr/bin/tr is not available on Windows")
    @pytest.mark.skipif(not FiltersTestEnv.has_shared_module("proxy_http"),
                        reason="mod_proxy_http not available")
    def test_mod_ext_filter_005_03_upstream_error_not_swallowed(self, env):
        """An error bucket (e.g. a proxied backend dying mid-response)
        must still reach the client as an error while streaming output."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        backend_port = srv.getsockname()[1]

        def serve_once():
            conn, _ = srv.accept()
            try:
                conn.recv(65536)
                body = b"x" * 3000
                conn.sendall(b"HTTP/1.1 200 OK\r\n"
                            b"Transfer-Encoding: chunked\r\n"
                            b"Content-Type: text/plain\r\n\r\n" +
                            b"%x\r\n" % len(body) + body + b"\r\n")
                # No terminating "0\r\n\r\n": the backend dies mid-response.
                conn.shutdown(socket.SHUT_WR)
            finally:
                conn.close()
                srv.close()

        threading.Thread(target=serve_once, daemon=True).start()

        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            ExtFilterDefine upper cmd="/usr/bin/tr a-z A-Z"
            ProxyPass /trunc http://127.0.0.1:{backend_port}/
            <Location "/trunc">
                SetOutputFilter upper
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

        r = env.curl_get(env.mkurl("http", "test1", "/trunc"))
        assert r.response["status"] == 502, \
            f"truncated backend response must not look like a 200: {r.response}"
        env.httpd_error_log.ignore_recent(lognos=["AH01110", "AH01468"])

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="/bin/sh is not available on Windows")
    def test_mod_ext_filter_005_04_small_failure_gives_500(self, env):
        """A filter process failing on a response small enough to still be
        fully buffered must still get the historical clean 500 response."""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            ExtFilterDefine failer cmd="/bin/sh -c 'cat; exit 3'"
            <Location "/extfiltertest/hello.txt.crap">
                SetOutputFilter failer
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        r = env.curl_get(env.mkurl("http", "test1", "/extfiltertest/hello.txt.crap"))
        assert r.response["status"] == 500, \
            f"a small response should still get a clean 500: {r.response}"
        env.httpd_error_log.ignore_recent(lognos=["AH10453"])

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="/bin/sh is not available on Windows")
    def test_mod_ext_filter_005_05_large_failure_aborts_connection(self, env):
        """A filter process failing once its output already streamed past
        the flush threshold cannot get a clean 500 anymore (headers are
        already out); the connection must still be aborted, not left as
        an unterminated chunked body that looks like a complete 200."""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            ExtFilterDefine failer cmd="/bin/sh -c 'cat; exit 3'"
            <Location "/extfiltertest/large.bin">
                SetOutputFilter failer
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

        req = (f"GET /extfiltertest/large.bin HTTP/1.1\r\n"
               f"Host: test1.{env.http_tld}\r\n\r\n").encode()
        start = time.time()
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=30) as s:
            s.sendall(req)
            resp = b""
            while True:
                data = s.recv(65536)
                if not data:
                    break
                resp += data
        elapsed = time.time() - start

        head, _, rest = resp.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        assert status == 200, f"headers were already sent: {head!r}"
        assert not rest.rstrip(b"\r\n").endswith(b"\r\n0"), \
            "the chunked body must not look terminated/complete"
        assert elapsed < ABORT_TIMEOUT, \
            f"connection should abort immediately, took {elapsed:.1f}s " \
            "(a hang until KeepAliveTimeout means it wasn't aborted)"
        env.httpd_error_log.ignore_recent(lognos=["AH10453"])

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="/usr/bin/head is not available on Windows")
    def test_mod_ext_filter_005_06_mid_stream_death_aborts_connection(self, env):
        """A filter process that dies mid-stream, without consuming all of
        its input (e.g. `head`), must abort the connection immediately
        instead of hanging until KeepAliveTimeout: ef_unified_filter()
        itself fails here (EPIPE), not check_filter_process_on_eos()."""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            ExtFilterDefine diehalfway cmd="/usr/bin/head -c {MIDSTREAM_CUTOFF}"
            <Location "/extfiltertest/midstream.bin">
                EnableMMAP Off
                SetOutputFilter diehalfway
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

        req = (f"GET /extfiltertest/midstream.bin HTTP/1.1\r\n"
               f"Host: test1.{env.http_tld}\r\n\r\n").encode()
        start = time.time()
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=30) as s:
            s.sendall(req)
            resp = b""
            while True:
                data = s.recv(65536)
                if not data:
                    break
                resp += data
        elapsed = time.time() - start

        head, _, rest = resp.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        assert status == 200, f"headers were already sent: {head!r}"
        assert not rest.rstrip(b"\r\n").endswith(b"\r\n0"), \
            "the chunked body must not look terminated/complete"
        assert elapsed < ABORT_TIMEOUT, \
            f"connection should abort immediately, took {elapsed:.1f}s " \
            "(a hang until KeepAliveTimeout means it wasn't aborted)"
        env.httpd_error_log.ignore_recent(lognos=["AH01461", "AH01468"])

    @pytest.mark.skipif(sys.platform == "win32",
                        reason="/usr/bin/tr is not available on Windows")
    @pytest.mark.skipif(not FiltersTestEnv.has_shared_module("proxy_http"),
                        reason="mod_proxy_http not available")
    def test_mod_ext_filter_005_07_buffered_across_brigades(self, env):
        """Output under the flush threshold is held over several filter
        invocations; all of it must still come out intact at EOS."""
        parts = [bytes([ord('a') + i]) * 2000 for i in range(4)]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        backend_port = srv.getsockname()[1]

        def serve_once():
            conn, _ = srv.accept()
            try:
                conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\n"
                             b"Transfer-Encoding: chunked\r\n"
                             b"Content-Type: text/plain\r\n\r\n")
                for part in parts:
                    conn.sendall(b"%x\r\n" % len(part) + part + b"\r\n")
                    time.sleep(0.2)
                conn.sendall(b"0\r\n\r\n")
            finally:
                conn.close()
                srv.close()

        threading.Thread(target=serve_once, daemon=True).start()

        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            ExtFilterDefine upper cmd="/usr/bin/tr a-z A-Z"
            ProxyPass /pieces http://127.0.0.1:{backend_port}/
            <Location "/pieces">
                SetOutputFilter upper
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

        r = env.curl_get(env.mkurl("http", "test1", "/pieces"))
        assert r.response["status"] == 200, f"unexpected: {r.response}"
        assert r.response["body"] == b"".join(parts).upper(), \
            "buffered output was lost or corrupted"
