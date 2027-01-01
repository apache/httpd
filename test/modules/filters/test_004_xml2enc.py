import os
import re
import socket
from threading import Thread

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf

KEEP_METADATA = not_backported("gh-1430", "mod_xml2enc keeping metadata between partial characters")

# mod_xml2enc buffers the start of a response to sniff its charset, and
# carries a partial multibyte sequence over to the next brigade.  A backend
# failing part way through a response makes mod_proxy_http send an error
# bucket (but no EOS) down the chain, and a CGI script timing out makes the
# read of the body fail; neither must abort the child, and a response which
# ends with half a character must still end.

# More than mod_xml2enc buffers (BUF_MIN) before it sniffs the charset.
BIG5_BODY = b"<html><body>" + b"a" * 5000
BIG5_CHAR = b"\xa4\xa4"

# Nothing is converted in the call which stops at the (second) invalid byte.
BIG5_INVALID = {
    "/big5-invalid-middle": b"<html><body>hello\xff\xff TAIL</body></html>",
    "/big5-invalid-first": b"\xff<html><body>hello TAIL</body></html>",
}


def _response(path):
    if path.startswith("/short"):
        # announces more than it sends, then closes
        return (b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Length: 1000\r\n"
                b"\r\n"
                b"<html><body>partial")
    if path.startswith(("/big5-bad", "/big5-one")):
        # ending with a byte which is never valid, or a single character
        # (two bytes in Big5, three in UTF-8)
        body = BIG5_BODY + b"\xff" if path == "/big5-bad" else BIG5_CHAR
        return (b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html; charset=Big5\r\n"
                b"Content-Length: %d\r\n"
                b"\r\n" % len(body)) + body
    if path in BIG5_INVALID:
        body = BIG5_INVALID[path]
        return (b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html; charset=Big5\r\n"
                b"Content-Length: %d\r\n"
                b"\r\n" % len(body)) + body
    if path.startswith("/big5-"):
        # converted by mod_xml2enc (libxml2 has no Big5), ending with half
        # a character; /big5-short then closes early
        body = BIG5_BODY + b"\xa4"
        clen = len(body) + (1000 if path.startswith("/big5-short") else 0)
        return (b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html; charset=Big5\r\n"
                b"Content-Length: %d\r\n"
                b"\r\n" % clen) + body
    return (b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Length: 3\r\n"
            b"\r\n"
            b"ok\n")


class _Backend:

    def __init__(self, port):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(4)
        self._sock.settimeout(0.5)
        self._done = False
        self._thread = Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._done:
            try:
                c, _ = self._sock.accept()
            except socket.timeout:
                continue
            with c:
                data = c.recv(4096)
                path = data.split(b" ")[1].decode() if b" " in data else "/"
                c.sendall(_response(path))

    def stop(self):
        self._done = True
        self._thread.join(timeout=5)
        self._sock.close()


def _get_raw(env, path):
    with socket.create_connection(("127.0.0.1", int(env.http_port))) as sock:
        sock.sendall((f"GET {path} HTTP/1.1\r\n"
                      f"Host: test1.{env.http_tld}\r\n"
                      f"Connection: close\r\n"
                      f"\r\n").encode())
        sock.settimeout(5)
        data = b""
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
    return data


def _aborted_since(env, pos):
    # ap_assert() logs AH00102 before the child aborts
    return env.httpd_error_log.wait_for(re.compile(r".*AH00102: .*"), pos,
                                        timeout=0)


def _count_since(env, pos, logno):
    with open(env.httpd_error_log.path) as fd:
        fd.seek(pos)
        return sum(1 for line in fd if f" {logno}: " in line)


def _skip_without_big5(env, pos):
    # mod_xml2enc converts Big5 with apr_xlate, which may not support it
    if env.httpd_error_log.wait_for(re.compile(r".*AH01435: .*"), pos,
                                    timeout=0):
        # (left unconverted, a script which stalls times out further down,
        # in ap_content_length_filter)
        env.httpd_error_log.ignore_recent(lognos=["AH01435", "AH01436",
                                                   "AH01110", "AH01220",
                                                   "AH00574"])
        pytest.skip("apr_xlate cannot convert from Big5")


@skip_not_backported("gh-835", "mod_xml2enc incomplete input handling")
class TestXml2enc:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        for m in ["proxy", "proxy_http", "xml2enc", "proxy_html"]:
            env.require(env.has_shared_module(m), f"mod_{m} not available",
                        dep=f"mod_{m}",
                        detected=f"no mod_{m}.so in {env.libexec_dir}")
        backend = _Backend(env.http_port2)
        # Hand freed memory straight back to malloc, so that an ASan build
        # catches use of a bucket's data after the bucket is destroyed.
        local_dir = os.path.join(env.server_docs_dir, "test1", "local")
        os.makedirs(local_dir, exist_ok=True)
        # mod_sed flushes every 50 * 8000 = 400,000 bytes; ending that block
        # on a Big5 lead byte (0xa4) puts a FLUSH between the carried-over
        # byte and the trail byte that follows.
        prefix = (b"<html><body>" + b"a" * 67 + b"\n"
                  + (b"a" * 79 + b"\n") * 4998)
        with open(os.path.join(local_dir, "flush1.shtml"), "wb") as fd:
            fd.write(prefix + b"a" * 79 + b"\xa4\xa4FLUSHED_ONE\n"
                     + (b"c" * 79 + b"\n") * 101
                     + b'<!--#include virtual="/cgi/pause.py" -->'
                     + b"</body></html>\n")
        # Same, where the flattened BUFLEN (8192) chunk after [0xa4, FLUSH]
        # also ends on a partial character (0xa4) so the reinsertion order
        # relative to the preserved FLUSH is exercised as well.
        mid = (b"\xa4FLUSHED_TWO" + (b"b" * 79 + b"\n") * 102
               + b"b" * 18 + b"\xa4\xa4AFTER_BUFLEN\n")
        with open(os.path.join(local_dir, "flush2.shtml"), "wb") as fd:
            fd.write(prefix + b"a" * 79 + b"\xa4" + mid
                     + b'<!--#include virtual="/cgi/pause.py" -->'
                     + b"</body></html>\n")

        conf = HttpdConf(env, extras={"base": ["MaxMemFree 1"]})
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs/test1", with_ssl=False)
        conf.add([
            "ProxyPass /cgi/ !",
            "ProxyPass /local/ !",
            f"ProxyPass / http://127.0.0.1:{env.http_port2}/",
            "ProxyHTMLEnable On",
            "<Location /cgi/>",
            "    AddHandler cgi-script .py",
            "    Options +ExecCGI",
            "    <IfModule cgi_module>",
            "        CGIScriptTimeout 1",
            "    </IfModule>",
            "    <IfModule cgid_module>",
            "        CGIDScriptTimeout 1",
            "    </IfModule>",
            "</Location>",
            "<Location /local/>",
            "    ProxyHTMLEnable Off",
            "    Options +Includes",
            "    AddType 'text/html; charset=Big5' .shtml",
            "    SetOutputFilter INCLUDES;SED;xml2enc;BUFFER",
            "    OutputSed 's/Z/Z/'",
            "    BufferSize 524288",
            "</Location>",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        backend.stop()

    # backend fails before mod_xml2enc has seen enough data to sniff the
    # charset: the error bucket must not be set aside (aborting the child)
    def test_filters_004_01(self, env):
        pos = env.httpd_error_log.current_pos()
        _get_raw(env, "/short")
        assert not _aborted_since(env, pos), "child aborted"
        # The data and the error reach ap_http_header_filter in the same
        # brigade, which then logs AH10390.
        env.httpd_error_log.ignore_recent(lognos=["AH01110", "AH10390"])

    # backend fails after a partial multibyte sequence
    def test_filters_004_02(self, env):
        pos = env.httpd_error_log.current_pos()
        raw = _get_raw(env, "/big5-short")
        assert not _aborted_since(env, pos), "child aborted"
        _skip_without_big5(env, pos)
        assert raw.startswith(b"HTTP/1.1 200 "), f"{raw[:200]!r}"
        env.httpd_error_log.ignore_recent(
            lognos=["AH01110"],
            matches=[r".*xml2enc: Discarding 1 unconverted bytes.*"])

    # a response ending with a partial multibyte sequence must still end
    def test_filters_004_03(self, env):
        pos = env.httpd_error_log.current_pos()
        r = env.curl_get(env.mkurl("http", "test1", "/big5-end"))
        _skip_without_big5(env, pos)
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        assert r.response["body"] == BIG5_BODY
        env.httpd_error_log.ignore_recent(
            matches=[r".*xml2enc: Discarding 1 unconverted bytes.*"])

    # a script stops writing before mod_xml2enc has enough to sniff: the
    # failed read must not abort the child, nor be read (and time out)
    # again further down the chain
    def test_filters_004_04(self, env):
        pos = env.httpd_error_log.current_pos()
        _get_raw(env, "/cgi/stall.py")
        assert not _aborted_since(env, pos), "child aborted"
        # (mod_cgi logs AH01220 for each timeout, where it polls the script)
        assert _count_since(env, pos, "AH01220") <= 1, "script timed out again"
        env.httpd_error_log.ignore_recent(
            lognos=["AH01220"],
            matches=[r".*xml2enc: failed reading data to sniff.*"])

    # a script stops writing after half a character, while mod_xml2enc is
    # reading the rest of it
    def test_filters_004_05(self, env):
        pos = env.httpd_error_log.current_pos()
        _get_raw(env, "/cgi/stall-big5.py")
        assert not _aborted_since(env, pos), "child aborted"
        _skip_without_big5(env, pos)
        env.httpd_error_log.ignore_recent(
            lognos=["AH01220"],
            matches=[r".*xml2enc: error reading the rest of a partial.*"])

    # input carried over from one read to the next must not point into a
    # bucket which has been freed by then
    def test_filters_004_06(self, env):
        pos = env.httpd_error_log.current_pos()
        r = env.curl_get(env.mkurl("http", "test1", "/cgi/split-big5.py"))
        _skip_without_big5(env, pos)
        assert not _aborted_since(env, pos), "child aborted"
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        # the output is the script's page converted, nothing lost or garbled
        # (an "a" after a lead byte is part of that character, not an "a")
        assert r.response["body"].count(b"a") == 31981, \
            f"{len(r.response['body'])} bytes"
        assert b"\xef\xbf\xbd" not in r.response["body"]

    # a response ending with an invalid byte must still end
    def test_filters_004_07(self, env):
        pos = env.httpd_error_log.current_pos()
        r = env.curl_get(env.mkurl("http", "test1", "/big5-bad"))
        _skip_without_big5(env, pos)
        # AH01444: Skipping invalid byte(s) in input stream!
        env.httpd_error_log.ignore_recent(lognos=["AH01444"])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        assert r.response["body"] == BIG5_BODY

    # a document which is longer once converted must not be cut
    def test_filters_004_08(self, env):
        pos = env.httpd_error_log.current_pos()
        r = env.curl_get(env.mkurl("http", "test1", "/big5-one"))
        _skip_without_big5(env, pos)
        env.httpd_error_log.ignore_recent(
            matches=[r".*xml2enc: Discarding \d+ unconverted bytes.*"])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        assert BIG5_CHAR.decode("big5") in r.response["body"].decode("utf-8")

    # what follows an invalid byte must not be lost, even if nothing could be
    # converted before it: two such bytes in the middle
    def test_filters_004_09(self, env):
        self._check_invalid(env, "/big5-invalid-middle")

    # ... and one at the start
    def test_filters_004_10(self, env):
        self._check_invalid(env, "/big5-invalid-first")

    def _check_invalid(self, env, path):
        pos = env.httpd_error_log.current_pos()
        r = env.curl_get(env.mkurl("http", "test1", path))
        _skip_without_big5(env, pos)
        # AH01444: Skipping invalid byte(s) in input stream!
        env.httpd_error_log.ignore_recent(lognos=["AH01444"])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        assert b"hello" in r.response["body"], f"{r.response['body']!r}"
        assert b"TAIL" in r.response["body"], f"{r.response['body']!r}"

    def _read_before_pause(self, env, path, marker):
        with socket.create_connection(("127.0.0.1", int(env.http_port))) as sock:
            sock.sendall((f"GET {path} HTTP/1.1\r\n"
                          f"Host: test1.{env.http_tld}\r\n"
                          f"Connection: close\r\n"
                          f"\r\n").encode())
            sock.settimeout(0.35)
            early = b""
            while marker not in early:
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                early += chunk
            sock.settimeout(5)
            rest = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                rest += chunk
        return early, early + rest

    # a FLUSH between a carried-over partial multibyte sequence and the
    # bytes completing it must not be dropped when flattening across both
    @KEEP_METADATA
    def test_filters_004_11(self, env):
        pos = env.httpd_error_log.current_pos()
        expected = BIG5_CHAR.decode("big5").encode("utf-8") + b"FLUSHED_ONE"
        early, full = self._read_before_pause(env, "/local/flush1.shtml",
                                              expected)
        _skip_without_big5(env, pos)
        assert expected in early, "FLUSH lost across partial multibyte sequence"
        assert b"TAIL" in full

    # ... even when the flattened BUFLEN chunk ends on another partial
    # character that has to be reinserted after the preserved FLUSH
    @KEEP_METADATA
    def test_filters_004_12(self, env):
        pos = env.httpd_error_log.current_pos()
        expected = BIG5_CHAR.decode("big5").encode("utf-8") + b"FLUSHED_TWO"
        early, full = self._read_before_pause(env, "/local/flush2.shtml",
                                              expected)
        _skip_without_big5(env, pos)
        assert expected in early, "FLUSH trapped behind reinserted tail bytes"
        assert (BIG5_CHAR.decode("big5").encode("utf-8")
                + b"AFTER_BUFLEN") in full
        assert b"TAIL" in full
