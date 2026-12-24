"""Content-Length of CGI responses (see also proxy/test_15_cgilike_cl.py):
by default, a valid Content-Length is kept (as its canonical number) and the
body sent matches it, an invalid one or a repeated one (even with identical
values) fails the response at once with a 502; with the 'ap_cgilike_drop_cl' variable set, the script's
Content-Length is removed and the core works out the length from the body
sent. The obsolete 'ap_trust_cgilike_cl' variable has no effect, whatever
its value (the "enforce" and "trust" modes below set it to "enforce" and
"1"). A chunked body is decoded; one that is not validly chunked fails the
response, unless the 'ap_cgilike_drop_te' variable is set: then the body is
passed as is, not decoded.
"""

import gzip
import http.client
import os
import re
import socket
import time

import pytest

from .env import H1Conf


_EXCESS = r".*response body exceeds its Content-Length.*"
_SHORT = r".*response body is 5 bytes short of its Content-Length.*"
_INVALID = r".*invalid or repeated Content-Length in the response.*"
_STRICT_HEAD = (r".*response body to a HEAD request (exceeds|is 5 bytes "
                r"short of) its Content-Length.*")
_TE_INVALID = r".*invalid chunked response body.*"
_WARN_OR_WORSE = r"\[[^:\]]+:(warn|error|crit|alert|emerg)\]"
_BIG_LENGTH = 32 * 1024 * 1024
_BIG_CHUNK = bytes(range(256)) * 256

def _use_cgi_module(env, module):
    """Load the given CGI module (cgi or cgid) in place of the other one in
    the test server's modules.conf, returning the previous content."""
    path = os.path.join(env.server_dir, "conf/modules.conf")
    with open(path) as fd:
        orig = fd.read()
    other = "cgid" if module == "cgi" else "cgi"
    with open(path, "w") as fd:
        fd.write(orig.replace(f"LoadModule {other}_module",
                              f"LoadModule {module}_module")
                 .replace(f"mod_{other}.so", f"mod_{module}.so"))
    return orig


class TestCgiContentLength:

    # the CGI module to run the script with, None for the default one
    # (mod_cgid if the build has it)
    CGI_MODULE = None

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        orig_modules = None
        if cls.CGI_MODULE:
            env.require(env.has_shared_module(cls.CGI_MODULE),
                        f"mod_{cls.CGI_MODULE} not available",
                        dep=f"mod_{cls.CGI_MODULE}",
                        detected=f"no mod_{cls.CGI_MODULE}.so in "
                        f"{env.libexec_dir}")
            orig_modules = _use_cgi_module(env, cls.CGI_MODULE)
        extras = [
            'SetEnvIf Request_URI "^/cl\\.py/enforce/" '
            'ap_trust_cgilike_cl=enforce',
            'SetEnvIf Request_URI "^/cl\\.py/drop/" '
            'ap_cgilike_drop_cl=1',
            'SetEnvIf Request_URI "^/cl\\.py/trust/" '
            'ap_trust_cgilike_cl=1',
            'SetEnvIf Request_URI "^/cl\\.py/trustdrop/" '
            'ap_trust_cgilike_cl=drop',
            'SetEnvIf Request_URI "^/cl\\.py/stricthead/" '
            'ap_cgilike_strict_head=1',
            f"ScriptLog {cls.script_log(env)}",
            # where the script creates the file named by its query string
            f"SetEnv CL_DONE_DIR {env.gen_dir}",
            'SetEnvIf Request_URI "^/cl\\.py/dropte/" '
            'ap_cgilike_drop_te=1',
            '<Location "/cl.py/deflate/">',
            '  SetOutputFilter DEFLATE',
            '</Location>',
        ]
        docs = os.path.join(env.gen_dir, "cgi-cl-docs")
        os.makedirs(docs, exist_ok=True)
        if env.has_shared_module("include"):
            # pages including the script's responses (subrequests)
            for name in ("exact", "short", "long", "invalid", "dupdiff",
                         "chunked"):
                mode = "enforce"
                with open(os.path.join(docs, f"{name}.shtml"), "w") as fd:
                    fd.write(f'before <!--#include virtual="/cl.py/{mode}/'
                             f'{name}" --> after')
            extras.extend([
                f"Alias /ssi/ {docs}/",
                f"<Directory {docs}>",
                "  Require all granted",
                "  Options +Includes",
                "  AddOutputFilter INCLUDES .shtml",
                "</Directory>",
            ])
        if env.has_shared_module("asis"):
            # differing Content-Length lines of an as-is file: the last one
            # wins, as always
            with open(os.path.join(docs, "dupdiff.asis"), "wb") as fd:
                fd.write(b"Status: 200 OK\r\n"
                         b"Content-Type: text/plain\r\n"
                         b"Content-Length: 10\r\n"
                         b"Content-Length: 5\r\n\r\nHello")
            extras.extend([
                f"Alias /asis/ {docs}/",
                f"<Directory {docs}>",
                "  Require all granted",
                "  AddHandler send-as-is asis",
                "</Directory>",
            ])
        H1Conf(env, extras={
            f"cgi.{env.http_tld}": extras,
        }).add_vhost_cgi().install()
        assert env.apache_restart() == 0
        yield
        if orig_modules is not None:
            with open(os.path.join(env.server_dir, "conf/modules.conf"),
                      "w") as fd:
                fd.write(orig_modules)
            assert env.apache_restart() == 0

    @staticmethod
    def script_log(env):
        return os.path.join(env.gen_dir, "cgi-cl-script.log")

    def conn(self, env):
        c = http.client.HTTPConnection("127.0.0.1", env.http_port, timeout=5)
        c.connect()
        return c

    def get(self, env, c, path, method="GET", headers=None):
        c.request(method, path, headers={"Host": f"cgi.{env.http_tld}",
                                         **(headers or {})})
        return c.getresponse()

    def assert_next_ok(self, env, c):
        # the connection is still usable, and in sync
        r = self.get(env, c, "/cl.py/default/exact")
        assert r.status == 200
        assert r.read() == b"Hello"

    # by default: a matching Content-Length is kept
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_01(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/exact")
        assert r.status == 200
        assert r.getheader("Content-Length") == "5"
        assert r.read() == b"Hello"
        self.assert_next_ok(env, c)
        c.close()

    # by default: what exceeds the Content-Length is not sent
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_02(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/long")
        assert r.status == 200
        assert r.getheader("Content-Length") == "3"
        assert r.read() == b"Hel"
        self.assert_next_ok(env, c)
        c.close()
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])

    # by default: a body shorter than the Content-Length fails the
    # response
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_03(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/short")
        if r.status == 502:
            r.read()
        else:
            assert r.status == 200
            assert r.getheader("Content-Length") == "10"
            with pytest.raises(http.client.IncompleteRead):
                r.read()
        c.close()
        env.httpd_error_log.ignore_recent(
            matches=[_SHORT])

    # by default: a body found shorter than the Content-Length after
    # a part of it was sent ends the connection
    def test_h1_008_08(self, env):
        c = self.conn(env)
        r = self.get(env, c, "/cl.py/default/slowshort")
        assert r.status == 200
        assert r.getheader("Content-Length") == "10"
        with pytest.raises(http.client.IncompleteRead):
            r.read()
        c.close()
        env.httpd_error_log.ignore_recent(
            matches=[_SHORT])

    # by default: an invalid Content-Length, or a repeated one (differing or
    # identical values), fails the response with a 502, logging the first two
    # values
    @pytest.mark.parametrize("name, values", [
        ("invalid", "5x"), ("dupdiff", "10, 5"), ("dupdiff3", "5, 10"),
        ("dupsame", "3, 3"), ("many2", "5, 5"), ("many3", "5, 5"),
        ("many4", "5, 5"), ("manydiff", "5, 6"),
    ])
    @pytest.mark.parametrize("mode", ["default", "enforce", "trust"])
    def test_h1_008_04(self, env, mode, name, values):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/{name}")
        assert r.status == 502
        r.read()
        self.assert_next_ok(env, c)
        c.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*AH10735: invalid or repeated "
            r"Content-Length in the response \(" + re.escape(values) + r"\)"),
            pos, timeout=2)
        env.httpd_error_log.ignore_recent(
            matches=[_INVALID])

    # quickly whatever the number of lines
    @pytest.mark.parametrize("mode", ["default", "enforce", "trust"])
    def test_h1_008_31(self, env, mode):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        start = time.time()
        r = self.get(env, c, f"/cl.py/{mode}/many5000")
        assert r.status == 502
        r.read()
        assert time.time() - start < 1
        self.assert_next_ok(env, c)
        c.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*AH10735: invalid or repeated "
            r"Content-Length in the response \(5, 5\)"), pos, timeout=2)
        env.httpd_error_log.ignore_recent(matches=[_INVALID])

    # an invalid Content-Length is logged in the ScriptLog with the
    # script's output, like a malformed header
    def test_h1_008_32(self, env):
        path = self.script_log(env)
        pos = os.path.getsize(path) if os.path.exists(path) else 0
        c = self.conn(env)
        r = self.get(env, c, "/cl.py/default/invalid")
        assert r.status == 502
        r.read()
        c.close()
        with open(path) as fd:
            fd.seek(pos)
            log = fd.read()
        assert re.search(r"\n%% 502 [^\n]*/cl\.py\n%request\n", log)
        assert "\n%stdout\nHello\n" in log
        env.httpd_error_log.ignore_recent(matches=[_INVALID])

    def log_since(self, env, pos):
        with open(env.httpd_error_log.path) as fd:
            fd.seek(pos)
            return fd.read()

    # an invalid Content-Length does not fail (nor is logged for) a response
    # whose status has no body (a 304 or a 204)
    @pytest.mark.parametrize("name, code", [
        ("notmodinv", 304), ("nocontinv", 204),
    ])
    @pytest.mark.parametrize("mode", ["default", "enforce", "trust"])
    def test_h1_008_15(self, env, mode, name, code):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/{name}")
        assert r.status == code
        assert r.getheader("Content-Length") is None
        r.read()
        self.assert_next_ok(env, c)
        c.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # a page including a script's response (a subrequest) is served whole,
    # whatever the included response's Content-Length (which is removed)
    @pytest.mark.parametrize("name, sent", [
        ("exact", b"Hello"), ("short", b"Hello"), ("long", None),
        ("invalid", b"Hello"), ("dupdiff", b"Hello"),
    ])
    def test_h1_008_16(self, env, name, sent):
        env.require(env.has_shared_module("include"),
                    "mod_include not available", dep="mod_include",
                    detected=f"no mod_include.so in {env.libexec_dir}")
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/ssi/{name}.shtml")
        assert r.status == 200
        body = r.read()
        if sent is None:
            # the whole body of the script (see cl.py)
            assert body.startswith(b"before Hel") and body.endswith(b" after")
            assert len(body) > len(b"before Hel after")
        else:
            assert body == b"before " + sent + b" after"
        self.assert_next_ok(env, c)
        c.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # a chunked body is not decoded in a subrequest (the script's
    # Transfer-Encoding is removed), and the page is served whole
    def test_h1_008_25(self, env):
        env.require(env.has_shared_module("include"),
                    "mod_include not available", dep="mod_include",
                    detected=f"no mod_include.so in {env.libexec_dir}")
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, "/ssi/chunked.shtml")
        assert r.status == 200
        assert r.read() == (b"before 5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n"
                            b" after")
        self.assert_next_ok(env, c)
        c.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # an as-is file's differing Content-Length lines are not checked: the
    # last one is sent
    def test_h1_008_18(self, env):
        env.require(env.has_shared_module("asis"),
                    "mod_asis not available", dep="mod_asis",
                    detected=f"no mod_asis.so in {env.libexec_dir}")
        c = self.conn(env)
        r = self.get(env, c, "/asis/dupdiff.asis")
        assert r.status == 200
        assert r.getheader("Content-Length") == "5"
        assert r.read() == b"Hello"
        self.assert_next_ok(env, c)
        c.close()

    # a large body that the script writes as fast as it can is passed to the
    # client as it comes (the client gets the first bytes while the script
    # is still writing) and matches its Content-Length
    def test_h1_008_19(self, env):
        name = "cgi-cl-big-done"
        done = os.path.join(env.gen_dir, name)
        if os.path.exists(done):
            os.remove(done)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        sock.settimeout(10)
        sock.connect(("127.0.0.1", env.http_port))
        sock.sendall(f"GET /cl.py/default/big?{name} HTTP/1.1\r\n"
                     f"Host: cgi.{env.http_tld}\r\n"
                     f"Connection: close\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = sock.recv(16384)
            assert data
            buf += data
        # the script can't write it all while the client doesn't read
        assert not os.path.exists(done)
        time.sleep(1)
        assert not os.path.exists(done)
        head, body = buf.split(b"\r\n\r\n", 1)
        assert head.split(b"\r\n")[0] == b"HTTP/1.1 200 OK"
        assert (b"\r\ncontent-length: " + str(_BIG_LENGTH).encode()
                in head.lower())
        chunks = [body]
        while True:
            data = sock.recv(1024 * 1024)
            if not data:
                break
            chunks.append(data)
        sock.close()
        body = b"".join(chunks)
        assert len(body) == _BIG_LENGTH
        assert body == _BIG_CHUNK * (_BIG_LENGTH // len(_BIG_CHUNK))

    # by default: a body sent with a Content-Length of 0 is not sent
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_11(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/zero")
        assert r.status == 200
        assert r.getheader("Content-Length") == "0"
        assert r.read() == b""
        self.assert_next_ok(env, c)
        c.close()
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])

    # by default: HEAD without a body gets the Content-Length
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_12(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/nobody", method="HEAD")
        assert r.status == 200
        assert r.getheader("Content-Length") == "5"
        r.read()
        self.assert_next_ok(env, c)
        c.close()

    # by default: a conditional request failing on the script's
    # headers gets a 412, whatever the script's Content-Length
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_13(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/etag",
                     headers={"If-Match": '"other"'})
        assert r.status == 412
        r.read()
        self.assert_next_ok(env, c)
        c.close()

    # by default: a Content-Length with leading zeros is sent as its
    # canonical number
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_37(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/lead0")
        assert r.status == 200
        assert r.getheader("Content-Length") == "5"
        assert r.read() == b"Hello"
        self.assert_next_ok(env, c)
        c.close()

    # by default: whitespace after the Content-Length value is not
    # part of it
    @pytest.mark.parametrize("name", ["ows", "owstab"])
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_27(self, env, mode, name):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/{name}")
        assert r.status == 200
        assert r.getheader("Content-Length") == "5"
        assert r.read() == b"Hello"
        self.assert_next_ok(env, c)
        c.close()

    # drop: invalid, differing or identical repeated Content-Length values
    # are removed, the body is sent as is
    @pytest.mark.parametrize("name, sent", [
        ("invalid", b"Hello"), ("dupdiff", b"Hello"), ("zero", b"Hello"),
    ])
    def test_h1_008_14(self, env, name, sent):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/drop/{name}")
        assert r.status == 200
        body = r.read()
        assert body == sent
        assert r.getheader("Content-Length") in (None, str(len(body)))
        self.assert_next_ok(env, c)
        c.close()

    # by default: HEAD gets the length GET would send
    @pytest.mark.parametrize("mode", ["default", "enforce"])
    def test_h1_008_05(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/long", method="HEAD")
        assert r.status == 200
        assert r.getheader("Content-Length") == "3"
        r.read()
        self.assert_next_ok(env, c)
        c.close()
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])

    # drop: the length of the body sent, which is all of it
    def test_h1_008_06(self, env):
        c = self.conn(env)
        r = self.get(env, c, "/cl.py/drop/long")
        assert r.status == 200
        body = r.read()
        assert body.startswith(b"Hel") and len(body) > 3
        assert r.getheader("Content-Length") in (None, str(len(body)))
        self.assert_next_ok(env, c)
        c.close()

    # whether ap_cgilike_drop_cl is set or not, a body that is not chunked
    # (despite "Transfer-Encoding: chunked", along with a Content-Length that
    # is removed) fails the response, unless ap_cgilike_drop_te is set: then
    # it is passed as is
    @pytest.mark.parametrize("mode", ["default", "enforce", "drop", "trust",
                                      "dropte"])
    def test_h1_008_09(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/te")
        if mode == "dropte":
            assert r.status == 200
            assert r.getheader("Content-Length") in (None, "5")
            assert r.read() == b"Hello"
            self.assert_next_ok(env, c)
        elif r.status == 502:
            r.read()
        else:
            # some of the response was sent before the body was read
            assert r.status == 200
            with pytest.raises(http.client.IncompleteRead):
                r.read()
        c.close()
        env.httpd_error_log.ignore_recent(matches=[_TE_INVALID])

    # ap_cgilike_drop_te: not decoded, the Transfer-Encoding is removed and
    # the chunk framing passed as is in the body, whatever the coding (no
    # 502)
    @pytest.mark.parametrize("name", ["chunked", "chunked-gzip",
                                      "chunked-twice"])
    def test_h1_008_35(self, env, name):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/dropte/{name}")
        assert r.status == 200
        assert r.read() == b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n"
        self.assert_next_ok(env, c)
        c.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # the malformed header line of a script is logged in the ScriptLog
    def test_h1_008_26(self, env):
        c = self.conn(env)
        r = self.get(env, c, "/cl.py/default/badhdr")
        assert r.status == 500
        r.read()
        c.close()
        with open(self.script_log(env)) as fd:
            log = fd.read()
        assert "\n%response\nThis is not a header line\n" in log
        env.httpd_error_log.ignore_recent(
            matches=[r".*malformed header from script.*"])

    # by default: a chunked body is decoded (also when its first line comes
    # in two reads)
    @pytest.mark.parametrize("name, expected", [
        ("chunked", b"Hello World"), ("chunked-trailer", b"Hello"),
        ("chunked-split", b"Hello"), ("chunked-ows", b"Hello World"),
        ("chunked-case", b"Hello World"), ("chunked-trailer-ows", b"Hello"),
        ("chunked-trailers-100", b"Hello"),
    ])
    def test_h1_008_20(self, env, name, expected):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/te/{name}")
        assert r.status == 200
        assert r.getheader("Transfer-Encoding") in (None, "chunked")
        assert r.read() == expected
        self.assert_next_ok(env, c)
        c.close()

    # by default: decoded before DEFLATE (PR 68970)
    def test_h1_008_21(self, env):
        if not env.has_shared_module("deflate"):
            pytest.skip("mod_deflate not available")
        c = self.conn(env)
        c.request("GET", "/cl.py/deflate/chunked",
                  headers={"Host": f"cgi.{env.http_tld}",
                           "Accept-Encoding": "gzip"})
        r = c.getresponse()
        assert r.status == 200
        assert r.getheader("Content-Encoding") == "gzip"
        assert gzip.decompress(r.read()) == b"Hello World"
        c.close()

    # by default: data after the last chunk is not sent
    def test_h1_008_22(self, env):
        c = self.conn(env)
        r = self.get(env, c, "/cl.py/te/chunked-excess")
        assert r.status == 200
        assert r.read() == b"Hello"
        c.close()
        env.httpd_error_log.ignore_recent(
            matches=[r".*data after the chunked response body.*"])

    # by default: a chunked body that is invalid after a valid start, or
    # truncated, fails the response
    @pytest.mark.parametrize("name", ["chunked-short", "chunked-bad"])
    def test_h1_008_23(self, env, name):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/te/{name}")
        if r.status == 502:
            r.read()
        else:
            assert r.status == 200
            with pytest.raises(http.client.IncompleteRead):
                r.read()
        c.close()
        env.httpd_error_log.ignore_recent(
            matches=[r".*chunked response body is truncated.*",
                     r".*invalid chunked response body.*"])

    # by default: a Transfer-Encoding that can't be decoded (not
    # "chunked" alone) still gets a 502, logged
    def test_h1_008_24(self, env):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, "/cl.py/te/chunked-gzip")
        assert r.status == 502
        r.read()
        c.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*cannot decode the response's "
            r"Transfer-Encoding: gzip, chunked"), pos, timeout=2)
        env.httpd_error_log.ignore_recent(
            matches=[r".*cannot decode the response's Transfer-Encoding.*"])

    # by default: a repeated Transfer-Encoding, or one with other codings
    # than a single "chunked", gets a 502, logged with the first two values
    @pytest.mark.parametrize("name, values", [
        ("chunked-twice", "chunked, chunked"),
        ("chunked-comma", "chunked, chunked"),
        ("chunked-lines", "gzip, chunked"),
        ("chunked-trail", "chunked,"),
    ])
    def test_h1_008_39(self, env, name, values):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/te/{name}")
        assert r.status == 502
        r.read()
        c.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\].*cannot decode the response's "
            r"Transfer-Encoding: " + re.escape(values) + r"$"),
            pos, timeout=2)
        env.httpd_error_log.ignore_recent(
            matches=[r".*cannot decode the response's Transfer-Encoding.*"])

    # by default: a Transfer-Encoding that can't be decoded does
    # not fail (nor is logged for) a response whose status has no body (a
    # 304 or a 204)
    @pytest.mark.parametrize("name, code", [
        ("notmodte", 304), ("nocontte", 204),
    ])
    def test_h1_008_28(self, env, name, code):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/te/{name}")
        assert r.status == code
        assert r.getheader("Transfer-Encoding") is None
        r.read()
        self.assert_next_ok(env, c)
        c.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # the obsolete ap_trust_cgilike_cl has no effect, whatever its value:
    # the Content-Length is enforced
    @pytest.mark.parametrize("mode", ["trust", "trustdrop"])
    def test_h1_008_07(self, env, mode):
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/long")
        assert r.status == 200
        assert r.getheader("Content-Length") == "3"
        assert r.read() == b"Hel"
        self.assert_next_ok(env, c)
        c.close()
        env.httpd_error_log.ignore_recent(
            matches=[_EXCESS])

    # a redirect, local or to another URL, does not send the script's body:
    # its invalid Content-Length does not fail it (nor is logged)
    @pytest.mark.parametrize("name", ["redirlocal", "redirext"])
    def test_h1_008_34(self, env, name):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/default/{name}")
        if name == "redirlocal":
            # the response of the location, /cl.py/default/exact
            assert r.status == 200
            assert r.getheader("Content-Length") == "5"
            assert r.read() == b"Hello"
        else:
            assert r.status == 302
            assert r.getheader("Location") == "http://example.com/elsewhere"
            r.read()
        self.assert_next_ok(env, c)
        c.close()
        assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))

    # ap_cgilike_strict_head: nothing is sent for HEAD until the body is
    # known: none or one of the Content-Length gets the response, a short or
    # overlong one a 502 (logged), and without the variable they are only
    # logged
    @pytest.mark.parametrize("name, length, failed", [
        ("nobody", "5", False), ("exact", "5", False), ("long", "3", True),
        ("short", "10", True),
    ])
    @pytest.mark.parametrize("mode", ["default", "stricthead"])
    def test_h1_008_36(self, env, mode, name, length, failed):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/{name}", method="HEAD")
        r.read()
        if mode == "stricthead" and failed:
            assert r.status == 502
            assert env.httpd_error_log.wait_for(re.compile(
                r".*\[[^:\]]+:error\]" + _STRICT_HEAD), pos, timeout=2)
        else:
            assert r.status == 200
            assert r.getheader("Content-Length") == length
        self.assert_next_ok(env, c)
        c.close()
        if not failed:
            assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))
        env.httpd_error_log.ignore_recent(
            matches=[_STRICT_HEAD, _EXCESS, _SHORT])

    # ap_cgilike_strict_head: the same for a chunked body (decoded), whose
    # truncation, invalidity or data after its end get a 502
    @pytest.mark.parametrize("name, failed", [
        ("chunked", False), ("chunked-short", True), ("chunked-bad", True),
        ("chunked-excess", True),
    ])
    @pytest.mark.parametrize("mode", ["default", "stricthead"])
    def test_h1_008_38(self, env, mode, name, failed):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/{mode}/{name}", method="HEAD")
        r.read()
        if mode == "stricthead" and failed:
            assert r.status == 502
            assert env.httpd_error_log.wait_for(re.compile(
                r".*\[[^:\]]+:error\].*(chunked response body is truncated"
                r"|invalid chunked response body"
                r"|data after the chunked response body)"), pos, timeout=2)
        else:
            assert r.status == 200
        self.assert_next_ok(env, c)
        c.close()
        if not failed:
            assert not re.search(_WARN_OR_WORSE, self.log_since(env, pos))
        env.httpd_error_log.ignore_recent(
            matches=[r".*chunked response body is truncated.*", _TE_INVALID,
                     r".*data after the chunked response body.*"])

    # by default: a trailer line is checked like a chunk line (ended by a
    # CRLF, with no control character but HTAB), an invalid one fails the
    # response (or a chunk line over the 8190 bytes limit of a line, refused at
    # the limit rather than at a control character after it, a trailer line
    # over it, or more than 100 trailer fields)
    @pytest.mark.parametrize("name, pattern", [
        ("chunked-trailer-lf", _TE_INVALID),
        ("chunked-trailer-cr", _TE_INVALID),
        ("chunked-trailer-ctl", _TE_INVALID),
        ("chunked-longext", r".*No space left on device.*invalid chunked "
                            r"response body.*"),
        ("chunked-trailers-101", r".*No space left on device.*invalid chunked "
                                 r"response body.*"),
        ("chunked-trailer-long", r".*No space left on device.*invalid chunked "
                                 r"response body.*"),
    ])
    def test_h1_008_40(self, env, name, pattern):
        pos = env.httpd_error_log.current_pos()
        c = self.conn(env)
        r = self.get(env, c, f"/cl.py/te/{name}")
        if r.status == 502:
            r.read()
        else:
            assert r.status == 200
            with pytest.raises(http.client.IncompleteRead):
                r.read()
        c.close()
        assert env.httpd_error_log.wait_for(re.compile(
            r".*\[[^:\]]+:error\]" + pattern), pos, timeout=2)
        env.httpd_error_log.ignore_recent(matches=[_TE_INVALID])


# The same with mod_cgi (forking the script itself) in place of mod_cgid
class TestCgiModContentLength(TestCgiContentLength):

    CGI_MODULE = "cgi"
