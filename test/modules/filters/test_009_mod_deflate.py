import re
import socket
from pyhttpd.backport import skip_not_backported
import gzip
import os
import sys

import pytest

from pyhttpd.conf import HttpdConf

class TestModDeflateFilters:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        env.require(env.has_shared_module("deflate"),
                    "mod_deflate not available", dep="mod_deflate",
                    detected=f"no mod_deflate.so in {env.libexec_dir}")
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1")

        gz_dir = os.path.join(doc_dir, "filtertest")
        os.makedirs(gz_dir, exist_ok=True)
        gz_path = os.path.join(gz_dir, "hello.txt.gz")
        with gzip.open(gz_path, "wb") as f:
            f.write(b"Good morning, fellow!")

    def test_filters_009_01(self, env):
        """Without Accept-Encoding: gzip the INFLATE filter decompresses
        the .gz file so the client receives plain text."""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            <Location "/filtertest/">
                AddEncoding x-gzip .gz
                FilterDeclare uncompress
                FilterProvider uncompress INFLATE "%{req:Accept-Encoding} !~ /gzip/"
                FilterChain uncompress
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        url = env.mkurl("http", "test1", "/filtertest/hello.txt.gz")
        r = env.curl_get(url)
        assert r.response, "no response"
        assert r.response["status"] == 200
        # The filter should have decompressed the content.
        ce = r.response["header"].get("content-encoding")
        assert ce is None or "gzip" not in ce, \
            f"expected no gzip Content-Encoding, got: {ce}"
        body = r.response["body"].decode()
        assert "Good morning, fellow!" in body, \
            f"expected decompressed body, got: {body!r}"

    def test_filters_009_02(self, env):
        """With Accept-Encoding: gzip the INFLATE filter is bypassed and the
        file is served compressed; curl --compressed decompresses it."""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            <Location "/filtertest/">
                AddEncoding x-gzip .gz
                FilterDeclare uncompress
                FilterProvider uncompress INFLATE "%{req:Accept-Encoding} !~ /gzip/"
                FilterChain uncompress
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        url = env.mkurl("http", "test1", "/filtertest/hello.txt.gz")
        r = env.curl_get(url, options=[
            "-H", "Accept-Encoding: gzip",
            "--compressed",
        ])
        assert r.response, "no response"
        assert r.response["status"] == 200
        body = r.response["body"].decode()
        assert "Good morning, fellow!" in body, \
            f"expected original content (decompressed by curl), got: {body!r}"

    @pytest.mark.parametrize("body", [False, True], ids=["no-body", "gzip-body"])
    def test_filters_009_03(self, env, body):
        """An input DEFLATE filter inflates the request body only; the
        Content-Encoding of the response must be left alone (PR 66149)."""
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            <Location "/filtertest/">
                AddEncoding x-gzip .gz
                SetInputFilter DEFLATE
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        url = env.mkurl("http", "test1", "/filtertest/hello.txt.gz")
        options = []
        if body:
            # A gzipped body is inflated while it is read and discarded.
            body_path = os.path.join(env.gen_dir, "body_009_03.gz")
            with open(body_path, "wb") as f:
                f.write(gzip.compress(b"request body"))
            options = ["-X", "GET", "-H", "Content-Encoding: gzip",
                       "--data-binary", f"@{body_path}"]
        r = env.curl_get(url, options=options)
        assert r.response, "no response"
        assert r.response["status"] == 200
        assert r.response["header"].get("content-encoding") == "x-gzip"

    @skip_not_backported("gh-1362", "mod_deflate check apr_bucket_read return")
    def test_filters_009_04_inflate_read_error(self, env):
        """A CGI script timing out mid-stream under INFLATE must return the
        read error immediately rather than reusing stale data/len or continuing
        to EOS (AH01401)."""
        cgi_dir = os.path.join(env.server_dir, "htdocs", "test1", "filtertest")
        script = os.path.join(cgi_dir, "stall_gz.py")
        gz_prefix = gzip.compress(b"hello world" * 20)[:14]
        with open(script, "w") as f:
            f.write("#!/usr/bin/env python3\n"
                    "import sys, time\n"
                    "out = sys.stdout.buffer\n"
                    "out.write(b'Content-Type: text/plain\\r\\nContent-Encoding: gzip\\r\\n\\r\\n')\n"
                    f"out.write({gz_prefix!r})\n"
                    "out.flush()\n"
                    "time.sleep(5)\n")
        os.chmod(script, 0o755)
        conf = HttpdConf(env, extras={
            "base": ["MaxMemFree 1"],
            f"test1.{env.http_tld}": """
            <Location "/filtertest/stall_gz.py">
                Options +ExecCGI
                AddHandler cgi-script .py
                SetOutputFilter INFLATE
                <IfModule cgi_module>
                    CGIScriptTimeout 1
                </IfModule>
                <IfModule cgid_module>
                    CGIDScriptTimeout 1
                </IfModule>
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        pos = env.httpd_error_log.current_pos()
        with socket.create_connection(("127.0.0.1", int(env.http_port)),
                                      timeout=4) as sock:
            sock.sendall((f"GET /filtertest/stall_gz.py HTTP/1.1\r\n"
                          f"Host: test1.{env.http_tld}\r\n"
                          f"Connection: close\r\n\r\n").encode())
            while True:
                try:
                    if not sock.recv(4096):
                        break
                except socket.timeout:
                    break
        # Must NOT fall through to EOS validation error AH01401 or abort child
        got_1401 = env.httpd_error_log.wait_for(re.compile(r".*AH01401: .*"),
                                                pos, timeout=0)
        aborted = env.httpd_error_log.wait_for(re.compile(r".*AH00102: .*"),
                                               pos, timeout=0)
        env.httpd_error_log.ignore_recent(lognos=["AH01220", "AH01401", "AH01392"])
        assert not aborted, "child aborted"
        assert not got_1401, "inflate_out_filter ignored apr_bucket_read error and continued to EOS"
