import os
import socket
import ssl
import time

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

NOT_BACKPORTED = not_backported("gh-1360",
                                "mod_ssl AP_MODE_SPECULATIVE buffered plaintext")


class TestSpeculativeRead:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        cgi_dir = os.path.join(env.server_dir, "htdocs", "test1", "cgi")
        os.makedirs(cgi_dir, exist_ok=True)
        script = os.path.join(cgi_dir, "method.py")
        with open(script, "w") as fd:
            fd.write("#!/usr/bin/env python3\n"
                     "import os\n"
                     "print('Content-Type: text/plain')\n"
                     "print()\n"
                     "print('METHOD=' + os.environ.get('REQUEST_METHOD', ''))\n")
        os.chmod(script, 0o755)
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": """
            HttpProtocolOptions Unsafe
            <Location "/cgi/">
                Options +ExecCGI
                AddHandler cgi-script .py
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    # When a TLS record starts with 1 byte finishing request 1 ('\n') followed
    # by '\rGET ...', ssl_io_input_getline leaves cbuf at inctx->buffer + 1.
    # ap_check_pipeline's 2-byte AP_MODE_SPECULATIVE peek must not overwrite
    # the '\r' at buffer[1] with 'G' (turning '\rGET' into method 'GGET').
    @NOT_BACKPORTED
    def test_ssl_014_01_speculative_no_corrupt(self, env):
        host = f"test1.{env.http_tld}"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_connection(("127.0.0.1", int(env.https_port)),
                                      timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ssock:
                ssock.sendall(f"GET /cgi/method.py HTTP/1.1\r\n"
                              f"Host: {host}\r\n".encode())
                time.sleep(0.05)
                ssock.sendall(f"\n\rGET /cgi/method.py HTTP/1.1\r\n"
                              f"Host: {host}\r\n"
                              f"Connection: close\r\n\r\n".encode())
                data = b""
                while True:
                    chunk = ssock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        env.httpd_error_log.ignore_recent(lognos=["AH03448", "AH00566"])
        assert b"METHOD=GGET" not in data, f"buffered plaintext corrupted: {data!r}"
        assert b"HTTP/1.1 400 " in data, f"expected 400 on bare CR, got: {data!r}"
