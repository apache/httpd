import os
import re
import socket
import ssl
import time
import pytest

from .env import H2Conf, H2TestEnv


# On an HTTP/2 connection, a fatal TLS error on the master (c1) thread makes
# mod_ssl shut down the TLS connection while a worker thread (c2) may still
# be processing a stream.  The worker reaches the TLS state through the
# master connection's SSLConnRec -- for example for a %{SSL_*}x access-log
# field evaluated at the end of the request -- and must see it unchanged
# until the stream is done.
#
# This test drives a slow stream (h2test-delay, which the worker sleeps in),
# then sends a bogus TLS record so the master thread takes a fatal error
# mid-request.  When the worker reaches log time the delayed request must
# log the connection's real protocol, not "-".
@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
@pytest.mark.skipif(H2TestEnv.get_ssl_module() != "mod_ssl", reason="only for mod_ssl")
class TestSslShutdownRace:

    LOGNAME = "sslrace.log"

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        domain = f"cgi.{env.http_tld}"
        conf = H2Conf(env, extras={
            domain: [
                "Protocols h2 http/1.1",
                "<Location /h2test/delay>",
                "    SetHandler h2test-delay",
                "</Location>",
                # force a read of the master SSL from the worker thread at
                # transaction-log time, after the handler has slept
                'LogFormat "%{SSL_PROTOCOL}x %r" sslrace',
                f'CustomLog "{env.server_dir}/logs/{self.LOGNAME}" sslrace',
            ],
        })
        conf.add_vhost(domains=[domain], port=env.https_port)
        conf.install()
        assert env.apache_restart() == 0

    @staticmethod
    def _frame(ftype, flags, sid, payload):
        return (len(payload).to_bytes(3, 'big') + bytes([ftype, flags])
                + (sid & 0x7fffffff).to_bytes(4, 'big') + payload)

    @staticmethod
    def _hpack_lit(name, value):
        # literal header field without indexing, new name, no Huffman
        return (bytes([0x00, len(name)]) + name.encode()
                + bytes([len(value)]) + value.encode())

    def _bad_record_once(self, env):
        authority = f"cgi.{env.http_tld}"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        raw = socket.create_connection(("127.0.0.1", env.https_port), timeout=5)
        ssock = ctx.wrap_socket(raw, server_hostname=authority)
        try:
            if ssock.selected_alpn_protocol() != "h2":
                pytest.skip("server did not negotiate h2")
            headers = (self._hpack_lit(":method", "GET")
                       + self._hpack_lit(":scheme", "https")
                       + self._hpack_lit(":authority", authority)
                       + self._hpack_lit(":path", "/h2test/delay?2s"))
            ssock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            ssock.sendall(self._frame(0x04, 0, 0, b""))          # SETTINGS
            ssock.sendall(self._frame(0x01, 0x05, 1, headers))   # HEADERS, END_STREAM
            # let the worker get into the handler's 2s sleep
            time.sleep(0.5)
            # send a bogus plaintext TLS record on the socket, below
            # the TLS layer: the master thread's SSL_read sees a protocol
            # violation and takes a fatal error while the worker still runs
            socket.socket.send(ssock, bytes([0x16, 0x03, 0x03, 0x00, 0x04,
                                             0x00, 0x00, 0x00, 0x00]))
            # wait past the handler sleep so the worker reaches log time
            time.sleep(2.5)
        finally:
            try:
                ssock.close()
            except OSError:
                pass

    def test_h2_114_01_shutdown_race(self, env):
        logpath = os.path.join(env.server_dir, "logs", self.LOGNAME)
        before = os.path.getsize(logpath) if os.path.exists(logpath) else 0
        n = 3
        for _ in range(n):
            self._bad_record_once(env)

        # the child must still be running: scan_recent() raises TimeoutError
        # when the marker is absent (good) and returns True when present.
        with pytest.raises(TimeoutError):
            env.httpd_error_log.scan_recent(
                re.compile(r'.*(exit signal|AH00051|AddressSanitizer).*'),
                timeout=2)

        # every delayed request, whose master connection was torn down while
        # the worker slept, must still have logged the connection's real TLS
        # protocol at log time -- i.e. the SSL was kept valid for the worker.
        with open(logpath) as f:
            f.seek(before)
            delay_lines = [ln for ln in f if "/h2test/delay" in ln]
        assert len(delay_lines) == n, f"{delay_lines}"
        for ln in delay_lines:
            assert ln.startswith("TLSv1"), \
                f"worker lost the TLS state mid-stream: {ln!r}"

        # and the server still serves requests
        r = env.curl_get(env.mkurl("https", "cgi", "/alive.json"),
                         options=["--http2"])
        assert r.response, f"{r}"
        assert 200 == r.response["status"]

        # the injected garbage produces expected TLS-level errors in the log
        env.httpd_error_log.ignore_recent(
            lognos=["AH01992", "AH02007", "AH01998"],
            matches=[r'.*SSL library error.*'],
        )
