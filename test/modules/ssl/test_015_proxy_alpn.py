import select
import socket
from threading import Thread

import pytest
from OpenSSL import SSL

from pyhttpd.conf import HttpdConf

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def _recv_exact(conn, sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = conn.recv(n - len(buf))
        except SSL.WantReadError:
            r, _, _ = select.select([sock], [], [], 2.0)
            if not r:
                raise TimeoutError()
            continue
        except SSL.ZeroReturnError:
            raise EOFError()
        if not chunk:
            raise EOFError()
        buf.extend(chunk)
    return bytes(buf)


class _ALPNBackend:

    def __init__(self, cert_file, key_file, selected_alpn: bytes):
        self._ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
        self._ctx.use_certificate_file(cert_file)
        self._ctx.use_privatekey_file(key_file)
        self._ctx.set_alpn_select_callback(lambda conn, protos: selected_alpn)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(4)
        self._sock.settimeout(0.5)
        self.preface_received = False
        self._done = False
        self._thread = Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._done:
            try:
                c, _ = self._sock.accept()
            except socket.timeout:
                continue
            c.setblocking(True)
            conn = SSL.Connection(self._ctx, c)
            conn.set_accept_state()
            try:
                preface = _recv_exact(conn, c, len(H2_PREFACE))
                if preface == H2_PREFACE:
                    self.preface_received = True
                # Empty server SETTINGS frame
                conn.sendall(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                responded = False
                got_settings_ack = False
                while not (responded and got_settings_ack):
                    hdr = _recv_exact(conn, c, 9)
                    flen = int.from_bytes(hdr[0:3], "big")
                    ftype = hdr[3]
                    fflags = hdr[4]
                    sid = int.from_bytes(hdr[5:9], "big") & 0x7FFFFFFF
                    if flen:
                        _recv_exact(conn, c, flen)
                    if ftype == 4:
                        if (fflags & 0x01) == 0:
                            conn.sendall(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00")
                        else:
                            got_settings_ack = True
                    elif ftype == 1 and sid > 0 and not responded:
                        sid_b = sid.to_bytes(4, "big")
                        conn.sendall(
                            b"\x00\x00\x01\x01\x04" + sid_b + b"\x88"
                            + b"\x00\x00\x02\x00\x01" + sid_b + b"ok"
                        )
                        responded = True
                # Keep connection open briefly while mod_proxy_http2 finishes reading
                select.select([c], [], [], 0.2)
                conn.shutdown()
            except (SSL.Error, OSError, EOFError, TimeoutError):
                pass
            finally:
                c.close()

    def stop(self):
        self._done = True
        self._thread.join(timeout=5)
        self._sock.close()


class TestProxyALPNExact:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        for m in ["proxy", "proxy_http2"]:
            env.require(env.has_shared_module(m), f"mod_{m} not available",
                        dep=f"mod_{m}")
        creds = env.get_credentials_for_name(f"test1.{env.http_tld}")[0]
        # "h" is a 1-byte prefix of the proposed "h2" ALPN protocol
        cls._bad = _ALPNBackend(creds.cert_file, creds.pkey_file, b"h")
        cls._good = _ALPNBackend(creds.cert_file, creds.pkey_file, b"h2")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            SSLProxyEngine on
            SSLProxyVerify none
            SSLProxyCheckPeerName off
            SSLProxyCheckPeerCN off
            ProxyPass /alpn-bad/ h2://127.0.0.1:{cls._bad.port}/
            ProxyPass /alpn-good/ h2://127.0.0.1:{cls._good.port}/
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        yield
        cls._bad.stop()
        cls._good.stop()

    def test_ssl_015_01_exact_match_accepted(self, env):
        r = env.curl_get(env.mkurl("https", "test1", "/alpn-good/"))
        assert r.exit_code == 0
        assert r.response["status"] == 200
        assert r.response["body"] == b"ok"
        assert self._good.preface_received

    def test_ssl_015_02_prefix_rejected(self, env):
        r = env.curl_get(env.mkurl("https", "test1", "/alpn-bad/"))
        env.httpd_error_log.ignore_recent(
            lognos=["AH10274", "AH01102", "AH00898", "AH01084", "AH03379"]
        )
        assert r.exit_code == 0
        assert r.response["status"] in (502, 503)
        assert not self._bad.preface_received
