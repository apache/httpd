import os
import socket
import ssl

import pytest

from pyhttpd.certs import CertificateSpec
from pyhttpd.conf import HttpdConf

# A per-directory SSLVerifyDepth lower than the virtual host's, on a
# connection which resumed an earlier TLS session (see test_009 and
# test_010 for the same on a full handshake).  The client certificate of
# a resumed session comes from that session and is not verified in the
# handshake, so the depth of its chain has to be established some other
# way before a location with a lower depth is served.
#
# SSLVerifyDepth 0 accepts only a self-signed client certificate, so the
# CA-issued certificate used here satisfies a depth of 5 or 3 and never 0.
MARK = "DEPTH" + "-" + "RESUMED"
VERSIONS = [("TLSv1.2", ssl.TLSVersion.TLSv1_2),
            ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]
DIRS = ["sopen", "sstrict", "slower"]


def marker(name):
    return f"{MARK}-{name}"


class TestVerifyDepthResumed:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        for name in DIRS:
            doc_dir = os.path.join(env.server_dir, "htdocs", "test1", name)
            os.makedirs(doc_dir, exist_ok=True)
            with open(os.path.join(doc_dir, "index.html"), "w") as f:
                f.write(f"{marker(name)}\n")
        env.httpd_error_log.add_ignored_lognos(
            ["AH02261", "AH02262", "AH02263", "AH10158", "AH10421",
             "AH02225", "AH02224", "AH02039", "AH02040", "AH02276",
             "AH10373", "AH02018", "AH01630", "AH00128"])
        env.httpd_error_log.add_ignored_matches([
            r'.*SSL Library Error.*',
            r'.*certificate verify failed.*',
            r'.*Certificate Chain too long.*',
            r'.*client certificate chain too long.*',
            r'.*certificate chain could not be determined.*',
        ])

    @pytest.fixture(scope='class')
    @classmethod
    def creds(cls, env):
        return env.ca.issue_cert(
            CertificateSpec(name="perdir-depth-resumed", client=True))

    @pytest.fixture(autouse=True, params=VERSIONS, ids=[v[0] for v in VERSIONS])
    def _proto(self, env, creds, request):
        proto, version = request.param
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            Protocols http/1.1
            SSLProtocol -all +{proto}
            SSLCACertificateFile "{env.ca.cert_file}"
            LogLevel ssl:debug
            SSLVerifyClient require
            SSLVerifyDepth 5
            <Location "/sstrict">
                SSLVerifyDepth 0
            </Location>
            <Location "/slower">
                SSLVerifyDepth 3
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.load_verify_locations(env.ca.cert_file)
        ctx.load_cert_chain(creds.cert_file, creds.pkey_file)
        if version == ssl.TLSVersion.TLSv1_3:
            # answer a certificate request made after the handshake
            ctx.post_handshake_auth = True
        self.ctx = ctx

    def _get(self, env, path, session=None):
        """One request on a new connection, which resumes *session* if
        given.  Returns (response, session, whether a session was
        resumed); the response is whatever arrived before the connection
        ended, cleanly or not."""
        host = f"test1.{env.http_tld}"
        data = b""
        with socket.create_connection(("127.0.0.1", int(env.https_port)),
                                      timeout=10) as raw:
            tls = self.ctx.wrap_socket(raw, server_hostname=host,
                                       session=session)
            reused = tls.session_reused
            try:
                tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                            "Connection: close\r\n\r\n".encode())
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except (ssl.SSLError, OSError):
                pass
            # read after the response: a TLSv1.3 session only exists once
            # the server's ticket has been received
            sess = tls.session
            try:
                tls.close()
            except (ssl.SSLError, OSError):
                pass
        return data.decode("latin-1"), sess, reused

    def _resumed(self, env, path):
        """A request for *path* on a connection which resumed the session
        of an earlier one, on which a location without a depth of its own
        was served."""
        body, sess, reused = self._get(env, "/sopen/index.html")
        assert not reused
        assert body.startswith("HTTP/1.1 200") and marker("sopen") in body, \
            body
        assert sess is not None
        body, _, reused = self._get(env, path, session=sess)
        assert reused, "the TLS session was not resumed"
        return body

    # The location's depth is lower than the certificate's chain: not
    # served on a resumed session either.
    def test_ssl_011_01(self, env):
        body = self._resumed(env, "/sstrict/index.html")
        assert marker("sstrict") not in body, body
        assert not body.startswith("HTTP/1.1 200"), body

    # Control: a lower depth which the certificate satisfies is served on
    # a resumed session.
    def test_ssl_011_02(self, env):
        body = self._resumed(env, "/slower/index.html")
        assert body.startswith("HTTP/1.1 200") and marker("slower") in body, \
            body

    # Control: the location without a depth of its own is served on a
    # resumed session.
    def test_ssl_011_03(self, env):
        body = self._resumed(env, "/sopen/index.html")
        assert body.startswith("HTTP/1.1 200") and marker("sopen") in body, \
            body
