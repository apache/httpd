import os
import socket
import ssl

import pytest

from pyhttpd.certs import CertificateSpec
from pyhttpd.conf import HttpdConf

# BZ 70411: a client certificate issued by an intermediate CA which the
# client sends in its own chain, but which is not itself configured in
# SSLCACertificateFile (only the root is), verifies fine on a full
# handshake: the intermediate the client just sent is available to build
# the chain there and then.  On a resumed session no verification runs,
# so the depth of the chain has to come from what was noted when it was
# first verified (see test_011, which covers this for a single-level
# chain whose issuer is itself the configured CA).  Here the chain has an
# intermediate the configured CA store cannot supply on its own, so every
# request on the resumed connection used to fail with AH10710 instead of
# being served as it would be on a fresh connection.
MARK = "DEPTH-RESUMED-NOINTERM"
VERSIONS = [("TLSv1.2", ssl.TLSVersion.TLSv1_2),
            ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]
DIRS = ["iopen", "istrict", "ilower"]


def marker(name):
    return f"{MARK}-{name}"


class TestVerifyDepthResumedNoIntermediate:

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
             "AH10373", "AH02018", "AH01630", "AH00128", "AH10710",
             "AH10709"])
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
        # An intermediate the client will present itself, but which is
        # never added to SSLCACertificateFile: the depth of the chain
        # (2: leaf, intermediate, root) can only be known from what the
        # client actually sends, not from the configured CA store alone.
        client_name = "depth-resumed-nointerm-client"
        intermediate = env.ca.issue_cert(CertificateSpec(
            name="depth-resumed-nointerm-ca",
            sub_specs=[CertificateSpec(name=client_name, client=True)]))
        leaf = intermediate.get_first(client_name)
        bundle = os.path.join(env.server_dir, "depth-resumed-nointerm.pem")
        with open(bundle, "wb") as f:
            f.write(leaf.cert_pem)
            f.write(intermediate.cert_pem)
        return leaf, bundle

    @pytest.fixture(autouse=True, params=VERSIONS, ids=[v[0] for v in VERSIONS])
    def _proto(self, env, creds, request):
        proto, version = request.param
        leaf, bundle = creds
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            Protocols http/1.1
            SSLProtocol -all +{proto}
            SSLCACertificateFile "{env.ca.cert_file}"
            LogLevel ssl:debug
            SSLVerifyClient optional
            SSLVerifyDepth 5
            <Location "/istrict">
                SSLVerifyDepth 1
            </Location>
            <Location "/ilower">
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
        ctx.load_cert_chain(bundle, leaf.pkey_file)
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
        body, sess, reused = self._get(env, "/iopen/index.html")
        assert not reused
        assert body.startswith("HTTP/1.1 200") and marker("iopen") in body, \
            body
        assert sess is not None
        body, _, reused = self._get(env, path, session=sess)
        assert reused, "the TLS session was not resumed"
        return body

    # The intermediate the client presented is not in SSLCACertificateFile;
    # a full handshake still verifies it and serves the request.
    def test_ssl_012_01(self, env):
        body, sess, reused = self._get(env, "/iopen/index.html")
        assert not reused
        assert body.startswith("HTTP/1.1 200") and marker("iopen") in body, \
            body

    # BZ 70411: on a resumed session, no verification ran to learn the
    # depth of the chain, and the configured CA store alone cannot
    # rebuild it past the missing intermediate.  This must still be
    # served, exactly as the first request was.
    def test_ssl_012_02(self, env):
        body = self._resumed(env, "/iopen/index.html")
        assert body.startswith("HTTP/1.1 200") and marker("iopen") in body, \
            body

    # The location's depth (1) is lower than the actual chain (2): still
    # refused on a resumed session, intermediate or not. This is the
    # CVE-2026-140065 property the fix must not weaken.
    def test_ssl_012_03(self, env):
        body = self._resumed(env, "/istrict/index.html")
        assert marker("istrict") not in body, body
        assert not body.startswith("HTTP/1.1 200"), body

    # Control: a lower depth which the chain still satisfies is served on
    # a resumed session.
    def test_ssl_012_04(self, env):
        body = self._resumed(env, "/ilower/index.html")
        assert body.startswith("HTTP/1.1 200") and marker("ilower") in body, \
            body
