import os
import re
import sys
import pytest

from pyhttpd.certs import CertificateSpec
from .env import H2Conf, H2TestEnv


# mod_ssl request hooks run on an HTTP/2 worker thread against a secondary
# connection (a request stream) which has no SSLConnRec of its own; they fall
# back to the master connection's SSLConnRec and its SSL*, which the master
# thread uses for I/O at the same time. OpenSSL forbids concurrent use of one
# SSL object. These tests pin down the two cases where a request hook
# *modified* that shared state on a secondary connection:
#
#  - a per-directory SSLVerifyDepth lower than the handshake depth made
#    ssl_hook_Access_classic() renegotiate (TLS <= 1.2) from the worker
#    thread, on the master connection's SSL* and filter chain;
#  - FakeBasicAuth cached the client DN on the shared SSLConnRec, allocated
#    from the stream connection's pool rather than the master connection's.
@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
@pytest.mark.skipif(H2TestEnv.get_ssl_module() != "mod_ssl", reason="only for mod_ssl")
class TestSslSecondaryShared:

    TLS12 = ["--tlsv1.2", "--tls-max", "1.2"]

    @pytest.fixture(scope='class')
    def client_creds(self, env):
        return env.ca.issue_cert(
            CertificateSpec(name="c2-shared-client", client=True))

    @staticmethod
    def oneline_dn(creds):
        # the X509_NAME_oneline() form mod_ssl uses for FakeBasicAuth users
        return "".join(f"/{a.rfc4514_attribute_name}={a.value}"
                       for a in creds.subject)

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env, client_creds):
        # the vhost the TLS handshake is done against (SNI)
        sni_domain = f"ssl.{env.http_tld}"
        # a vhost in the same certificate, selected by :authority/Host
        host_domain = f"pad0.{env.http_tld}"
        docs = f"{env.server_dir}/htdocs"
        users = f"{env.gen_dir}/c2-shared.passwd"
        with open(users, "w") as f:
            # the password FakeBasicAuth always supplies ("password"), as a
            # {SHA} hash: unlike crypt(), that validates on every platform
            f.write(f"{self.oneline_dn(client_creds)}:"
                    "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n")
        conf = H2Conf(env, extras={
            'base': [
                f"SSLCACertificateFile \"{env.ca.cert_file}\"",
                f"LoadModule authn_file_module \"{env.libexec_dir}/mod_authn_file.so\"",
                # make renegotiation requests visible (AH02221 is info level)
                "LogLevel ssl:info",
                # let a request select a vhost whose client verification
                # differs from the one handshaken with
                "SSLVHostSNIPolicy insecure",
            ],
            sni_domain: [
                "Protocols h2 http/1.1",
                "SSLVerifyClient require",
                "SSLVerifyDepth 2",
                "<Location /fakebasic>",
                "    SSLOptions +FakeBasicAuth",
                "    AuthType Basic",
                "    AuthName c2",
                "    AuthBasicProvider file",
                f"    AuthUserFile \"{users}\"",
                "    Require valid-user",
                "    Options +ExecCGI",
                "    AddHandler cgi-script .py",
                "</Location>",
            ],
            host_domain: [
                "Protocols h2 http/1.1",
                # weaker verification than the handshake vhost, but with a
                # lower depth: on TLS <= 1.2 this is the one path in
                # ssl_hook_Access_classic() which decided to renegotiate
                # without checking for a secondary connection first.
                "SSLVerifyClient optional",
                "SSLVerifyDepth 1",
            ],
        })
        conf.add_vhost(domains=[sni_domain], port=env.https_port, doc_root=docs)
        conf.add_vhost(domains=[host_domain], port=env.https_port, doc_root=docs)
        conf.install()
        env.mkpath(f"{docs}/depth")
        with open(f"{docs}/depth/index.html", "w") as f:
            f.write("depth\n")
        env.mkpath(f"{docs}/fakebasic")
        # a CGI reporting the authenticated user
        # written here, so not adjusted for Windows as the scripts copied
        # from htdocs are
        shebang = "/usr/bin/env python3"
        if sys.platform == "win32":
            shebang = sys.executable.replace("\\", "/")
        with open(f"{docs}/fakebasic/user.py", "w") as f:
            f.write(f"#!{shebang}\n"
                    "import os\n"
                    "print('Content-Type: text/plain\\n')\n"
                    "print(os.environ.get('REMOTE_USER', ''))\n")
        os.chmod(f"{docs}/fakebasic/user.py", 0o755)
        assert env.apache_restart() == 0

    def _depth_request(self, env, client_creds, options):
        # handshake with the "ssl" vhost (SNI), ask for the "pad0" one
        url = env.mkurl("https", "ssl", "/depth/index.html")
        return env.curl_get(url, options=[
            "-H", f"Host: pad0.{env.http_tld}",
            "--cert", client_creds.cert_file,
            "--key", client_creds.pkey_file] + options)

    # Control: over HTTP/1.1 the client certificate satisfies the lower
    # depth.  Its chain was verified in the handshake, so the request is
    # decided from that and served without a renegotiation (AH02221).
    def test_h2_113_01_depth_h1_reneg(self, env, client_creds):
        r = self._depth_request(env, client_creds, ["--http1.1"] + self.TLS12)
        assert r.response, f"{r}"
        assert 200 == r.response["status"]
        with pytest.raises(TimeoutError):
            env.httpd_error_log.scan_recent(re.compile(r'.*AH02221.*'), timeout=1)

    # A reduced SSLVerifyDepth must not renegotiate on a secondary connection
    # (which would drive a handshake on the master connection's SSL* from the
    # worker thread).  The chain verified in the handshake satisfies the
    # lower depth, so the h2 stream is served as it is; no renegotiation is
    # attempted on the master SSL*.
    def test_h2_113_02_depth_no_reneg(self, env, client_creds):
        r = self._depth_request(env, client_creds, ["--http2"] + self.TLS12)
        assert r.response, f"{r}"
        assert 200 == r.response["status"]
        assert r.response["protocol"] == "HTTP/2", f"{r.response}"
        # a reneg attempt would log AH02221, and fail on the (shared)
        # master SSL* with AH02261.
        with pytest.raises(TimeoutError):
            env.httpd_error_log.scan_recent(
                re.compile(r'.*(AH02221|AH02261).*'), timeout=1)

    # FakeBasicAuth caches the client DN on the (master) connection; it must
    # not be allocated from the secondary connection's pool, which is gone
    # once the stream completes. Every request on the connection has to see
    # the same user.
    @pytest.mark.parametrize("tls", [TLS12, []], ids=["tls12", "tls13"])
    def test_h2_113_03_fakebasic_repeat(self, env, client_creds, tls):
        url = env.mkurl("https", "ssl", "/fakebasic/user.py")
        n = 6
        r = env.curl_raw([url] * n, options=[
            "--http2", "--cert", client_creds.cert_file,
            "--key", client_creds.pkey_file] + tls)
        assert 0 == r.exit_code, f"{r}"
        # every request authenticated as the certificate's DN
        statuses = []
        resp = r.response
        while resp:
            statuses.insert(0, resp["status"])
            resp = resp.get('previous')
        assert [200] * n == statuses, f"{statuses}\n{r}"
        dn = self.oneline_dn(client_creds)
        assert r.stdout.count(dn) == n, f"{r.stdout}"
