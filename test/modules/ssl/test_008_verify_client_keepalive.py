import os

import pytest

from pyhttpd.certs import CertificateSpec
from pyhttpd.conf import HttpdConf

# A per-directory "SSLVerifyClient require" asks the client for a
# certificate after the handshake -- TLSv1.3 Post-Handshake Authentication,
# or a TLSv1.2 renegotiation -- and the request is linked to the
# connection's SSL * while its access checks run, so the verify callback can
# apply the per-directory settings.
#
# test_003 only ever issues one request per connection.  These tests repeat
# post-handshake verifications over a single kept-alive connection, mixed
# with requests which need none, so that linking and unlinking the request
# runs many times on a live connection.


class TestVerifyClientKeepalive:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1", "secure")
        os.makedirs(doc_dir, exist_ok=True)
        with open(os.path.join(doc_dir, "index.html"), "w") as f:
            f.write("secret\n")
        env.httpd_error_log.add_ignored_lognos(
            ["AH02261", "AH02262", "AH02263", "AH10158", "AH10421",
             "AH02225", "AH10373", "AH02040"])
        env.httpd_error_log.add_ignored_matches([
            r'.*SSL Library Error.*',
            r'.*certificate verify failed.*',
        ])

    def install(self, env, proto):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            SSLProtocol -all +{proto}
            SSLCACertificateFile "{env.ca.cert_file}"
            SSLVerifyDepth 5
            <Location "/secure">
                SSLVerifyClient require
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    @staticmethod
    def _statuses(r):
        out = []
        resp = r.response
        while resp:
            out.append(resp["status"])
            resp = resp.get("previous")
        out.reverse()
        return out

    # A client with a valid certificate is verified on each request; several
    # requests to the protected location down one kept-alive connection must
    # all be served, as the request linked to the connection's SSL is set
    # up and torn down between them.
    @pytest.mark.parametrize("proto,version", [("TLSv1.2", "1.2"),
                                               ("TLSv1.3", "1.3")])
    def test_ssl_008_01(self, env, proto, version):
        self.install(env, proto)
        creds = env.ca.issue_cert(
            CertificateSpec(name="perdir-keepalive-client", client=True))
        # One curl invocation, several URLs: curl keeps the connection and
        # reuses it, so each protected request is a fresh post-handshake
        # verification on the same SSL.
        secure = env.mkurl("https", "test1", "/secure/index.html")
        public = env.mkurl("https", "test1", "/index.html")
        urls = [secure, public, secure, secure, public]
        options = ["--http1.1", f"--tlsv{version}", "--tls-max", version,
                   "--cert", creds.cert_file, "--key", creds.pkey_file]
        r = env.curl_raw(urls, options=options)
        assert r.exit_code == 0, f"handshake/keepalive failed: {r.stderr}"
        statuses = self._statuses(r)
        assert statuses == [200] * len(urls), statuses
        # the child is still up and serving after the exchange
        assert env.is_live()

    # A client without a certificate is refused the protected location (the
    # point of the directive); the public resource on the same virtual host
    # is unaffected.  This is the negative control for the above.
    @pytest.mark.parametrize("proto,version", [("TLSv1.2", "1.2"),
                                               ("TLSv1.3", "1.3")])
    def test_ssl_008_02(self, env, proto, version):
        self.install(env, proto)
        r = env.curl_get(env.mkurl("https", "test1", "/secure/index.html"),
                         options=["--http1.1", f"--tlsv{version}",
                                  "--tls-max", version])
        assert not (r.exit_code == 0 and r.response
                    and r.response["status"] == 200), \
            "protected location served without a client certificate"
        r = env.curl_get(env.mkurl("https", "test1", "/index.html"),
                         options=["--http1.1", f"--tlsv{version}",
                                  "--tls-max", version])
        assert r.exit_code == 0 and r.response["status"] == 200, \
            f"public resource not served: {r.stderr}"
