import os

import pytest

from pyhttpd.certs import CertificateSpec
from pyhttpd.conf import HttpdConf

# SSLVerifyDepth can be set per directory.  A request for a directory with a
# lower depth than the one the client certificate was last verified with has
# to have the certificate chain checked again at that lower depth, whether or
# not SSLVerifyClient differs as well: a chain which is too long for the
# directory is refused, one which is short enough is served.
#
# SSLVerifyDepth 0 accepts only a self-signed client certificate, so the
# CA-issued certificate used here satisfies a depth of 5 or 3 and never 0.
SERVED = "DEPTH" + "-" + "SERVED"
VERSIONS = [("TLSv1.2", "1.2"), ("TLSv1.3", "1.3")]


class TestVerifyDepthPerDir:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        for name in ["shallow", "loose", "strict", "lower"]:
            doc_dir = os.path.join(env.server_dir, "htdocs", "test1", name)
            os.makedirs(doc_dir, exist_ok=True)
            with open(os.path.join(doc_dir, "index.html"), "w") as f:
                f.write(f"{SERVED}\n")
        env.httpd_error_log.add_ignored_lognos(
            ["AH02261", "AH02262", "AH02263", "AH10158", "AH10421",
             "AH02225", "AH02224", "AH02039", "AH02040", "AH02276",
             "AH10373"])
        env.httpd_error_log.add_ignored_matches([
            r'.*SSL Library Error.*',
            r'.*certificate verify failed.*',
            r'.*Certificate Chain too long.*',
            r'.*client certificate chain too long.*',
        ])

    @pytest.fixture(scope='class')
    @classmethod
    def creds(cls, env):
        return env.ca.issue_cert(
            CertificateSpec(name="perdir-depth-client", client=True))

    def install(self, env, proto, vhost_conf, protocols="http/1.1"):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            Protocols {protocols}
            SSLProtocol -all +{proto}
            SSLCACertificateFile "{env.ca.cert_file}"
            {vhost_conf}
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    # The virtual host verifies the client certificate in the handshake.
    def install_vhost_require(self, env, proto, protocols="http/1.1"):
        self.install(env, proto, """
            SSLVerifyClient require
            SSLVerifyDepth 5
            <Location "/shallow">
                SSLVerifyDepth 0
            </Location>
            <Location "/lower">
                SSLVerifyDepth 3
            </Location>
            """, protocols)

    # Only the locations ask for a client certificate.
    def install_locations(self, env, proto):
        self.install(env, proto, """
            <Location "/loose">
                SSLVerifyClient require
                SSLVerifyDepth 5
            </Location>
            <Location "/strict">
                SSLVerifyClient require
                SSLVerifyDepth 0
            </Location>
            <Location "/lower">
                SSLVerifyClient require
                SSLVerifyDepth 3
            </Location>
            """)

    @staticmethod
    def _get(env, creds, version, paths, http="--http1.1"):
        # One curl invocation: several paths are requested in order over
        # the one connection.
        urls = [env.mkurl("https", "test1", p) for p in paths]
        r = env.curl_raw(urls, options=[
            http, f"--tlsv{version}", "--tls-max", version,
            "--cert", creds.cert_file, "--key", creds.pkey_file])
        statuses = []
        resp = r.response
        while resp:
            statuses.insert(0, resp["status"])
            resp = resp.get("previous")
        return r, statuses

    @staticmethod
    def _body(r):
        return r.stdout if isinstance(r.stdout, str) else "".join(r.stdout)

    # The certificate satisfies the virtual host's own depth.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_009_01(self, env, creds, proto, version):
        self.install_vhost_require(env, proto)
        r, statuses = self._get(env, creds, version, ["/index.html"])
        assert r.exit_code == 0 and statuses == [200], f"{r.stderr}"

    # A location which only lowers the depth is not served to a certificate
    # with a longer chain, on the first request of a connection.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_009_02(self, env, creds, proto, version):
        self.install_vhost_require(env, proto)
        r, statuses = self._get(env, creds, version, ["/shallow/index.html"])
        assert r.exit_code != 0 or statuses == [403], f"{statuses} {r.stderr}"
        assert SERVED not in self._body(r)

    # A location which lowers the depth to one the certificate still
    # satisfies is served, before and after other requests on the
    # connection.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_009_03(self, env, creds, proto, version):
        self.install_vhost_require(env, proto)
        paths = ["/lower/index.html", "/index.html", "/lower/index.html"]
        r, statuses = self._get(env, creds, version, paths)
        assert r.exit_code == 0 and statuses == [200] * 3, \
            f"{statuses} {r.stderr}"
        assert self._body(r).count(SERVED) == 2

    # The depth a certificate was verified with for one location does not
    # carry over to a location with a lower depth requested later on the
    # same connection.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_009_04(self, env, creds, proto, version):
        self.install_locations(env, proto)
        paths = ["/loose/index.html", "/strict/index.html"]
        r, statuses = self._get(env, creds, version, paths)
        # either the connection fails at the second request, or it is
        # answered with 403; only the first response body is delivered
        assert r.exit_code != 0 or statuses == [200, 403], \
            f"{statuses} {r.stderr}"
        assert self._body(r).count(SERVED) == 1

    # ... while one with a lower depth the certificate satisfies is served,
    # in either order.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    @pytest.mark.parametrize("paths", [
        ["/loose/index.html", "/lower/index.html", "/loose/index.html"],
        ["/lower/index.html", "/loose/index.html", "/lower/index.html"],
    ], ids=["loose-first", "lower-first"])
    def test_ssl_009_05(self, env, creds, proto, version, paths):
        self.install_locations(env, proto)
        r, statuses = self._get(env, creds, version, paths)
        assert r.exit_code == 0 and statuses == [200] * 3, \
            f"{statuses} {r.stderr}"
        assert self._body(r).count(SERVED) == 3

    # Over HTTP/2 the certificate cannot be asked for again, so the request
    # for the location with the lower depth is not served there either.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_009_06(self, env, creds, proto, version):
        env.require(env.has_shared_module("http2"), "no mod_http2 available",
                    dep="mod_http2",
                    detected=f"no mod_http2.so in {env.libexec_dir}")
        self.install_vhost_require(env, proto, protocols="h2 http/1.1")
        r, statuses = self._get(env, creds, version, ["/index.html"],
                                http="--http2")
        assert r.exit_code == 0 and statuses == [200], f"{r.stderr}"
        assert r.response["protocol"] == "HTTP/2", f"{r.response}"
        paths = ["/index.html", "/shallow/index.html"]
        r, statuses = self._get(env, creds, version, paths, http="--http2")
        assert r.exit_code != 0 or statuses == [200, 403], \
            f"{statuses} {r.stderr}"
        assert SERVED not in self._body(r)
