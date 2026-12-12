import os
import re

import pytest

from pyhttpd.certs import CertificateSpec
from pyhttpd.conf import HttpdConf

# Further cases for a per-directory SSLVerifyDepth lower than the depth the
# client certificate was verified with (see test_009): the location reached
# through an internal redirect, the optional verify modes, a quick
# renegotiation (SSLOptions +OptRenegotiate), HTTP/2, a request with a
# body, and a location with a depth but no client verification at all.
#
# SSLVerifyDepth 0 accepts only a self-signed client certificate, so the
# CA-issued certificate used here satisfies a depth of 5 or 3 and never 0.
MARK = "DEPTH" + "-" + "REVIEW"
VERSIONS = [("TLSv1.2", "1.2"), ("TLSv1.3", "1.3")]
DIRS = ["rshallow", "rloose", "rstrict", "rlower", "ropen", "rdir",
        "rrewrite"]


def marker(name):
    return f"{MARK}-{name}"


class TestVerifyDepthReview:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        for name in DIRS:
            doc_dir = os.path.join(env.server_dir, "htdocs", "test1", name)
            os.makedirs(doc_dir, exist_ok=True)
            if name not in ["rdir", "rrewrite"]:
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
        ])

    @pytest.fixture(scope='class')
    @classmethod
    def creds(cls, env):
        return env.ca.issue_cert(
            CertificateSpec(name="perdir-depth-review", client=True))

    def install(self, env, proto, vhost_conf, protocols="http/1.1"):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            Protocols {protocols}
            SSLProtocol -all +{proto}
            SSLCACertificateFile "{env.ca.cert_file}"
            LogLevel ssl:debug
            {vhost_conf}
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def install_vhost(self, env, proto, mode="require", extra="",
                      protocols="http/1.1"):
        self.install(env, proto, f"""
            SSLVerifyClient {mode}
            SSLVerifyDepth 5
            <Location "/rshallow">
                SSLVerifyDepth 0
            </Location>
            <Location "/rlower">
                SSLVerifyDepth 3
            </Location>
            {extra}
            """, protocols)

    @staticmethod
    def _curl(env, creds, version, paths, http="--http1.1", options=None):
        urls = [env.mkurl("https", "test1", p) for p in paths]
        args = [http, f"--tlsv{version}", "--tls-max", version]
        if creds:
            args += ["--cert", creds.cert_file, "--key", creds.pkey_file]
        r = env.curl_raw(urls, options=args + (options or []))
        responses = []
        resp = r.response
        while resp:
            responses.insert(0, resp)
            resp = resp.get("previous")
        return r, responses

    @staticmethod
    def _body(r):
        return r.stdout if isinstance(r.stdout, str) else "".join(r.stdout)

    # The location with the lower depth is reached by an internal redirect
    # from a request for somewhere else: an ErrorDocument, a DirectoryIndex
    # and a per-directory RewriteRule.  Its content must not be delivered
    # to a certificate with a longer chain than it allows.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    @pytest.mark.parametrize("path", ["/rmissing", "/rdir/", "/rrewrite/x"],
                             ids=["errordocument", "directoryindex",
                                  "rewrite"])
    def test_ssl_010_01(self, env, creds, proto, version, path):
        docs = os.path.join(env.server_dir, "htdocs", "test1")
        self.install_vhost(env, proto, extra=f"""
            ErrorDocument 404 /rshallow/index.html
            <Location "/rdir">
                DirectoryIndex /rshallow/index.html
            </Location>
            <Directory "{docs}/rrewrite">
                RewriteEngine on
                RewriteRule ^ /rshallow/index.html [L]
            </Directory>
            """)
        r, _ = self._curl(env, creds, version, [path])
        assert marker("rshallow") not in self._body(r), f"{r}"

    # Control for the above: the same redirects to a location the
    # certificate satisfies are served.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    @pytest.mark.parametrize("path", ["/rmissing", "/rdir/", "/rrewrite/x"],
                             ids=["errordocument", "directoryindex",
                                  "rewrite"])
    def test_ssl_010_02(self, env, creds, proto, version, path):
        docs = os.path.join(env.server_dir, "htdocs", "test1")
        self.install_vhost(env, proto, extra=f"""
            ErrorDocument 404 /rlower/index.html
            <Location "/rdir">
                DirectoryIndex /rlower/index.html
            </Location>
            <Directory "{docs}/rrewrite">
                RewriteEngine on
                RewriteRule ^ /rlower/index.html [L]
            </Directory>
            """)
        r, _ = self._curl(env, creds, version, [path])
        assert r.exit_code == 0, f"{r.stderr}"
        assert marker("rlower") in self._body(r), f"{r}"

    # The virtual host asks for a certificate without requiring one.  The
    # location which lowers the depth is still not served to a certificate
    # with a longer chain.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    @pytest.mark.parametrize("mode", ["optional", "optional_no_ca"])
    def test_ssl_010_03(self, env, creds, proto, version, mode):
        self.install_vhost(env, proto, mode=mode)
        r, responses = self._curl(env, creds, version, ["/index.html"])
        assert r.exit_code == 0 and responses[0]["status"] == 200, \
            f"{r.stderr}"
        r, _ = self._curl(env, creds, version, ["/rshallow/index.html"])
        assert marker("rshallow") not in self._body(r), f"{r}"

    # Quick renegotiation (TLS <= 1.2 only): the certificate given for one
    # location is verified again without a handshake for a later one.  That
    # has to apply the later location's depth.
    def test_ssl_010_04(self, env, creds):
        self.install(env, "TLSv1.2", """
            <Location "/rloose">
                SSLVerifyClient require
                SSLVerifyDepth 5
            </Location>
            <Location "/rstrict">
                SSLOptions +OptRenegotiate
                SSLVerifyClient require
                SSLVerifyDepth 0
            </Location>
            """)
        paths = ["/rloose/index.html", "/ropen/index.html",
                 "/rstrict/index.html"]
        r, _ = self._curl(env, creds, "1.2", paths)
        body = self._body(r)
        assert marker("rloose") in body and marker("ropen") in body, f"{r}"
        assert marker("rstrict") not in body, f"{r}"

    # HTTP/2: a location with a lower depth which the certificate satisfies.
    # The certificate cannot be asked for again on HTTP/2, so this records
    # whether such a location can be used over HTTP/2 at all.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_010_05(self, env, creds, proto, version):
        env.require(env.has_shared_module("http2"), "no mod_http2 available",
                    dep="mod_http2",
                    detected=f"no mod_http2.so in {env.libexec_dir}")
        self.install_vhost(env, proto, protocols="h2 http/1.1")
        r, responses = self._curl(env, creds, version, ["/rlower/index.html"],
                                  http="--http2")
        assert r.exit_code == 0, f"{r.stderr}"
        assert responses[-1]["status"] == 200, f"{responses}"
        assert responses[-1]["protocol"] == "HTTP/2", \
            f"served over {responses[-1]['protocol']}, not HTTP/2"

    # HTTP/2: a refused stream for the location with the too-low depth
    # leaves nothing behind which lets a later stream through.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_010_06(self, env, creds, proto, version):
        env.require(env.has_shared_module("http2"), "no mod_http2 available",
                    dep="mod_http2",
                    detected=f"no mod_http2.so in {env.libexec_dir}")
        self.install_vhost(env, proto, protocols="h2")
        paths = ["/index.html"] + ["/rshallow/index.html"] * 3
        r, _ = self._curl(env, creds, version, paths, http="--http2")
        assert marker("rshallow") not in self._body(r), f"{r}"

    # A request body larger than SSLRenegBufferSize (128k by default) for a
    # location which only lowers the depth, to one the certificate
    # satisfies, is not refused for its size.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_010_07(self, env, creds, proto, version):
        self.install_vhost(env, proto)
        fpath = os.path.join(env.gen_dir, "depth-review-body")
        with open(fpath, "w") as f:
            f.write("x" * (300 * 1024))
        r, responses = self._curl(env, creds, version, ["/rlower/index.html"],
                                  options=["--data-binary", f"@{fpath}"])
        assert responses, f"{r.stderr}"
        assert responses[-1]["status"] != 413, f"{responses[-1]['status']}"

    # No client verification at all: a per-directory SSLVerifyDepth must
    # not cause a renegotiation or post-handshake authentication.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_010_08(self, env, proto, version):
        self.install(env, proto, """
            <Location "/rlower">
                SSLVerifyDepth 3
            </Location>
            """)
        r, responses = self._curl(env, None, version, ["/rlower/index.html"])
        assert r.exit_code == 0 and responses[-1]["status"] == 200, \
            f"{r.stderr}"
        with pytest.raises(TimeoutError):
            env.httpd_error_log.scan_recent(
                re.compile(r'.*(AH02221|AH10129|AH02260).*'), timeout=1)

    # Alternating locations on one connection: the location with the
    # too-low depth is refused every time, whatever was verified before.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    def test_ssl_010_09(self, env, creds, proto, version):
        self.install(env, proto, """
            <Location "/rloose">
                SSLVerifyClient require
                SSLVerifyDepth 5
            </Location>
            <Location "/rlower">
                SSLVerifyClient require
                SSLVerifyDepth 3
            </Location>
            <Location "/rstrict">
                SSLVerifyClient require
                SSLVerifyDepth 0
            </Location>
            """)
        paths = ["/rloose/index.html", "/rlower/index.html",
                 "/rloose/index.html", "/rstrict/index.html",
                 "/rloose/index.html", "/rstrict/index.html"]
        r, _ = self._curl(env, creds, version, paths)
        body = self._body(r)
        assert marker("rloose") in body and marker("rlower") in body, f"{r}"
        assert marker("rstrict") not in body, f"{r}"

    # The virtual host asks for a certificate without requiring one and
    # the client sends none: there is nothing to check against the lower
    # depth, so the location is served, with no renegotiation or
    # post-handshake authentication, over HTTP/1.1 and HTTP/2.
    @pytest.mark.parametrize("proto,version", VERSIONS)
    @pytest.mark.parametrize("mode", ["optional", "optional_no_ca"])
    @pytest.mark.parametrize("http", ["--http1.1", "--http2"])
    def test_ssl_010_10(self, env, proto, version, mode, http):
        if http == "--http2":
            env.require(env.has_shared_module("http2"),
                        "no mod_http2 available", dep="mod_http2",
                        detected=f"no mod_http2.so in {env.libexec_dir}")
        self.install_vhost(env, proto, mode=mode, protocols="h2 http/1.1")
        r, responses = self._curl(env, None, version,
                                  ["/rshallow/index.html"], http=http)
        assert r.exit_code == 0 and responses[-1]["status"] == 200, \
            f"{r.stderr} {responses}"
        assert marker("rshallow") in self._body(r), f"{r}"
        if http == "--http2":
            assert responses[-1]["protocol"] == "HTTP/2", \
                f"served over {responses[-1]['protocol']}, not HTTP/2"
        with pytest.raises(TimeoutError):
            env.httpd_error_log.scan_recent(
                re.compile(r'.*(AH02221|AH10129|AH02260).*'), timeout=1)
