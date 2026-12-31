import datetime
import hashlib
import os
import platform
import re
import subprocess

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pyhttpd.certs import CertificateSpec
from pyhttpd.conf import HttpdConf

# "SSLOpenSSLConfCmd Options KTLS" lets OpenSSL hand the transmit
# direction to the kernel (kernel TLS) once the handshake is done, after
# which mod_ssl passes response data unencrypted to the core output filter
# (and so to sendfile()).
#
# These tests run with and without kernel support: where the kernel or
# OpenSSL cannot do kTLS, OpenSSL keeps encrypting in user space and the
# same requests must still work.  Checks which only make sense when kTLS
# is in use are skipped otherwise.

SIZES = {"10k": 10 * 1024, "100k": 100 * 1024, "1m": 1024 * 1024,
         "5m": 5 * 1024 * 1024}


def _ktls_tx_count():
    """Number of kTLS transmit sessions set up by the kernel so far, or
    None if this platform does not expose it."""
    if platform.system() == "Linux":
        try:
            with open("/proc/net/tls_stat") as f:
                for line in f:
                    name, value = line.split()
                    if name == "TlsTxSw":
                        return int(value)
        except (OSError, ValueError):
            return None
        return None
    if platform.system() == "FreeBSD":
        try:
            out = subprocess.run(
                ["sysctl", "-n", "kern.ipc.tls.stats.enable_calls"],
                capture_output=True, text=True, check=True).stdout
            return int(out.strip())
        except (OSError, ValueError, subprocess.CalledProcessError):
            return None
    return None


class TestKTLS:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1", "ktls")
        os.makedirs(doc_dir, exist_ok=True)
        self.digests = {}
        for name, size in SIZES.items():
            data = os.urandom(size)
            with open(os.path.join(doc_dir, f"{name}.bin"), "wb") as f:
                f.write(data)
            TestKTLS.digests[name] = hashlib.sha256(data).hexdigest()
        # kTLS messages are logged at info level and below; when the
        # kernel cannot take a TLS 1.3 key update, the connection is
        # closed on purpose.
        env.httpd_error_log.add_ignored_matches([
            r'.*kTLS: .*',
            r'.*SSL Library Error.*',
        ])

    digests = {}

    def install(self, env, proto="TLSv1.3", extra=""):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            SSLProtocol -all +{proto}
            SSLOpenSSLConfCmd Options KTLS
            {extra}
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _get(self, env, name, options=None):
        url = env.mkurl("https", "test1", f"/ktls/{name}.bin")
        r = env.curl_get(url, options=options)
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200
        body = r.response["body"]
        assert len(body) == SIZES[name]
        assert hashlib.sha256(body).hexdigest() == TestKTLS.digests[name]
        return r

    @pytest.mark.parametrize("proto", ["TLSv1.3", "TLSv1.2"])
    @pytest.mark.parametrize("name", list(SIZES.keys()))
    def test_ssl_012_01_get_http1(self, env, proto, name):
        self.install(env, proto)
        self._get(env, name, options=["--http1.1"])

    @pytest.mark.parametrize("name", list(SIZES.keys()))
    def test_ssl_012_02_get_http2(self, env, name):
        env.require(env.has_shared_module("http2"), "no mod_http2 available",
                    dep="mod_http2",
                    detected=f"no mod_http2.so in {env.libexec_dir}")
        self.install(env, extra="Protocols h2 http/1.1")
        r = self._get(env, name, options=["--http2"])
        assert r.response["protocol"] == "HTTP/2"

    def test_ssl_012_03_range(self, env):
        self.install(env)
        url = env.mkurl("https", "test1", "/ktls/1m.bin")
        r = env.curl_get(url, options=["--http1.1", "-r", "100000-299999"])
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 206
        assert len(r.response["body"]) == 200000

    def test_ssl_012_04_keepalive(self, env):
        self.install(env)
        urls = [env.mkurl("https", "test1", f"/ktls/{n}.bin")
                for n in ("10k", "1m", "100k", "10k")]
        r = env.curl_raw(urls, options=["--http1.1"])
        assert r.exit_code == 0, r.stderr

    def test_ssl_012_05_ktls_engaged(self, env):
        before = _ktls_tx_count()
        if before is None:
            pytest.skip("no kTLS statistics on this platform")
        self.install(env)
        self._get(env, "1m", options=["--http1.1"])
        after = _ktls_tx_count()
        if after == before:
            pytest.skip("kTLS not used (kernel or OpenSSL without support)")
        assert after > before

    def _keyupdate(self, env, update_requested, extra_cmds=()):
        r = env.run(["openssl", "s_client", "-help"])
        if "-adv" not in (r.stdout + r.stderr):
            pytest.skip("openssl s_client without -adv")
        self.install(env)
        req = (f"GET /ktls/10k.bin HTTP/1.1\r\n"
               f"Host: test1.{env.http_tld}\r\n\r\n")
        cmds = ["{keyup:req}" if update_requested else "{keyup:noreq}"]
        cmds.extend(extra_cmds)
        # s_client handles one {command} per read of its input: pause
        # between them, or the second is sent as application data.
        echo = "; ".join(f"echo '{c}'; sleep 0.5" for c in cmds)
        script = (f"( printf '{req.encode('unicode_escape').decode()}'; "
                  f"sleep 1; {echo}; sleep 1; "
                  f"printf '{req.encode('unicode_escape').decode()}'; sleep 2 )"
                  f" | openssl s_client -adv -connect "
                  f"localhost:{env.https_port} "
                  f"-servername test1.{env.http_tld}")
        p = subprocess.run(["sh", "-c", script], capture_output=True)
        out = p.stdout + p.stderr
        return len(re.findall(rb"HTTP/1\.1 200", p.stdout)), out

    def test_ssl_012_06_keyupdate_not_requested(self, env):
        n, out = self._keyupdate(env, update_requested=False)
        assert n == 2, out

    def test_ssl_012_07_keyupdate_requested(self, env):
        # The server must answer with its own KeyUpdate and switch keys.
        # If the kernel cannot change the transmit key, mod_ssl closes the
        # connection; in no case may the client get a record it cannot
        # decrypt.
        n, out = self._keyupdate(env, update_requested=True)
        assert b"bad record mac" not in out.lower(), out
        assert n in (1, 2), out

    def test_ssl_012_08_keyupdate_then_more(self, env):
        # Another post-handshake message right after a KeyUpdate request
        # makes OpenSSL answer the KeyUpdate inside SSL_read(), before the
        # output filter runs.  The kernel must still never send a record
        # under the old key once the peer expects the new one.
        n, out = self._keyupdate(env, update_requested=True,
                                 extra_cmds=("{keyup:noreq}",))
        assert b"bad record mac" not in out.lower(), out
        assert n in (1, 2), out

    def _ca_bundle(self, env, cn_len, count=260):
        """The test CA plus `count` self-signed CAs whose names are mostly
        0x18 bytes, so that the CertificateRequest listing them is larger
        than one TLS record and a record boundary inside the list most
        likely falls on a 0x18 byte (the KeyUpdate message type)."""
        path = os.path.join(env.gen_dir, f"ktls-ca-bundle-{cn_len}.pem")
        key = ec.generate_private_key(ec.SECP256R1())
        start = datetime.datetime(2026, 1, 1)
        with open(env.ca.cert_file, "rb") as f:
            pem = [f.read()]
        for i in range(count):
            cn = "\x18" * (cn_len - 5) + f"{i:05d}"
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            cert = (x509.CertificateBuilder()
                    .subject_name(name).issuer_name(name)
                    .public_key(key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(start)
                    .not_valid_after(start + datetime.timedelta(days=3650))
                    .add_extension(x509.BasicConstraints(ca=True,
                                                         path_length=None),
                                   critical=True)
                    .sign(key, hashes.SHA256()))
            pem.append(cert.public_bytes(serialization.Encoding.PEM))
        with open(path, "wb") as f:
            f.write(b"".join(pem))
        return path

    # TLS 1.3 post-handshake authentication with many acceptable CA names:
    # the CertificateRequest is split over several records, each sent on
    # the kTLS control path.  A record that merely continues the message
    # must not be taken for a KeyUpdate (which would close a healthy
    # connection), whatever its first byte.  The name length is varied
    # to move the record boundary within the list.
    @pytest.mark.parametrize("cn_len", [64, 60, 56, 52, 48])
    def test_ssl_012_09_pha_large_cert_request(self, env, cn_len):
        doc_dir = os.path.join(env.server_dir, "htdocs", "test1",
                               "ktls-pha")
        os.makedirs(doc_dir, exist_ok=True)
        with open(os.path.join(doc_dir, "index.html"), "w") as f:
            f.write("secret\n")
        self.install(env, extra=f"""
            SSLCACertificateFile "{self._ca_bundle(env, cn_len)}"
            <Location "/ktls-pha">
                SSLVerifyClient require
            </Location>
            """)
        creds = env.ca.issue_cert(
            CertificateSpec(name="ktls-pha-client", client=True))
        url = env.mkurl("https", "test1", "/ktls-pha/index.html")
        r = env.curl_get(url, options=["--http1.1", "--tlsv1.3",
                                       "--cert", creds.cert_file,
                                       "--key", creds.pkey_file])
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200
        assert r.response["body"] == b"secret\n"
