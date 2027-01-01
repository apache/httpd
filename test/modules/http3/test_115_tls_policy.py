import pytest

from .env import H3Conf

CIPHER = "TLS_AES_256_GCM_SHA384"


class TestTLSPolicy:
    """The TLSv1.3 settings mod_ssl has for a host apply to HTTP/3 too."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        conf = H3Conf(env)
        conf.add_h3_vhost(directives=[
            f"SSLCipherSuite TLSv1.3 {CIPHER}",
            'Header always set X-SSL-Cipher "%{SSL_CIPHER}s"',
        ])
        conf.add_h3_vhost(domain=env.other_domain,
                          directives=["SSLProtocol TLSv1.2"])
        conf.install()
        assert env.apache_restart() == 0
        env.httpd_error_log.ignore_recent(
            matches=[r'.*mod_http3: TLSv1.3 is not enabled for this host.*'])

    def test_h3_115_01_cipher_suite(self, env):
        r = env.h3_client(cipher_suites=[CIPHER]).get("/")
        assert r.status == 200, f"{r}"
        assert r.header("x-ssl-cipher") == CIPHER, f"{r}"

    def test_h3_115_02_other_cipher_suite(self, env):
        with pytest.raises(ConnectionError):
            env.h3_client(cipher_suites=["TLS_AES_128_GCM_SHA256"]).get("/")
        env.httpd_error_log.ignore_recent(
            matches=[r'.*QUIC handshake did not complete.*no shared cipher.*'])

    def test_h3_115_03_no_tls13(self, env):
        assert env.alt_svc() is not None
        assert env.alt_svc(domain=env.other_domain) is None
