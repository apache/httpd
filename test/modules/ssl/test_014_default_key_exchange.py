import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


class TestDefaultKeyExchange:
    """RSA and DHE key exchange are disabled if SSLCipherSuite is not set."""

    def _connect(self, env, cipher, extras=""):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"SSLProtocol TLSv1.2\n{extras}",
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        return env.run(args=[
            'openssl', 's_client',
            '-connect', f'localhost:{env.https_port}',
            '-tls1_2',
            '-cipher', cipher,
        ], intext='')

    @not_backported("gh-1425", "RSA and DHE key exchange off by default")
    @pytest.mark.parametrize("cipher", [
        "AES256-GCM-SHA384",
        "DHE-RSA-AES256-GCM-SHA384",
    ])
    def test_ssl_014_01_default_refuses(self, env, cipher):
        env.httpd_error_log.add_ignored_lognos(["AH10373"])
        env.httpd_error_log.add_ignored_matches([r'.*no shared cipher.*'])
        r = self._connect(env, cipher)
        assert r.exit_code != 0, f"{cipher} was accepted: {r.stdout}"

    def test_ssl_014_02_default_accepts_ecdhe(self, env):
        r = self._connect(env, "ECDHE-RSA-AES256-GCM-SHA384")
        assert r.exit_code == 0, f"handshake failed: {r.stderr}"

    @pytest.mark.parametrize("cipher", [
        "AES256-GCM-SHA384",
        "DHE-RSA-AES256-GCM-SHA384",
    ])
    def test_ssl_014_03_configured_accepts(self, env, cipher):
        r = self._connect(env, cipher, extras="SSLCipherSuite DEFAULT\n")
        assert r.exit_code == 0, f"handshake failed: {r.stderr}"
