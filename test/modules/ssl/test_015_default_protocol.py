import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf


class TestDefaultProtocol:
    """TLSv1 and TLSv1.1 are disabled if SSLProtocol is not set."""

    # OpenSSL 3 and later need security level 0 for TLSv1 and TLSv1.1
    CIPHERS = "DEFAULT:@SECLEVEL=0"

    def _connect(self, env, version, extras=""):
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}":
                f"SSLCipherSuite {self.CIPHERS}\n{extras}",
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        return env.run(args=[
            'openssl', 's_client',
            '-connect', f'localhost:{env.https_port}',
            f'-{version}',
            '-cipher', self.CIPHERS,
        ], intext='')

    @not_backported("gh-1428", "TLSv1 and TLSv1.1 off by default")
    @pytest.mark.parametrize("version", ["tls1", "tls1_1"])
    def test_ssl_015_01_default_refuses(self, env, version):
        env.httpd_error_log.add_ignored_lognos(["AH10373"])
        env.httpd_error_log.add_ignored_matches([r'.*unsupported protocol.*'])
        r = self._connect(env, version)
        assert r.exit_code != 0, f"{version} was accepted: {r.stdout}"

    def test_ssl_015_02_default_accepts_tls12(self, env):
        r = self._connect(env, "tls1_2")
        assert r.exit_code == 0, f"handshake failed: {r.stderr}"

    @pytest.mark.parametrize("version", ["tls1", "tls1_1"])
    def test_ssl_015_03_configured_accepts(self, env, version):
        r = self._connect(env, version, extras="SSLProtocol all -SSLv3\n")
        assert r.exit_code == 0, f"handshake failed: {r.stderr}"
