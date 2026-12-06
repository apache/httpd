# test private key generation
import os
import re

import pytest

from pyhttpd.backport import skip_not_backported

from .md_cert_util import MDCertUtil
from .md_conf import MDConf
from .md_env import MDTestEnv


class TestPkeys:

    # an RSA key size the config accepts but OpenSSL cannot generate:
    # creating the fallback certificate fails at startup
    @skip_not_backported("gh-NNNN", "mod_md RSA key generation failure")
    def test_md_742_001(self, env, request):
        domain = env.get_request_domain(request)
        conf = MDConf(env)
        conf.add("MDRenewMode manual")
        conf.add("MDPrivateKeys RSA 2147483646")
        conf.add_md([domain])
        conf.add_vhost(domain)
        conf.install()
        assert env.apache_restart() != 0
        assert env.httpd_error_log.scan_recent(
            re.compile(r'.*error generate pkey RSA 2147483646'), timeout=2)
        env.httpd_error_log.ignore_recent(
            lognos = [
                "AH10174"   # make fallback rsa certificate
            ],
            matches = [
                r'.*error generate pkey RSA.*',
            ]
        )
        # leave a server running for the tests which follow
        MDConf(env).install()
        assert env.apache_restart() == 0, f'{env.apachectl_stderr}'

    # the default private key must be usable under the OpenSSL
    # configuration of the system: the server starts and serves the
    # fallback certificate made for it
    def test_md_742_002(self, env, request):
        domain = env.get_request_domain(request)
        conf = MDConf(env)
        conf.add("MDRenewMode manual")
        conf.add_md([domain])
        conf.add_vhost(domain)
        conf.install()
        assert env.apache_restart() == 0, f'{env.apachectl_stderr}'
        cert = env.get_cert(domain)
        assert domain in cert.get_san_list()
        assert cert.same_serial_as(MDCertUtil(env.path_fallback_cert(domain)))

    # under an OpenSSL configuration with a default security level of 3,
    # which accepts no RSA key smaller than 3072 bits, the default RSA
    # key must still be usable
    @pytest.mark.skipif(MDTestEnv.get_ssl_module() != "mod_ssl", reason="only for mod_ssl")
    @pytest.mark.parametrize("pkeys", [None, "MDPrivateKeys RSA"])
    @skip_not_backported("gh-NNNN", "mod_md default RSA key size")
    def test_md_742_003(self, env, request, pkeys):
        cnf = os.path.join(env.gen_dir, 'openssl-seclevel3.cnf')
        with open(cnf, 'w') as fd:
            fd.write("""openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_configuration

[ssl_configuration]
system_default = tls_system_default

[tls_system_default]
CipherString = DEFAULT:@SECLEVEL=3
""")
        domain = env.get_request_domain(request)
        conf = MDConf(env)
        conf.add("MDRenewMode manual")
        if pkeys:
            conf.add(pkeys)
        conf.add_md([domain])
        conf.add_vhost(domain)
        conf.install()
        env.set_httpd_env('OPENSSL_CONF', cnf)
        try:
            assert env.apache_restart() == 0, f'{env.apachectl_stderr}'
            cert = env.get_cert(domain)
            assert cert.same_serial_as(MDCertUtil(env.path_fallback_cert(domain)))
            assert cert.get_key_length() >= 3072
        finally:
            env.set_httpd_env('OPENSSL_CONF', None)
            assert env.apache_restart() == 0, f'{env.apachectl_stderr}'
