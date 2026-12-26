import datetime
import os
import re

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from pyhttpd.conf import HttpdConf


class TestCaListLeak:

    # BZ 69117: SSLCACertificateFile pointing at a file that parses fine
    # but yields no certificate subjects (here, a CRL instead of a cert
    # bundle) leaked the CA name stack built by ssl_init_FindCAList() on
    # the "Unable to determine list of acceptable CA certificates" error
    # exit, since sk_X509_NAME_num() on a non-NULL empty stack is not < 0.
    @pytest.fixture(scope='class')
    @classmethod
    def empty_ca_file(cls, env):
        now = datetime.datetime.now(datetime.timezone.utc)
        crl = (x509.CertificateRevocationListBuilder()
               .issuer_name(env.ca.certificate.subject)
               .last_update(now)
               .next_update(now + datetime.timedelta(days=1))
               .add_extension(x509.CRLNumber(1), critical=False)
               .sign(env.ca.private_key, hashes.SHA256()))
        fpath = os.path.join(env.server_conf_dir, "bz69117-empty-ca.pem")
        with open(fpath, "wb") as fd:
            fd.write(crl.public_bytes(serialization.Encoding.PEM))
        return fpath

    def test_ssl_013_01(self, env, empty_ca_file):
        assert env.apache_stop() == 0
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
            SSLVerifyClient require
            SSLCACertificateFile "{empty_ca_file}"
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_fail() == 0, f'{env.apachectl_stderr}'
        # confirms this hit ssl_init_ctx_verify()'s "no CA list" error exit
        # rather than failing some other way; the leak itself is caught by
        # the autouse check_error_log() teardown scanning for a
        # LeakSanitizer report in the error log.
        assert env.httpd_error_log.scan_recent(
            re.compile(r'.*AH01896.*'), timeout=5)
