"""mod_ssl_ct remembers the server data (certificate and SCTs) of backends."""
import glob
import os
import shutil
import struct
import time

import pytest

from pyhttpd.certs import CertificateSpec, HttpdTestCA
from pyhttpd.conf import HttpdConf
from pyhttpd.env import HttpdTestEnv


@pytest.mark.skipif(condition=not HttpdTestEnv.has_shared_module("ssl_ct"),
                    reason="mod_ssl_ct was not built")
class TestCTProxy:

    BACKENDS = 3

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        if env.mpm_module not in ("mpm_event", "mpm_worker"):
            pytest.skip("needs a single child process with threads")
        cls.dir = os.path.join(env.gen_dir, 'ct-proxy')
        shutil.rmtree(cls.dir, ignore_errors=True)
        for name in ('scts', 'static', 'audit', 'ca'):
            os.makedirs(os.path.join(cls.dir, name))
        os.chmod(os.path.join(cls.dir, 'audit'), 0o777)
        # an SCT of an unknown log: version, log id, timestamp, no extensions,
        # ecdsa with sha256 and a signature nobody looks at
        with open(os.path.join(cls.dir, 'static', 'log.sct'), 'wb') as fd:
            fd.write(b'\0' + b'L' * 32
                     + struct.pack('!Q', int(time.time() - 3600) * 1000)
                     + b'\0\0' + b'\4\3' + b'\0\4' + b'sign')
        cls.ca = HttpdTestCA.create_root("ct", os.path.join(cls.dir, 'ca'))
        cls.creds = [
            cls.ca.issue_cert(CertificateSpec(domains=[f"ct{i}.{env.http_tld}"]))
            for i in range(cls.BACKENDS)
        ]

    def start(self, env, main_config=(), proxy_config=()):
        conf = HttpdConf(env)
        if "ssl_ct" not in env.static_modules():
            conf.add(f'LoadModule ssl_ct_module "{env.libexec_dir}/mod_ssl_ct.so"')
        conf.add([
            f'CTSCTStorage "{self.dir}/scts"',
            f'CTAuditStorage "{self.dir}/audit"',
            # so that all requests are for the same child
            "StartServers 1",
            "ServerLimit 1",
            "ThreadsPerChild 25",
            "MaxRequestWorkers 25",
            "MinSpareThreads 1",
            "MaxSpareThreads 25",
            "MaxConnectionsPerChild 0",
            "LogLevel ssl_ct:debug",
        ])
        conf.add(list(main_config))
        for creds in self.creds:
            conf.add(f'CTStaticSCTs "{creds.cert_file}" "{self.dir}/static"')
        conf.start_vhost(domains=[f"proxy.{env.http_tld}"], port=env.http_port)
        conf.add([
            "SSLProxyEngine on",
            # the SCTs are sent in the ServerHello
            "SSLProxyProtocol TLSv1.2",
            "SSLProxyVerify none",
            "SSLProxyCheckPeerName off",
            # the name selects the backend
            "ProxyPreserveHost on",
            f"ProxyPass / https://127.0.0.1:{env.https_port}/ disablereuse=on",
        ])
        conf.add(list(proxy_config))
        conf.end_vhost()
        for i, creds in enumerate(self.creds):
            conf.start_vhost(domains=[f"ct{i}.{env.http_tld}"],
                             port=env.https_port, doc_root="htdocs/test1",
                             with_certificates=False)
            conf.add_certificate(creds.cert_file, creds.pkey_file)
            conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0, env.apachectl_stderr

    def get(self, env, backend):
        r = env.curl_get(f"http://ct{backend}.{env.http_tld}:{env.http_port}/")
        return r.response["status"]

    def test_ssl_013_01_seen_once(self, env):
        self.start(env)
        for _ in range(3):
            for i in range(self.BACKENDS):
                assert self.get(env, i) == 200
        assert env.apache_stop() == 0
        # each backend is stored once by a child
        stored = 0
        for fname in glob.glob(os.path.join(self.dir, 'audit', '*.out')):
            with open(fname, 'rb') as fd:
                stored += fd.read().count(b'\0\1\0\2\0\x40')
        assert stored == self.BACKENDS
        env.httpd_error_log.ignore_recent(matches=[r'.*unrecognized log.*'])

    # only the main server is without CT
    def test_ssl_013_02_vhost(self, env):
        self.start(env, main_config=["CTProxyAwareness oblivious"],
                   proxy_config=["CTProxyAwareness aware"])
        assert self.get(env, 0) == 200
        env.httpd_error_log.ignore_recent(matches=[r'.*unrecognized log.*'])
