import os
import pytest

from .env import H2Conf, H2TestEnv


# A per-directory "SSLVerifyClient require" on a virtual host which does not
# ask for a client certificate in the handshake needs a TLS renegotiation
# (TLS <= 1.2), which is not possible on an HTTP/2 connection: every such
# request has to be refused (the stream is reset with HTTP_1_1_REQUIRED).
# That must hold for each request independently of what other streams on the
# same connection are doing at the time, so many concurrent streams without
# a client certificate must all be refused and none may be served.
@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
@pytest.mark.skipif(H2TestEnv.get_ssl_module() != "mod_ssl", reason="only for mod_ssl")
class TestSslVerifyClientConcurrent:

    ROUNDS = 5
    REQUESTS = 5000

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        domain = f"ssl.{env.http_tld}"
        conf = H2Conf(env, extras={
            'base': [
                f"SSLCACertificateFile \"{env.ca.cert_file}\"",
                "H2MinWorkers 8",
                "H2MaxWorkers 16",
            ],
            domain: [
                "Protocols h2 http/1.1",
                "SSLProtocol -all +TLSv1.2",
                "SSLVerifyClient none",
                "<Location /verify-require>",
                "    SSLVerifyClient require",
                "    Require all granted",
                "</Location>",
            ],
        })
        conf.add_vhost(domains=[domain], port=env.https_port)
        conf.install()
        env.mkpath(f"{env.server_dir}/htdocs/verify-require")
        with open(f"{env.server_dir}/htdocs/verify-require/index.html", "w") as f:
            f.write("certificate holders only\n")
        assert env.apache_restart() == 0

    def test_h2_115_01_concurrent_streams_refused(self, env):
        env.require(env.has_h2load(), "h2load not available", dep="h2load",
                    detected=f"tried to run {env.h2load}")
        url = f"{env.https_base_url}/verify-require/index.html"
        served = 0
        done = 0
        for _ in range(self.ROUNDS):
            r = env.run([env.h2load, "-n", str(self.REQUESTS), "-c", "1",
                         "-m", "100", url], debug_log=False)
            assert 0 == r.exit_code, f"{r}"
            r = env.h2load_status(r)
            done += r.results["h2load"]["requests"]["done"]
            served += r.results["h2load"]["status"]["2xx"]
        # all requests were processed, and none of them was served
        assert done == self.ROUNDS * self.REQUESTS
        assert served == 0, f"{served} request(s) served without a client certificate"
