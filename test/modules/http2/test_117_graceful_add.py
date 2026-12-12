import os
import re

import pytest

from pyhttpd.backport import skip_not_backported

from .env import H2Conf, H2TestEnv


# mod_http2 added to a running server by a graceful restart: its only
# post_config call of that generation was taken for the startup dry run,
# h2_protocol_init() never ran and every HTTP/2 connection over TLS 1.2
# crashed the child (NULL cipher blacklist in cipher_is_blacklisted()).
@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
@skip_not_backported("gh-1209", "mod_http2 initializes when added by a graceful restart")
class TestGracefulAdd:

    RE_H2_MODULE = re.compile(r'^\s*LoadModule\s+(http2|proxy_http2|h2test)_module\b')
    RE_H2_LINE = re.compile(r'^\s*(H2\w+|Protocols)\b|\b(http2|proxy_http2|h2test):')
    RE_CRASH = re.compile(r'AH00052|Segmentation fault')

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        conf = H2Conf(env)
        conf.add_vhost_test1()
        conf.install()
        modules_conf = os.path.join(env.server_dir, 'conf/modules.conf')
        test_conf = os.path.join(env.server_dir, 'conf/test.conf')
        originals = {}
        for path in [modules_conf, test_conf]:
            with open(path) as fd:
                originals[path] = fd.read()
        yield
        # whatever happened: the full configuration and a server started
        # with it for the tests that follow
        for path, content in originals.items():
            with open(path, 'w') as fd:
                fd.write(content)
        assert env.apache_restart() == 0

    def _write_without_h2(self, env):
        modules_conf = os.path.join(env.server_dir, 'conf/modules.conf')
        test_conf = os.path.join(env.server_dir, 'conf/test.conf')
        with open(modules_conf) as fd:
            modules = [line for line in fd.read().splitlines()
                       if not self.RE_H2_MODULE.match(line)]
        with open(test_conf) as fd:
            lines = []
            for line in fd.read().splitlines():
                if self.RE_H2_LINE.search(line):
                    lines.extend(["<IfModule http2_module>", line, "</IfModule>"])
                else:
                    lines.append(line)
        originals = {}
        for path, content in [(modules_conf, modules), (test_conf, lines)]:
            with open(path) as fd:
                originals[path] = fd.read()
            with open(path, 'w') as fd:
                fd.write('\n'.join(content) + '\n')
        return originals

    def test_h2_117_01(self, env):
        url = env.mkurl("https", "test1", "/alive.json")
        # a server started without mod_http2
        originals = self._write_without_h2(env)
        assert env.apache_restart() == 0
        r = env.curl_get(url, 5)
        assert r.response["status"] == 200
        assert r.response["protocol"] == "HTTP/1.1"
        # mod_http2 added by a graceful restart
        for path, content in originals.items():
            with open(path, 'w') as fd:
                fd.write(content)
        log_pos = env.httpd_error_log.current_pos()
        assert env.apache_reload() == 0
        for tls in ["1.2", "1.3"]:
            r = env.curl_get(url, 5, options=[
                "--http2", f"--tlsv{tls}", "--tls-max", tls
            ])
            assert r.exit_code == 0, f"TLS {tls}: {r}"
            assert r.response["status"] == 200, f"TLS {tls}: {r}"
            assert r.response["protocol"] == "HTTP/2", f"TLS {tls}: {r}"
        with open(env.httpd_error_log.path) as fd:
            fd.seek(log_pos)
            crashes = [line for line in fd.read().splitlines()
                       if self.RE_CRASH.search(line)]
        assert crashes == []
