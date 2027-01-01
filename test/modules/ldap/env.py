import inspect
import logging
import os
from typing import List, Optional

from pyhttpd.env import HttpdTestEnv, HttpdTestSetup
from pyhttpd.result import ExecResult

log = logging.getLogger(__name__)


class LdapTestSetup(HttpdTestSetup):

    def __init__(self, env: 'HttpdTestEnv'):
        super().__init__(env=env)
        self.add_source_dir(os.path.dirname(inspect.getfile(LdapTestSetup)))
        # mod_ldap/mod_authnz_ldap need libldap, so they may not have
        # been built; the tests skip when either is absent.
        self.add_optional_modules(["ldap", "authnz_ldap"])


class LdapTestEnv(HttpdTestEnv):

    def __init__(self, pytestconfig=None):
        super().__init__(pytestconfig=pytestconfig)
        self.add_httpd_log_modules(["ldap", "authnz_ldap"])

    def setup_httpd(self, setup: HttpdTestSetup = None):
        super().setup_httpd(setup=LdapTestSetup(env=self))

    def configtest(self, directory_lines: List[str],
                   extra_top_lines: Optional[List[str]] = None
                   ) -> ExecResult:
        """Run `httpd -t` against a minimal, standalone config built from
        the already-generated modules.conf plus `directory_lines` wrapped
        in a <Directory> block over the shared docroot, without touching
        the package's running server."""
        conf_path = os.path.join(self.gen_dir, "ldap-configtest.conf")
        modules_conf = os.path.join(self.server_conf_dir, "modules.conf")
        lines = [
            f'ServerRoot "{self.server_dir}"',
            f'Include "{modules_conf}"',
            f'DocumentRoot "{self.server_docs_dir}"',
            f'Listen {self.http_port2}',
        ]
        if extra_top_lines:
            lines.extend(extra_top_lines)
        lines.append(f'<Directory "{self.server_docs_dir}">')
        lines.extend(f"    {l}" for l in directory_lines)
        lines.append('</Directory>')
        with open(conf_path, 'w') as fd:
            fd.write('\n'.join(lines))
            fd.write('\n')
        httpd_bin = os.path.join(self.bin_dir, 'httpd')
        return self.run([httpd_bin, '-t', '-f', conf_path])
