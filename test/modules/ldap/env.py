import inspect
import logging
import os

from pyhttpd.cmodules import ensure_built
from pyhttpd.env import HttpdTestEnv, HttpdTestSetup

log = logging.getLogger(__name__)


class LdapTestSetup(HttpdTestSetup):

    def __init__(self, env: 'HttpdTestEnv'):
        super().__init__(env=env)
        self.add_source_dir(os.path.dirname(inspect.getfile(LdapTestSetup)))
        # mod_ldap/mod_authnz_ldap need libldap, so they may not have
        # been built; the tests skip when either is absent.
        self.add_optional_modules(["ldap", "authnz_ldap"])

    def make(self):
        super().make()
        self._add_ldaptest()

    def _add_ldaptest(self):
        """Load mod_ldaptest (PR63305): it simulates a destroyed LDAP
        cache mutex on demand. Skipped when mod_ldap itself is not part
        of this build, same as the module's own #if APR_HAS_LDAP guard.
        """
        if not self.env.has_shared_module("ldap"):
            log.debug("mod_ldap not built, not building/loading mod_ldaptest")
            return

        module_dir = self.env.test_modules_dir
        if not self.env.isWindows:
            local_dir = os.path.dirname(inspect.getfile(LdapTestSetup))
            try:
                ensure_built(os.path.join(local_dir, 'mod_ldaptest'), 'ldaptest',
                             self.env.apxs)
            except RuntimeError as e:
                log.error(f"compiling mod_ldaptest failed: {e}")
                raise Exception(f"compiling mod_ldaptest failed: {e}")
            module_dir = f"{local_dir}/mod_ldaptest/.libs"

        modules_conf = os.path.join(self.env.server_dir, 'conf/modules.conf')
        with open(modules_conf, 'a') as fd:
            fd.write(f"LoadModule ldaptest_module   \"{module_dir}/mod_ldaptest.so\"\n")


class LdapTestEnv(HttpdTestEnv):

    def __init__(self, pytestconfig=None):
        super().__init__(pytestconfig=pytestconfig)
        self.add_httpd_log_modules(["ldap", "authnz_ldap", "ldaptest"])

    @property
    def has_ldap_modules(self) -> bool:
        return (self.has_shared_module("ldap")
                and self.has_shared_module("authnz_ldap"))

    def setup_httpd(self, setup: HttpdTestSetup = None):
        super().setup_httpd(setup=LdapTestSetup(env=self))
