"""AuthLDAPMaxSubGroupDepth must be rejected at config time when it
is not a whole number in range.  atol() read a non-number as 0,
silently disabling sub-group checking, ignored trailing junk, let a
negative depth through (also disabling sub-groups), and truncated a
value which does not fit the int field, so 4294967297 became 1.
"""

import os

import pytest

from pyhttpd.backport import not_backported

CHANGE = ("gh-1402", "AuthLDAPMaxSubGroupDepth validation")
INVALID = not_backported(*CHANGE)


def configtest(env, lines):
    """Run `httpd -t` on a throwaway config, as in
    test/modules/aaa/test_006_config_errors.py, so the shared package
    server is never disturbed."""
    conf_path = os.path.join(env.gen_dir, "ldap-configtest.conf")
    modules_conf = os.path.join(env.server_conf_dir, "modules.conf")
    with open(conf_path, 'w') as fd:
        fd.write(f'ServerRoot "{env.server_dir}"\n')
        fd.write(f'Include "{modules_conf}"\n')
        fd.write(f'DocumentRoot "{env.server_docs_dir}"\n')
        fd.write(f'Listen {env.http_port2}\n')
        fd.write('<Location />\n')
        for line in lines:
            fd.write(f'    {line}\n')
        fd.write('</Location>\n')
    httpd_bin = os.path.join(env.bin_dir, 'httpd')
    return env.run([httpd_bin, '-t', '-f', conf_path])


class TestLdapConfigErrors:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("ldap"), "mod_ldap not built",
                    dep="mod_ldap")
        env.require(env.has_shared_module("authnz_ldap"),
                    "mod_authnz_ldap not built", dep="mod_authnz_ldap")

    @pytest.mark.parametrize("value", [
        pytest.param("-1", marks=INVALID),
        pytest.param("abc", marks=INVALID),
        pytest.param("5abc", marks=INVALID),
        # truncates to 1 in the int field without validation
        pytest.param("4294967297", marks=INVALID),
        pytest.param("99999999999999999999", marks=INVALID),
        "0",
        "5",
    ])
    def test_ldap_002_max_subgroup_depth(self, env, value):
        r = configtest(env, [f'AuthLDAPMaxSubGroupDepth {value}'])
        if value in ("0", "5"):
            assert r.exit_code == 0, r.stderr
        else:
            assert r.exit_code != 0
            assert "AuthLDAPMaxSubGroupDepth" in r.stderr
