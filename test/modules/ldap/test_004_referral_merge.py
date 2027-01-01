"""mod_ldap (util_ldap) per-directory config: LDAPReferralHopLimit
values must be validated at config time, and the LDAPReferrals /
LDAPReferralHopLimit / LDAPTrustedClientCert settings of an enclosing
section must be inherited by a nested section which sets only some of
them.  Without a dir merger the nested section silently reverts to
the defaults (referrals on, no hop limit, no client certificates).
"""

import pytest

from pyhttpd.backport import not_backported

MERGE = not_backported("gh-1402", "mod_ldap config merging")

# The merge itself is not exercised here: observing it needs a working
# apr_ldap and an LDAP connection to apply the merged referral
# settings to.  What is tested is the config-time validation that
# comes with it.


def _require_ldap(env):
    env.require(env.has_shared_module("ldap"), "mod_ldap not built",
                dep="mod_ldap")


class TestLdapReferralHopLimitConfig:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        _require_ldap(env)

    # Only "5x" is new: the overflowing values already wrapped to a
    # non-positive int through atol() and were rejected.
    @pytest.mark.parametrize("value", [
        pytest.param("5x", marks=MERGE),
        "2147483648",
        "99999999999999999999999",
    ])
    def test_ldap_004_01_hoplimit_garbage_rejected(self, env, value):
        r = env.configtest([f"LDAPReferralHopLimit {value}"])
        assert r.exit_code != 0
        assert "LDAPReferralHopLimit" in r.stderr

    @pytest.mark.parametrize("value", ["0", "-2", "abc"])
    def test_ldap_004_02_hoplimit_nonpositive_rejected(self, env, value):
        r = env.configtest([f"LDAPReferralHopLimit {value}"])
        assert r.exit_code != 0
        assert "LDAPReferralHopLimit" in r.stderr

    def test_ldap_004_03_hoplimit_accepted(self, env):
        r = env.configtest(["LDAPReferralHopLimit 5"])
        assert r.exit_code == 0, r.stderr
