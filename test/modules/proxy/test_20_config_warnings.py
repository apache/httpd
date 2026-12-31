"""Startup warnings for ProxyPassMatch/ProxyPass constructions that let
request data end up directly after the authority of the target URL,
where a capture or suffix starting with '@' would turn the configured
backend into userinfo and change the effective backend host. The
configurations are accepted (warning only, for compatibility), so
these check `httpd -t` output against a throwaway config and leave
the shared package server alone.
"""

import pytest

from pyhttpd.backport import not_backported

WARN = not_backported("gh-1398", "mod_proxy startup warnings")
MATCH_WARNING = "substitution directly after the authority"
SLASH_WARNING = "has a trailing slash but the target has no path"


class TestProxyConfigWarnings:

    # a substitution directly after the authority: the capture is not
    # required to start with '/', so it can start with '@otherhost'
    @WARN
    @pytest.mark.parametrize("directive", [
        'ProxyPassMatch "^/app(.*)$" "http://127.0.0.1:18081$1"',
        'ProxyPass ~ "^/app(.*)$" "http://127.0.0.1:18081$1"',
    ])
    def test_proxy_20_001_match_substitution_after_authority(self, env,
                                                             directive):
        r = env.configtest([directive])
        assert r.exit_code == 0, r.stderr
        assert MATCH_WARNING in r.stderr

    # requiring '/' before the substitution, or a capture that
    # always starts with '/', keeps the authority fixed
    @pytest.mark.parametrize("directive", [
        'ProxyPassMatch "^/app/(.*)$" "http://127.0.0.1:18081/$1"',
        r'ProxyPassMatch "^(/.*\.gif)$" "http://127.0.0.1:18081$1"',
    ])
    def test_proxy_20_002_match_substitution_after_slash(self, env,
                                                         directive):
        r = env.configtest([directive])
        assert r.exit_code == 0, r.stderr
        assert MATCH_WARNING not in r.stderr
        assert SLASH_WARNING not in r.stderr

    # a trailing slash on the local path with no path on the target
    # appends the request suffix directly after the authority, with
    # or without nocanon
    @WARN
    @pytest.mark.parametrize("directive", [
        'ProxyPass "/legacy/" "http://127.0.0.1:18081" nocanon',
        'ProxyPass "/legacy/" "http://127.0.0.1:18081"',
    ])
    def test_proxy_20_003_trailing_slash_no_target_path(self, env,
                                                        directive):
        r = env.configtest([directive])
        assert r.exit_code == 0, r.stderr
        assert SLASH_WARNING in r.stderr

    # a path on the target ends the authority, so these do not warn
    @pytest.mark.parametrize("directive", [
        'ProxyPass "/legacy/" "http://127.0.0.1:18081/" nocanon',
        'ProxyPass "/legacy" "http://127.0.0.1:18081" nocanon',
        'ProxyPass "/legacy" "http://127.0.0.1:18081/" nocanon',
        'ProxyPass "/legacy/" "http://127.0.0.1:18081/base" nocanon',
    ])
    def test_proxy_20_004_no_warning(self, env, directive):
        r = env.configtest([directive])
        assert r.exit_code == 0, r.stderr
        assert MATCH_WARNING not in r.stderr
        assert SLASH_WARNING not in r.stderr
