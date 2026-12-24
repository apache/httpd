"""SessionMaxAge and SessionExpiryUpdateInterval must be rejected at
config time when they are not a whole number of seconds in range.
atol()/atoi() read a non-number as 0 -- which for SessionMaxAge
silently disables session expiry -- ignored trailing junk, and let
negative and overflowing values through to wrap the session expiry
into the past.
"""

import os

import pytest

from pyhttpd.backport import not_backported

CHANGE = ("gh-1409", "SessionMaxAge/SessionExpiryUpdateInterval validation")
INVALID = not_backported(*CHANGE)


def configtest(env, lines):
    """Run `httpd -t` on a throwaway config, as in
    test/modules/aaa/test_006_config_errors.py, so the shared package
    server is never disturbed."""
    conf_path = os.path.join(env.gen_dir, "session-configtest.conf")
    modules_conf = os.path.join(env.server_conf_dir, "modules.conf")
    with open(conf_path, 'w') as fd:
        fd.write(f'ServerRoot "{env.server_dir}"\n')
        fd.write(f'Include "{modules_conf}"\n')
        fd.write(f'DocumentRoot "{env.server_docs_dir}"\n')
        fd.write(f'Listen {env.http_port2}\n')
        fd.write('<Location />\n')
        fd.write('    Session On\n')
        for line in lines:
            fd.write(f'    {line}\n')
        fd.write('</Location>\n')
    httpd_bin = os.path.join(env.bin_dir, 'httpd')
    return env.run([httpd_bin, '-t', '-f', conf_path])


class TestSessionConfigErrors:

    @pytest.mark.parametrize("value", [
        pytest.param("-1", marks=INVALID),
        pytest.param("abc", marks=INVALID),
        pytest.param("3600abc", marks=INVALID),
        # would overflow the expiry computation / truncate to long
        pytest.param("10000000000000", marks=INVALID),
        pytest.param("99999999999999999999", marks=INVALID),
        pytest.param("2147483648", marks=INVALID),
        "0",
        "3600",
        "2147483647",
    ])
    def test_session_010_maxage(self, env, value):
        r = configtest(env, [f'SessionMaxAge {value}'])
        if value in ("0", "3600", "2147483647"):
            assert r.exit_code == 0, r.stderr
        else:
            assert r.exit_code != 0
            assert "SessionMaxAge" in r.stderr

    @pytest.mark.parametrize("value", [
        "-1",
        pytest.param("abc", marks=INVALID),
        pytest.param("60abc", marks=INVALID),
        pytest.param("9999999999", marks=INVALID),
        # atoi() wraps this negative, so it is rejected already
        "2147483648",
        "0",
        "60",
        "2147483647",
    ])
    def test_session_010_expiry_update_interval(self, env, value):
        r = configtest(env, [f'SessionExpiryUpdateInterval {value}'])
        if value in ("0", "60", "2147483647"):
            assert r.exit_code == 0, r.stderr
        else:
            assert r.exit_code != 0
            assert "SessionExpiryUpdateInterval" in r.stderr
