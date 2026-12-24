"""The hashes which htpasswd and htdbm create: bcrypt unless the command
line asks for something else, and a warning when bcrypt, which only uses
the first 72 bytes of a password, ignores the rest of a longer one.
"""

import glob
import os

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

USER = "tooluser"
PASSWORD = "toolpass2y"

BCRYPT = "$2y$05$"
TRUNCATED = "Password truncated to 72 bytes"

# What mod_auth_basic logs for a wrong password.
AUTH_FAILURES = ["AH01617"]

bcrypt_default = not_backported("gh-NNNN", "bcrypt is the default hash")
bcrypt_warning = not_backported("gh-NNNN", "warning for long passwords")


@pytest.fixture(params=["htpasswd", "htdbm"])
def tool(env, request):
    path = os.path.join(env.bin_dir, request.param)
    if not os.path.isfile(path):
        pytest.skip(f"{request.param} is not installed")
    return path


@pytest.fixture
def pwfile(env):
    base = os.path.join(env.gen_dir, "password-tools")
    # the DBM library decides on the file name extensions
    for f in glob.glob(base + "*"):
        os.remove(f)
    return base


def _hash(env, tool, *options, password=PASSWORD):
    """Run "tool -nb" and return the hash and all of the output."""
    r = env.run([tool, *options, "-nb", USER, password])
    out = r.stdout + r.stderr
    assert r.exit_code == 0, out
    # htdbm prints the record to stderr
    records = [l for l in out.splitlines() if l.startswith(USER + ":")]
    assert len(records) == 1, out
    return records[0].split(":")[1], out


class TestPasswordTools:

    @bcrypt_default
    def test_aaa_021_01_default(self, env, tool):
        hashed, _ = _hash(env, tool)
        assert hashed.startswith(BCRYPT)

    # -C needs no -B if bcrypt is the default
    @bcrypt_default
    def test_aaa_021_02_default_cost(self, env, tool):
        hashed, out = _hash(env, tool, "-C", "4")
        assert hashed.startswith("$2y$04$")
        assert "Ignoring" not in out

    # A number of SHA-2 rounds is no bcrypt cost: it is ignored, as before.
    @bcrypt_default
    def test_aaa_021_03_default_rounds(self, env, tool):
        if tool.endswith("htdbm"):
            pytest.skip("htdbm has no -r")
        hashed, out = _hash(env, tool, "-r", "5000")
        assert hashed.startswith(BCRYPT)
        assert "Ignoring -r" in out

    @pytest.mark.parametrize("option, prefix", [
        ("-B", BCRYPT),
        ("-m", "$apr1$"),
        ("-s", "{SHA}"),
    ])
    def test_aaa_021_04_requested(self, env, tool, option, prefix):
        hashed, _ = _hash(env, tool, option)
        assert hashed.startswith(prefix)

    # A file made with the default options is created, verified and updated
    # as before.
    @pytest.mark.parametrize("first", [[], ["-m"]], ids=["default", "md5"])
    def test_aaa_021_05_file(self, env, tool, pwfile, first):
        def run(*args):
            return env.run([tool, *args])

        r = run("-c", *first, "-b", pwfile, USER, "oldpass")
        assert r.exit_code == 0, r.stderr
        assert run("-vb", pwfile, USER, "oldpass").exit_code == 0
        r = run("-b", pwfile, USER, PASSWORD)
        assert r.exit_code == 0, r.stderr
        assert run("-vb", pwfile, USER, PASSWORD).exit_code == 0
        assert run("-vb", pwfile, USER, "oldpass").exit_code != 0

    @pytest.mark.parametrize("options, password, warns", [
        pytest.param([], "x" * 73, True, marks=bcrypt_warning),
        pytest.param(["-B"], "x" * 73, True, marks=bcrypt_warning),
        # 74 bytes, the limit is not in characters
        pytest.param([], "\u00e4" * 37, True, marks=bcrypt_warning),
        ([], "x" * 72, False),
        (["-m"], "x" * 73, False),
    ], ids=["default-73", "bcrypt-73", "utf8-74", "default-72", "md5-73"])
    def test_aaa_021_06_long_password(self, env, tool, options, password,
                                      warns):
        _, out = _hash(env, tool, *options, password=password)
        assert (TRUNCATED in out) == warns, out

    # The server accepts the hashes which htpasswd creates by default.
    @bcrypt_default
    def test_aaa_021_07_server(self, env, pwfile):
        htpasswd = os.path.join(env.bin_dir, "htpasswd")
        if not os.path.isfile(htpasswd):
            pytest.skip("htpasswd is not installed")
        r = env.run([htpasswd, "-cb", pwfile, USER, PASSWORD])
        assert r.exit_code == 0, r.stderr
        with open(pwfile) as fd:
            assert fd.read().startswith(f"{USER}:{BCRYPT}")
        docs = os.path.join(env.server_docs_dir, "password-tools")
        os.makedirs(docs, exist_ok=True)
        with open(os.path.join(docs, "index.html"), "w") as fd:
            fd.write("password-tools\n")
        conf = HttpdConf(env)
        conf.add([
            f'<Directory "{docs}">',
            '    AuthType Basic',
            '    AuthName "Password tools"',
            f'    AuthUserFile "{pwfile}"',
            '    Require valid-user',
            '</Directory>',
        ])
        url = env.mkurl("http", "test1", "/password-tools/index.html")
        try:
            with env.preserved_test_conf():
                conf.install()
                assert env.apache_restart() == 0
                for password, status in [(PASSWORD, 200), ("wrong", 401)]:
                    r = env.curl_get(url,
                                     options=["-u", f"{USER}:{password}"])
                    assert r.response["status"] == status
        finally:
            env.httpd_error_log.ignore_recent(lognos=AUTH_FAILURES)
