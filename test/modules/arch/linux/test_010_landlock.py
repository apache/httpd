import ctypes
import os
import sys
import textwrap

import pytest

from pyhttpd.conf import HttpdConf
from pyhttpd.depends import needs_dependency
from pyhttpd.env import HttpdTestEnv

SECRET = "landlock test secret\n"

# This package's conftest otherwise requires mod_systemd.
NEEDS_MOD_SYSTEMD = False


def landlock_abi() -> int:
    """The Landlock ABI version of the running kernel, or -1 without
    Landlock (landlock_create_ruleset(NULL, 0, VERSION) is syscall 444
    on every Linux architecture)."""
    if not sys.platform.startswith("linux"):
        return -1
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    except (OSError, AttributeError):
        return -1


def outside_dir(env) -> str:
    """A directory outside every DocumentRoot, with a file in it."""
    path = os.path.join(env.gen_dir, "landlock-outside")
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "secret.txt"), "w") as fd:
        fd.write(SECRET)
    return path


def install_conf(env, landlock: str):
    outside = outside_dir(env)
    conf = HttpdConf(env, extras={
        "base": textwrap.dedent(f"""
        LoadModule landlock_module "{env.libexec_dir}/mod_landlock.so"
        Alias /landlock-outside "{outside}"
        <Directory "{outside}">
            Require all granted
        </Directory>
        {landlock}
        """)
    })
    conf.add_vhost_test1()
    conf.install()
    return outside


def no_new_privs(pid: int) -> int:
    with open(f"/proc/{pid}/status") as fd:
        for line in fd:
            if line.startswith("NoNewPrivs:"):
                return int(line.split()[1])
    return -1


def child_pids(parent: int):
    pids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat") as fd:
                fields = fd.read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if int(fields[1]) == parent:
            pids.append(int(entry))
    return pids


@needs_dependency("mod_landlock", HttpdTestEnv.has_shared_module("landlock"),
                  reason="mod_landlock is not built")
@needs_dependency("Landlock", landlock_abi() >= 1,
                  reason="the kernel does not support Landlock",
                  detected="landlock_create_ruleset() failed")
class TestLandlock:

    def test_landlock_010_01(self, env):
        """Off by default: the module loaded alone confines nothing."""
        install_conf(env, "")
        assert env.apache_restart() == 0
        r = env.curl_get(env.mkurl("http", "test1",
                                   "/landlock-outside/secret.txt"))
        assert r.response["status"] == 200
        assert r.response["body"].decode() == SECRET

    def test_landlock_010_02(self, env):
        """On: the DocumentRoot is served, a file outside it is not."""
        install_conf(env, "LandlockSandbox On")
        assert env.apache_restart() == 0
        r = env.curl_get(env.mkurl("http", "test1", "/alive.json"))
        assert r.response["status"] == 200
        r = env.curl_get(env.mkurl("http", "test1",
                                   "/landlock-outside/secret.txt"))
        assert r.response["status"] == 403
        assert SECRET.encode() not in r.response["body"]
        env.httpd_error_log.ignore_recent(matches=[r".*Permission denied.*"])

    def test_landlock_010_03(self, env):
        """LandlockReadPath makes a file outside the DocumentRoot
        readable again."""
        outside = outside_dir(env)
        install_conf(env, textwrap.dedent(f"""
            LandlockSandbox On
            LandlockReadPath "{outside}"
            """))
        assert env.apache_restart() == 0
        r = env.curl_get(env.mkurl("http", "test1",
                                   "/landlock-outside/secret.txt"))
        assert r.response["status"] == 200
        assert r.response["body"].decode() == SECRET

    def test_landlock_010_04(self, env):
        """Only the children are confined, and they have no_new_privs."""
        install_conf(env, "LandlockSandbox On")
        assert env.apache_restart() == 0
        parent = env.read_pid_file()
        assert parent is not None
        children = child_pids(parent)
        assert children
        assert no_new_privs(parent) == 0
        for pid in children:
            assert no_new_privs(pid) == 1

    def test_landlock_010_05(self, env):
        """A path that does not exist is reported once and skipped."""
        install_conf(env, textwrap.dedent("""
            LandlockSandbox On
            LandlockReadPath /nonexistent/landlock/path
            """))
        assert env.apache_restart() == 0
        r = env.curl_get(env.mkurl("http", "test1", "/alive.json"))
        assert r.response["status"] == 200
        env.httpd_error_log.ignore_recent(
            matches=[r".*Landlock: cannot access /nonexistent/landlock/path.*"])

    def test_landlock_010_06(self, env):
        """The sandbox is a global setting, not allowed in a
        <VirtualHost>."""
        conf = HttpdConf(env, extras={
            "base": f'LoadModule landlock_module '
                    f'"{env.libexec_dir}/mod_landlock.so"\n',
            f"test1.{env.http_tld}": "LandlockSandbox On\n",
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_fail() == 0
