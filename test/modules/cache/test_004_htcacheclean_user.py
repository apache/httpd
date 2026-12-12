import os
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

# Linux only, and needs unshare(1); there is no pwd module on Windows.
if not sys.platform.startswith("linux"):
    pytest.skip("Linux only", allow_module_level=True)
if shutil.which("unshare") is None:
    pytest.skip("unshare not found", allow_module_level=True)

import pwd


# Run a command as root, with further unprivileged users available to
# switch to: directly if the tests are already running as root, otherwise
# inside a user namespace which maps the subordinate uid/gid ranges.
UNSHARE = ["unshare", "--map-root-user", "--map-users=auto",
           "--map-groups=auto"]


def _root_prefix():
    if os.geteuid() == 0:
        return []
    try:
        r = subprocess.run(UNSHARE + ["id", "-u"], capture_output=True,
                           text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0 or r.stdout.strip() != "0":
        return None
    return UNSHARE


def _other_user():
    # an unprivileged account which is also valid inside the namespace
    for pw in pwd.getpwall():
        if pw.pw_uid == os.geteuid():
            continue
        if 0 < pw.pw_uid < 65536 and 0 < pw.pw_gid < 65536:
            return pw
    return None


def _can_switch(prefix, user):
    # Being root in a user namespace is not enough: the capabilities
    # needed to change user may still be denied, e.g. by AppArmor.
    code = ("import os, sys; os.initgroups(sys.argv[1], int(sys.argv[3])); "
            "os.setgid(int(sys.argv[3])); os.setuid(int(sys.argv[2]))")
    try:
        r = subprocess.run(list(prefix) + [sys.executable, "-c", code,
                                           user.pw_name, str(user.pw_uid),
                                           str(user.pw_gid)],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


class TestHtcachecleanUser:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        TestHtcachecleanUser.htcacheclean = os.path.join(env.bin_dir,
                                                         "htcacheclean")
        if not os.path.exists(TestHtcachecleanUser.htcacheclean):
            pytest.skip("htcacheclean not built")

    @pytest.fixture
    def cache(self):
        # Outside the test tree, so that every parent directory can be
        # traversed by an unprivileged user.
        top = tempfile.mkdtemp(prefix="htcc-")
        os.chmod(top, 0o755)
        root = os.path.join(top, "cache")
        # "open": any user can remove entries; "closed": only the owner
        opened = os.path.join(root, "open")
        closed = os.path.join(root, "closed")
        os.makedirs(opened)
        os.makedirs(closed)
        stale = time.time() - 7200
        files = {}
        for name, d in (("open", opened), ("closed", closed)):
            f = os.path.join(d, "STALE" + "ENTRY.data")
            with open(f, "w") as fd:
                fd.write("x" * 100)
            os.utime(f, (stale, stale))
            files[name] = f
        os.chmod(root, 0o755)
        os.chmod(opened, 0o777)
        os.chmod(closed, 0o755)
        yield root, files
        shutil.rmtree(top, ignore_errors=True)

    def _run(self, prefix, cache_root, *args):
        cmd = list(prefix) + [self.htcacheclean, "-p", cache_root,
                              "-l", "1M"] + list(args)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30)

    def test_cache_004_01(self, cache):
        """htcacheclean refuses to clean the cache as root
        unless a user to switch to is given with -u."""
        prefix = _root_prefix()
        if prefix is None:
            pytest.skip("cannot run as root")
        root, files = cache
        r = self._run(prefix, root)
        assert r.returncode != 0, f"ran as root: {r.stdout} {r.stderr}"
        assert "must not be processed as root" in r.stderr
        assert os.path.exists(files["open"])
        assert os.path.exists(files["closed"])

    def test_cache_004_02(self, cache):
        """Started as root with -u, htcacheclean cleans the
        cache with the privileges of that user only."""
        prefix = _root_prefix()
        user = _other_user()
        if prefix is None or user is None:
            pytest.skip("cannot run as root")
        if not _can_switch(prefix, user):
            pytest.skip("cannot switch user as root")
        root, files = cache
        r = self._run(prefix, root, "-u", user.pw_name)
        assert r.returncode == 0, f"{r.stdout} {r.stderr}"
        # removed with the privileges of the unprivileged user...
        assert not os.path.exists(files["open"])
        # ...which root would have removed, but that user cannot
        assert os.path.exists(files["closed"])

    def test_cache_004_03(self, cache):
        """Option -u naming the root user is refused."""
        prefix = _root_prefix()
        if prefix is None:
            pytest.skip("cannot run as root")
        root, files = cache
        for name in ("root", "#0"):
            r = self._run(prefix, root, "-u", name)
            assert r.returncode != 0, f"ran as root: {r.stdout} {r.stderr}"
            assert "must not specify the root user" in r.stderr
            assert os.path.exists(files["open"])
            assert os.path.exists(files["closed"])

    def test_cache_004_04(self, cache):
        """An unprivileged user can run htcacheclean as before, with or
        without -u naming that user, but cannot switch to another user."""
        if os.geteuid() == 0:
            pytest.skip("running as root")
        root, files = cache
        user = _other_user()
        if user is not None:
            r = self._run([], root, "-u", user.pw_name)
            assert r.returncode != 0
            assert os.path.exists(files["open"])
            assert os.path.exists(files["closed"])
        me = pwd.getpwuid(os.geteuid()).pw_name
        r = self._run([], root, "-u", me)
        assert r.returncode == 0, f"{r.stdout} {r.stderr}"
        assert not os.path.exists(files["open"])
        assert not os.path.exists(files["closed"])

    def test_cache_004_05(self, cache):
        """An unprivileged user can run htcacheclean without -u."""
        if os.geteuid() == 0:
            pytest.skip("running as root")
        root, files = cache
        r = self._run([], root)
        assert r.returncode == 0, f"{r.stdout} {r.stderr}"
        assert not os.path.exists(files["open"])
        assert not os.path.exists(files["closed"])
