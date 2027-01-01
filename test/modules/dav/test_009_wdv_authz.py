import base64
import glob
import hashlib
import os

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf

pytestmark = skip_not_backported("gh-1339", "access checks with DavMSext WDV")


class TestWdvAuthz:
    """With the MS-WDV extensions, GET, POST and PUT requests can lock,
    refresh and unlock, and get the properties. Each of that needs access
    for the method which does the same."""

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("authn_file"),
                    "mod_authn_file not built", dep="mod_authn_file")
        dav_dir = os.path.join(env.gen_dir, 'dav-wdv-authz')
        for name in ('ro', 'rw', 'user'):
            os.makedirs(os.path.join(dav_dir, name), exist_ok=True)
            with open(os.path.join(dav_dir, name, 'file.txt'), 'w') as fd:
                fd.write('hello\n')
        passwd = os.path.join(env.gen_dir, 'dav-wdv-authz.passwd')
        with open(passwd, 'w') as fd:
            digest = base64.b64encode(hashlib.sha1(b"secret").digest())
            fd.write(f"alice:{{SHA}}{digest.decode()}\n")
        for f in glob.glob(f"{env.gen_dir}/davlock-wdv-authz*"):
            os.remove(f)
        conf = HttpdConf(env, extras={
            'base': f'DavLockDB "{env.gen_dir}/davlock-wdv-authz"',
            f"test1.{env.http_tld}": f"""
        Alias /dav "{dav_dir}"
        <Directory "{dav_dir}">
            Dav On
            DavMSext WDV
            Require all granted
        </Directory>
        <Directory "{dav_dir}/ro">
            <Limit GET POST OPTIONS>
                Require all granted
            </Limit>
            <LimitExcept GET POST OPTIONS>
                Require all denied
            </LimitExcept>
        </Directory>
        <Directory "{dav_dir}/user">
            AuthType Basic
            AuthName dav
            AuthUserFile "{passwd}"
            <RequireAny>
                Require method GET POST OPTIONS
                Require user alice
            </RequireAny>
        </Directory>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def request(self, env, method, path, *headers):
        options = ["-X", method]
        for h in headers:
            options += ["-H", h]
        if method == "PUT":
            options += ["--data-binary", "new"]
        return env.curl_raw(env.mkurl("https", "test1", path), options=options)

    def test_dav_009_01_lock_with_get(self, env):
        r = self.request(env, "LOCK", "/dav/ro/file.txt")
        assert r.response["status"] == 403, f"{r}"
        r = self.request(env, "GET", "/dav/ro/file.txt")
        assert r.response["status"] == 200, f"{r}"
        r = self.request(env, "GET", "/dav/ro/file.txt",
                         "X-MSDAVEXTLockTimeout: Second-600")
        assert r.response["status"] == 403, f"{r}"
        assert "lock-token" not in r.response["header"], f"{r}"
        env.httpd_error_log.ignore_recent(
            lognos=["AH01630"], matches=[r'.*not allowed by the access rules.*'])

    def test_dav_009_02_lock_allowed(self, env):
        r = self.request(env, "GET", "/dav/rw/file.txt",
                         "X-MSDAVEXTLockTimeout: Second-600")
        assert r.response["status"] == 200, f"{r}"
        token = r.response["header"]["lock-token"]
        r = self.request(env, "PUT", "/dav/rw/file.txt")
        assert r.response["status"] == 423, f"{r}"
        env.httpd_error_log.ignore_recent(
            matches=[r'.*This resource is locked.*'])
        r = self.request(env, "GET", "/dav/rw/file.txt",
                         f"Lock-Token: <{token}>",
                         "X-MSDAVEXTLockTimeout: Second-0")
        assert r.response["status"] == 200, f"{r}"
        r = self.request(env, "PUT", "/dav/rw/file.txt")
        assert r.response["status"] == 204, f"{r}"

    def test_dav_009_03_propfind_with_get(self, env):
        r = self.request(env, "PROPFIND", "/dav/ro/file.txt", "Depth: 0")
        assert r.response["status"] == 403, f"{r}"
        r = self.request(env, "GET", "/dav/ro/file.txt", "Depth: 0",
                         "X-MSDAVEXT: PROPFIND")
        assert r.response["status"] == 403, f"{r}"
        env.httpd_error_log.ignore_recent(
            lognos=["AH01630"], matches=[r'.*not allowed by the access rules.*'])

    def test_dav_009_04_login(self, env):
        r = self.request(env, "GET", "/dav/user/file.txt")
        assert r.response["status"] == 200, f"{r}"
        lock = "X-MSDAVEXTLockTimeout: Second-600"
        r = self.request(env, "GET", "/dav/user/file.txt", lock)
        assert r.response["status"] == 401, f"{r}"
        assert "www-authenticate" in r.response["header"], f"{r}"
        env.httpd_error_log.ignore_recent(
            matches=[r'.*not allowed by the access rules.*'])
        login = base64.b64encode(b"alice:secret").decode()
        r = self.request(env, "GET", "/dav/user/file.txt", lock,
                         f"Authorization: Basic {login}")
        assert r.response["status"] == 200, f"{r}"
        assert "lock-token" in r.response["header"], f"{r}"
