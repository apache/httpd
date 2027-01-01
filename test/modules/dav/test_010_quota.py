import os
import shutil

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf

pytestmark = skip_not_backported("r1939129", "DAVquota")


class TestQuota:

    QUOTA = 10000

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        cls.dav_dir = os.path.join(env.gen_dir, 'dav-quota')
        shutil.rmtree(cls.dav_dir, ignore_errors=True)
        os.makedirs(os.path.join(cls.dav_dir, 'limited'))
        os.makedirs(os.path.join(cls.dav_dir, 'tree', 'sub'))
        with open(os.path.join(cls.dav_dir, 'tree', 'sub', 'big'), 'w') as fd:
            fd.write('x' * (2 * cls.QUOTA))
        env.run(["chmod", "-R", "a+rwX", cls.dav_dir])
        conf = HttpdConf(env, extras={
            'base': f'DavLockDB "{env.gen_dir}/davlock-quota"',
            f"test1.{env.http_tld}": f"""
        Alias /dav "{cls.dav_dir}"
        <Directory "{cls.dav_dir}">
            Dav On
            Require all granted
        </Directory>
        <Directory "{cls.dav_dir}/limited">
            DavQuota {cls.QUOTA}
        </Directory>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def put(self, env, name, size, chunked):
        options = ["-X", "PUT", "--data-binary", "x" * size]
        if chunked:
            options += ["-H", "Transfer-Encoding: chunked"]
        r = env.curl_raw(env.mkurl("https", "test1", f"/dav/limited/{name}"),
                         options=options + ["--http1.1"])
        return r.response["status"]

    def copy(self, env, method, name, *headers):
        dst = env.mkurl("https", "test1", f"/dav/limited/{name}")
        options = ["-X", method, "-H", f"Destination: {dst}"]
        for h in headers:
            options += ["-H", h]
        r = env.curl_raw(env.mkurl("https", "test1", "/dav/tree/"),
                         options=options)
        return r.response["status"]

    @pytest.mark.parametrize("chunked", [False, True])
    def test_dav_010_01_put(self, env, chunked):
        assert self.put(env, "small", 100, chunked) in (201, 204)
        assert self.put(env, "large", 2 * self.QUOTA, chunked) == 507
        assert not os.path.exists(os.path.join(self.dav_dir, "limited", "large"))
        env.httpd_error_log.ignore_recent(matches=[r'.*Quota exceeded.*'])

    def test_dav_010_02_copy_collection(self, env):
        assert self.copy(env, "COPY", "copy") == 507
        assert not os.path.exists(os.path.join(self.dav_dir, "limited", "copy"))
        # the collection itself, without its members
        assert self.copy(env, "COPY", "copy", "Depth: 0") == 201
        env.httpd_error_log.ignore_recent(matches=[r'.*Quota exceeded.*'])

    def test_dav_010_03_move_collection(self, env):
        assert self.copy(env, "MOVE", "move") == 507
        assert os.path.exists(os.path.join(self.dav_dir, "tree", "sub", "big"))
        env.httpd_error_log.ignore_recent(matches=[r'.*Quota exceeded.*'])
