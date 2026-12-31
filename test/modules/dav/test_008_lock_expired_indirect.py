import glob
import os
import re
import shutil
import time

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf

LOCK_BODY = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:lockinfo xmlns:D="DAV:">'
    '<D:lockscope><D:exclusive/></D:lockscope>'
    '<D:locktype><D:write/></D:locktype>'
    '<D:owner><D:href>http://example.com/owner</D:href></D:owner>'
    '</D:lockinfo>'
)


# BZ 50773: a resource created under a depth-infinity lock inherited
# the lock without its timeout, so once the lock expired the lock
# database still held a reference to it for that resource, and every
# later LOCK of the collection failed with a 500.
class TestLockExpiredIndirect:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        dav_dir = os.path.join(env.gen_dir, 'dav-expired-indirect')
        shutil.rmtree(dav_dir, ignore_errors=True)
        os.makedirs(dav_dir)
        for f in glob.glob(f"{env.gen_dir}/davlock-expired-indirect*"):
            os.remove(f)

        conf = HttpdConf(env, extras={
            'base': f"""
        DavLockDB "{env.gen_dir}/davlock-expired-indirect"
        """,
            f"test1.{env.http_tld}": f"""
        Alias /dav-expired-indirect "{dav_dir}"
        <Directory "{dav_dir}">
            Dav On
            Require all granted
        </Directory>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _req(self, env, method, path, options=None):
        url = env.mkurl("https", "test1", f"/dav-expired-indirect/{path}")
        return env.curl_raw(url, options=['-X', method] + (options or []))

    def _lock(self, env, path, timeout):
        return self._req(env, 'LOCK', path, [
            '-H', f'Timeout: Second-{timeout}',
            '-H', 'Content-Type: application/xml',
            '--data-binary', LOCK_BODY])

    @skip_not_backported("gh-1222", "inherited lock timeout")
    def test_dav_008_01(self, env):
        for d in ('dirA/', 'dirB/', 'dirA/dirA1/'):
            r = self._req(env, 'MKCOL', d)
            assert r.response["status"] == 201, r.response

        r = self._lock(env, 'dirA/', 2)
        assert r.response["status"] == 200, r.response
        token = r.response["header"]["lock-token"].strip().strip('<>')
        assert re.match(r'^opaquelocktoken:', token), token

        url = env.mkurl("https", "test1", "/dav-expired-indirect/dirA/")
        r = self._req(env, 'PUT', 'dirA/dirA1/test.txt', [
            '-H', f'If: <{url}> (<{token}>)',
            '--data-binary', 'Hi, I am some text.'])
        assert r.response["status"] == 201, r.response

        # let the lock expire
        time.sleep(3)

        r = self._lock(env, 'dirA/', 2)
        assert r.response["status"] == 200, \
            f"{r.response}\n{r.stdout}"
