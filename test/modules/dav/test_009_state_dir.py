import os
import shutil

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf

SKIP_NOT_BACKPORTED = skip_not_backported(
    "gh-1390", "mod_dav_fs .DAV state dir check with path_info"
)

PROPPATCH_BODY = (
    '<?xml version="1.0"?>'
    '<D:propertyupdate xmlns:D="DAV:" xmlns:C="http://example.org/ns">'
    '<D:set><D:prop><C:token>DEAD_PROP_MARKER</C:token></D:prop></D:set>'
    '</D:propertyupdate>'
)


class TestStateDirProtection:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        cls.dav_dir = os.path.join(env.gen_dir, 'dav-state-dir')
        shutil.rmtree(cls.dav_dir, ignore_errors=True)
        os.makedirs(cls.dav_dir)

        cls.ancestor_dir = os.path.join(env.gen_dir, '.DAV', 'htdocs')
        shutil.rmtree(os.path.join(env.gen_dir, '.DAV'), ignore_errors=True)
        os.makedirs(cls.ancestor_dir)
        with open(os.path.join(cls.ancestor_dir, 'index.html'), 'w') as fd:
            fd.write('ancestor-ok\n')

        conf = HttpdConf(env, extras={
            'base': f"""
        DavLockDB "{env.gen_dir}/davlock-state-dir"
        """,
            f"test1.{env.http_tld}": f"""
        Alias /dav-state "{cls.dav_dir}"
        <Directory "{cls.dav_dir}">
            Dav On
            AcceptPathInfo On
            Require all granted
        </Directory>
        Alias /ancestor-dav "{cls.ancestor_dir}"
        <Directory "{cls.ancestor_dir}">
            Dav On
            AcceptPathInfo On
            Require all granted
        </Directory>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _req(self, env, method, path, options=None):
        url = env.mkurl("https", "test1", path)
        return env.curl_raw(url, options=['-X', method] + (options or []))

    @SKIP_NOT_BACKPORTED
    def test_dav_009_01_state_dir_denied_with_path_info(self, env):
        r = self._req(env, 'PUT', '/dav-state/secret.txt',
                      ['--data-binary', 'hello'])
        assert r.response["status"] in (201, 204), r.response

        r = self._req(env, 'PROPPATCH', '/dav-state/secret.txt', [
            '-H', 'Content-Type: application/xml',
            '--data-binary', PROPPATCH_BODY])
        assert r.response["status"] == 207, r.response

        state_dir = os.path.join(self.dav_dir, '.DAV')
        state_files = sorted(os.listdir(state_dir))
        assert state_files, f"no state files created in {state_dir}"

        for fname in state_files:
            r = self._req(env, 'GET', f'/dav-state/.DAV/{fname}')
            assert r.response["status"] == 403, f"GET {fname}: {r.response}"
            assert 'DEAD_PROP_MARKER' not in r.stdout

            r = self._req(env, 'GET', f'/dav-state/.DAV/{fname}/x')
            assert r.response["status"] == 403, f"GET {fname}/x: {r.response}"
            assert 'DEAD_PROP_MARKER' not in r.stdout

            r = env.curl_raw(
                env.mkurl("https", "test1", f'/dav-state/.DAV/{fname}/x'),
                options=['-I'])
            assert r.response["status"] == 403, f"HEAD {fname}/x: {r.response}"

        r = self._req(env, 'PROPFIND', '/dav-state/.DAV/foo/bar',
                      ['-H', 'Depth: 0'])
        assert r.response["status"] == 403, r.response

        r = self._req(env, 'PUT', '/dav-state/.DAV/sub/file',
                      ['--data-binary', 'x'])
        assert r.response["status"] == 403, r.response

        env.httpd_error_log.ignore_recent(
            lognos=['AH10619'],
            matches=[r'.*access to \.DAV state directory denied'])

    def test_dav_009_02_legitimate_paths_preserved(self, env):
        r = self._req(env, 'PUT', '/dav-state/normal.txt',
                      ['--data-binary', 'hello'])
        assert r.response["status"] in (201, 204), r.response

        r = self._req(env, 'GET', '/dav-state/normal.txt/x')
        assert r.response["status"] == 200, r.response
        assert r.stdout == 'hello'

        r = self._req(env, 'GET', '/ancestor-dav/index.html/x')
        assert r.response["status"] == 200, r.response
        assert r.stdout == 'ancestor-ok\n'
