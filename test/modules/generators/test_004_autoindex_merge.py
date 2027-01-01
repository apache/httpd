import os
import textwrap

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf

# IndexForbiddenReturn404 only exists on trunk (2.5.1), so the whole
# file is skipped on 2.4.x: its configuration would not even parse
# there.  The IndexOptions merging cases would fail on 2.4.x too, but
# they share the fixture configuration with the 404 cases.
pytestmark = skip_not_backported("gh-1329", "mod_autoindex config merging")


class TestAutoindexMerge:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        root = os.path.join(env.server_docs_dir, "autoindex")
        for sub in ("listing/nested", "listing/off", "plain",
                    "inc/show/hide", "mixed", "noneplus",
                    "icons/plain", "icons/small", "icons", "inc", "inc/show"):
            path = os.path.join(root, sub)
            os.makedirs(path, exist_ok=True)
            with open(os.path.join(path, "file.txt"), "w") as fd:
                fd.write("hello\n")
        conf = HttpdConf(env, extras={
            'base': textwrap.dedent(f"""
            <Directory "{root}/listing">
                Options -Indexes
                IndexForbiddenReturn404 On
            </Directory>
            <Directory "{root}/listing/nested">
                Options -Indexes
                IndexOptions FancyIndexing
            </Directory>
            <Directory "{root}/listing/off">
                Options -Indexes
                IndexOptions FancyIndexing
                IndexForbiddenReturn404 Off
            </Directory>
            <Directory "{root}/plain">
                Options -Indexes
                IndexOptions FancyIndexing
            </Directory>
            <Directory "{root}/inc">
                Options +Indexes
                IndexOptions FancyIndexing SuppressSize
            </Directory>
            <Directory "{root}/inc/show">
                IndexOptions -SuppressSize
            </Directory>
            <Directory "{root}/inc/show/hide">
                IndexOptions +SuppressSize
            </Directory>
            <Directory "{root}/mixed">
                Options +Indexes
                IndexOptions FancyIndexing +SuppressSize
            </Directory>
            <Directory "{root}/noneplus">
                Options +Indexes
                IndexOptions None
                IndexOptions +FancyIndexing
            </Directory>
            <Directory "{root}/icons">
                Options +Indexes
                AddIcon /icons/text.gif .txt
                IndexOptions FancyIndexing IconWidth=32 IconHeight=32
            </Directory>
            <Directory "{root}/icons/plain">
                IndexOptions IconWidth=0 IconHeight=0
            </Directory>
            <Directory "{root}/icons/small">
                IndexOptions IconWidth=16 IconHeight=16
            </Directory>
            """),
        })
        conf.add_vhost(domains=[f"autoindex.{env.http_tld}"],
                       port=env.http_port, doc_root="htdocs/autoindex")
        conf.install()
        assert env.apache_restart() == 0

    def get(self, env, path):
        r = env.curl_get(env.mkurl("http", "autoindex", path))
        assert r.response, "no response: server may have crashed"
        return r

    def test_generators_004_01_forbidden_404_direct(self, env):
        r = self.get(env, "/listing/")
        env.httpd_error_log.ignore_recent(lognos=["AH01276"])
        assert r.response["status"] == 404, r.response

    def test_generators_004_02_forbidden_404_inherited(self, env):
        # The nested section sets IndexOptions but not
        # IndexForbiddenReturn404, so the enclosing On is inherited.
        r = self.get(env, "/listing/nested/")
        env.httpd_error_log.ignore_recent(lognos=["AH01276"])
        assert r.response["status"] == 404, r.response

    def test_generators_004_03_forbidden_404_off_overrides(self, env):
        r = self.get(env, "/listing/off/")
        env.httpd_error_log.ignore_recent(lognos=["AH01276"])
        assert r.response["status"] == 403, r.response

    def test_generators_004_04_forbidden_403_by_default(self, env):
        r = self.get(env, "/plain/")
        env.httpd_error_log.ignore_recent(lognos=["AH01276"])
        assert r.response["status"] == 403, r.response

    def test_generators_004_05_incremental_reenable(self, env):
        # +SuppressSize in the innermost section re-enables an option
        # an enclosing section removed with -SuppressSize.
        r = self.get(env, "/inc/")
        assert r.response["status"] == 200, r.response
        assert ">Size<" not in r.response["body"].decode()
        r = self.get(env, "/inc/show/")
        assert r.response["status"] == 200, r.response
        assert ">Size<" in r.response["body"].decode()
        r = self.get(env, "/inc/show/hide/")
        assert r.response["status"] == 200, r.response
        assert ">Size<" not in r.response["body"].decode()

    def test_generators_004_06_incremental_after_unprefixed(self, env):
        # An incremental keyword after an unprefixed one in the same
        # section accumulates on top of it.
        r = self.get(env, "/mixed/")
        assert r.response["status"] == 200, r.response
        body = r.response["body"].decode()
        assert "file.txt" in body
        assert ">Size<" not in body

    def test_generators_004_07_incremental_after_none(self, env):
        r = self.get(env, "/noneplus/")
        assert r.response["status"] == 200, r.response
        body = r.response["body"].decode()
        assert "file.txt" in body
        assert ">Size<" in body

    def test_generators_004_08_icon_size_cleared(self, env):
        # IconWidth=0/IconHeight=0 in a nested section clear the
        # dimensions inherited from the enclosing section.
        r = self.get(env, "/icons/")
        assert r.response["status"] == 200, r.response
        assert 'width="32"' in r.response["body"].decode()
        r = self.get(env, "/icons/plain/")
        assert r.response["status"] == 200, r.response
        body = r.response["body"].decode()
        assert 'width="32"' not in body
        assert 'height="32"' not in body

    def test_generators_004_09_icon_size_overridden(self, env):
        r = self.get(env, "/icons/small/")
        assert r.response["status"] == 200, r.response
        assert 'width="16"' in r.response["body"].decode()
