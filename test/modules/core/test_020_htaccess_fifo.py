"""An .htaccess file which is not a regular file is refused with a 403.
A FIFO used to be opened before its type was checked, and opening a FIFO
which has no writer blocks, so the request hung."""

import os
import sys

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf


@pytest.mark.skipif(sys.platform == "win32", reason="no FIFOs")
class TestHtaccessFifo:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        fifo_dir = os.path.join(env.server_docs_dir, "htaccess_fifo")
        os.makedirs(fifo_dir, exist_ok=True)
        fifo = os.path.join(fifo_dir, ".htaccess")
        if not os.path.exists(fifo):
            os.mkfifo(fifo)
        with open(os.path.join(fifo_dir, "index.html"), "w") as fd:
            fd.write("hi\n")
        conf = HttpdConf(env)
        conf.add([
            f'<Directory "{fifo_dir}">',
            '    AllowOverride All',
            '</Directory>',
        ])
        conf.install()
        assert env.apache_restart() == 0
        yield
        os.remove(fifo)

    # without the change the request hangs and keeps a worker blocked
    @skip_not_backported("gh-1217", "core: FIFO .htaccess hangs the request")
    def test_core_020_01(self, env):
        """A FIFO as .htaccess is refused without hanging."""
        r = env.curl_get(env.mkurl("http", "core", "/htaccess_fifo/index.html"),
                         options=["--max-time", "5"])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 403, f"{r}"
        env.httpd_error_log.ignore_recent(lognos=["AH00554", "AH00529"])
