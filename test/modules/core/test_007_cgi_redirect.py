import pytest
import textwrap

from pyhttpd.conf import HttpdConf

class TestCGIRedirectHandler:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        conf = HttpdConf(env, extras={
            "base": textwrap.dedent(f"""
            <Directory "{env.server_docs_dir}/cgiredir">
                Options +ExecCGI
                <FilesMatch "\\.cgi$">
                    ForceType application/x-httpd-cgi
                </FilesMatch>
            </Directory>
            ScriptAlias /cgi-bin-redir/ "{env.server_docs_dir}/cgiredir/"
            <Directory "{env.server_docs_dir}/noexec">
                Options -ExecCGI
                AddHandler cgi-script .cgi
            </Directory>
            """)
        })
        conf.install()
        assert env.apache_restart() == 0

    def test_cgi_007_01(self, env):
        """A file with no extension known to mod_mime is not a CGI script."""
        url = env.mkurl("http", "htdocs", "/cgiredir/target")
        r = env.curl_get(url)
        assert r.response["status"] == 200
        body = r.response["body"].decode("utf-8")
        assert "#!/usr/bin/env python3" in body
        assert "EXECUTED-AS-CGI" not in body

    def test_cgi_007_02(self, env):
        """
        A local redirect from a CGI script must not make the redirect
        target inherit the trusted content-type of the script, since
        that would run the target as a CGI script too.
        """
        url = env.mkurl("http", "htdocs", "/cgiredir/redir.cgi?/cgiredir/target")
        r = env.curl_get(url)
        assert r.response["status"] == 200
        body = r.response["body"].decode("utf-8")
        assert "#!/usr/bin/env python3" in body
        assert "EXECUTED-AS-CGI" not in body

    def test_cgi_007_03(self, env):
        """
        A local redirect from a ScriptAlias'd CGI script must not let the
        redirect target inherit the "this is a scriptaliased request" note:
        the target here lives under Options -ExecCGI with no ScriptAlias
        of its own, so it must stay forbidden rather than execute.
        """
        # mod_cgi/mod_cgid logs the script's own "Options ExecCGI is off"
        # stderr line (AH02809/AH01262) when the 403 correctly blocks it.
        env.httpd_error_log.add_ignored_lognos(['AH01262', 'AH02809'])
        url = env.mkurl("http", "htdocs", "/cgi-bin-redir/redir.cgi?/noexec/evil.cgi")
        r = env.curl_get(url)
        assert r.response["status"] == 403, f"{r}"
        body = r.response["body"].decode("utf-8")
        assert "EXECUTED-AS-CGI" not in body
