import base64
import hashlib
import os
import re
import textwrap

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf

# These requests hang without the change.
NESTED_LISTING = skip_not_backported(
    "gh-1381", "HTML HeaderName/ReadmeName in a listing run as a subrequest",
    backported_in="2.4.73")


class TestAutoindexSubreq:
    """HTML HeaderName and ReadmeName files are skipped, with a warning, when
    the listing is a subrequest."""

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docs = os.path.join(env.server_docs_dir, "autoindex-subreq")
        listing = os.path.join(docs, "listing")
        os.makedirs(listing, exist_ok=True)
        for path, content in {
            os.path.join(docs, "page.shtml"):
                'PAGE-START <!--#include virtual="'
                '/${QUERY_STRING}/" --> PAGE-END\n',
            os.path.join(listing, "TOP.html"): "<p>TOP-HTML</p>\n",
            os.path.join(listing, "END.html"): "<p>END-HTML</p>\n",
            os.path.join(listing, "entry.txt"): "entry\n",
        }.items():
            with open(path, "w") as fd:
                fd.write(content)
        passwd = os.path.join(env.server_dir, "autoindex-form.passwd")
        sha = base64.b64encode(hashlib.sha1(b"secret").digest()).decode()
        with open(passwd, "w") as fd:
            fd.write(f"user:{{SHA}}{sha}\n")

        form = ""
        if cls._has_form(env):
            form = textwrap.dedent(f"""
            Alias /form "{listing}"
            <Location /form>
                HeaderName TOP.html
                ReadmeName END.html
                AuthType form
                AuthName form
                AuthFormProvider file
                AuthUserFile "{passwd}"
                Require valid-user
                Session On
                SessionCookieName session path=/
            </Location>
            """)
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"autoindex.{env.http_tld}"],
                         port=env.http_port, doc_root=docs)
        conf.add(textwrap.dedent(f"""
            Alias /header "{listing}"
            Alias /readme "{listing}"
            Alias /both "{listing}"
            Alias /suppress "{listing}"
            <Directory "{docs}">
                Options +Indexes +Includes
                AddType text/html .shtml
                AddOutputFilter INCLUDES .shtml
                IndexOptions FancyIndexing
                Require all granted
            </Directory>
            <Location /header>
                HeaderName TOP.html
            </Location>
            <Location /readme>
                ReadmeName END.html
            </Location>
            <Location /both>
                HeaderName TOP.html
                ReadmeName END.html
            </Location>
            <Location /suppress>
                IndexOptions +SuppressHTMLPreamble
                HeaderName TOP.html
                ReadmeName END.html
            </Location>
            """))
        conf.add(form)
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    @staticmethod
    def _has_form(env):
        return all(env.has_shared_module(m) for m in
                   ("auth_form", "authn_file", "authn_core", "authz_user",
                    "request", "session", "session_cookie"))

    def _body(self, env, path, options=None):
        r = env.curl_get(env.mkurl("http", "autoindex", path),
                         options=["--max-time", "5"] + (options or []))
        assert r.exit_code == 0, f"no complete response: {r}"
        assert r.response["status"] == 200, f"{r.response}"
        return r.response["body"].decode()

    def _assert_skipped(self, env, body, name):
        """A normal listing, as if there were no header and readme files."""
        for s in ("TOP-HTML", "END-HTML"):
            assert s not in body, body
        self._assert_order(body, ["<title>", "<h1>Index of",
                                  'href="entry.txt"', "</body></html>"])
        files = [f for f in ("TOP.html", "END.html")
                 if f.replace(".", "-").upper() in self.CASES[name]]
        for f in files:
            assert env.httpd_error_log.scan_recent(
                re.compile(rf".*AH10757: Skipping \S+/{f}: .*")), f
        env.httpd_error_log.ignore_recent(lognos=["AH10757"])

    def _assert_order(self, body, expected):
        """Each of *expected* is in the body once, in this order."""
        for s in expected:
            assert body.count(s) == 1, f"{s!r} not there once: {body}"
        found = sorted(expected, key=body.index)
        assert found == expected, body

    CASES = {
        "header": ["<title>", "TOP-HTML", 'href="entry.txt"',
                   "</body></html>"],
        "readme": ["<title>", 'href="entry.txt"', "END-HTML",
                   "</body></html>"],
        "both": ["<title>", "TOP-HTML", 'href="entry.txt"', "END-HTML",
                 "</body></html>"],
        "suppress": ["TOP-HTML", 'href="entry.txt"', "END-HTML"],
    }

    @pytest.mark.parametrize("name", CASES)
    def test_generators_004_01_main_request(self, env, name):
        body = self._body(env, f"/{name}/")
        self._assert_order(body, self.CASES[name])

    @NESTED_LISTING
    @pytest.mark.parametrize("name", CASES)
    def test_generators_004_02_included(self, env, name):
        """The listing is included from an SSI page."""
        body = self._body(env, f"/page.shtml?{name}")
        self._assert_order(body, ["PAGE-START", 'href="entry.txt"',
                                  "PAGE-END"])
        self._assert_skipped(env, body, name)

    @NESTED_LISTING
    def test_generators_004_03_form_login(self, env):
        """mod_auth_form runs the request saved in a login form, here a GET
        of the listing, as a subrequest of the login."""
        env.require(self._has_form(env), "mod_auth_form is not usable",
                    dep="mod_auth_form")
        body = self._body(env, "/form/", options=[
            "--data", "httpd_username=user&httpd_password=secret"
                      "&httpd_method=GET&httpd_mimetype=text/plain"
                      "&httpd_body=X"])
        self._assert_skipped(env, body, "both")
