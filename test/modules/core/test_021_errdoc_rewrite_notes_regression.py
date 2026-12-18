"""The BZ 69772 fix (test_020_errdoc_notes_persist.py) makes a note set on
an earlier request in an internal redirect chain visible to %{name}n,
without copying r->notes into the new request_rec. This guards against
a design that was tried and dropped: naively copying r->notes forward
would carry mod_rewrite's own "mod_rewrite_rewritten" note along with
it, making hook_uri2file() (modules/mappers/mod_rewrite.c) wrongly treat
the ErrorDocument target's own, never-yet-run translate pass as already
done, and silently skip any RewriteRule that should apply to it.

test_core_021_02 exercises the one case where a note genuinely does
cross into another request_rec on trunk already: mod_dir's
DirectoryIndex runs a full, separate sub-request (translate_name
included) for the candidate index document, then merges its notes into
the original request via ap_internal_fast_redirect(). That mechanism
predates and is unrelated to this fix; this test just confirms it still
lets the sub-request's own rewrite pass fire correctly.

The RewriteEngine/RewriteRule directives here are deliberately exercised
against env.https_port with a plain http:// request: that port has no
<VirtualHost> of its own in the generated test config, so the request is
served by the main server directly, for which server-level and per-dir
mod_rewrite config trivially agree. Server-context RewriteRules placed in
front of the generated <VirtualHost> (the only place pyhttpd's HttpdConf
can add configuration) are not inherited by that unrelated named vhost,
so exercising them there would test nothing.
"""

import pytest

from pyhttpd.conf import HttpdConf

from .test_020_errdoc_notes_persist import _FailingBackend


class TestErrdocRewriteNotesRegression:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        backend = _FailingBackend(env.http_port2)
        backend.start()

        conf = HttpdConf(env)
        conf.add([
            'RewriteEngine On',
            'RewriteRule "^/rewrite_notes/noop$" "-" [PT]',
            'RewriteRule "^/rewrite_notes/final\\.html$" '
            '"/rewrite_notes/final2.html" [PT,L]',
            'RewriteRule "^/rewrite_notes/dirtest/index\\.html$" '
            '"/rewrite_notes/dirtest/index2.html" [PT,L]',
            'ProxyErrorOverride On',
            '<Location "/rewrite_notes/backend/">',
            '    ErrorDocument 500 /rewrite_notes/final.html',
            '</Location>',
            f'ProxyPass "/rewrite_notes/backend/" '
            f'"http://127.0.0.1:{env.http_port2}/"',
        ])
        conf.install()
        assert env.apache_restart() == 0
        yield
        backend.stop()

    def _url(self, env, path):
        return f"http://{env.http_addr}:{env.https_port}{path}"

    def test_core_021_01_rewriterule_fires_on_errordoc_target(self, env):
        r = env.curl_get(self._url(env, "/rewrite_notes/backend/x"))
        # ErrorDocument still reports the original backend failure
        assert r.response["status"] == 500, f"{r}"
        # the RewriteRule for the ErrorDocument's own target URI must have
        # fired, so the response is final2.html's content, not final.html's
        assert r.response["body"] == b"rewritten errordoc target content\n", \
            f"RewriteRule was skipped for the ErrorDocument target: {r}"

    def test_core_021_02_rewriterule_fires_on_directoryindex_subrequest(self, env):
        # mod_dir's DirectoryIndex runs a full sub-request for the index
        # candidate, including its own translate_name/hook_uri2file pass,
        # then folds that sub-request's notes into the original request via
        # ap_internal_fast_redirect(). This must not stop the RewriteRule
        # matching the index candidate's own URI from firing for it.
        r = env.curl_get(self._url(env, "/rewrite_notes/dirtest/"))
        assert r.response["status"] == 200, f"{r}"
        assert r.response["body"] == b"rewritten directory index content\n", \
            f"RewriteRule was skipped for the DirectoryIndex sub-request: {r}"
