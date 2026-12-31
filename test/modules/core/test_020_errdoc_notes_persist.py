"""internal_internal_redirect() (modules/http/http_request.c) used to hand
the request_rec created for an ErrorDocument's internal redirect a brand
new, empty notes table, so any note set by a module while handling the
original request (e.g. mod_proxy_http's "proxy-status" and
"proxy-source-port") was lost: %{name}n in LogFormat read "-" for it once
an ErrorDocument with a local URL (as opposed to inline quoted text) had
redirected the request. BZ 69772.

log_note() (modules/loggers/mod_log_config.c) now walks the r->prev chain
to find a note set on an earlier request in the redirect chain, rather
than notes being copied onto the new request -- which would let unrelated
per-request control flags leak into redirected requests. This includes
the case where the ErrorDocument target itself errors out (a genuine
recursive error, reported directly rather than chased through yet another
ErrorDocument -- see test_015_errdoc_recursive_text.py -- but still logged
against a request whose notes must still be reachable). The inline
quoted-text ErrorDocument form never creates a new request via an internal
redirect, so it must keep working exactly as before.
"""

import http.server
import os
import threading

import pytest

from pyhttpd.conf import HttpdConf


class _FailingBackend:
    """Backend that always answers 500, so ProxyErrorOverride triggers the
    server's own ErrorDocument handling for every request.
    """

    def __init__(self, port):
        self._port = port
        self._server = None
        self._thread = None

    def start(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(500)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"backend failure\n")

            def log_message(self, *args):
                pass

        self._server = http.server.HTTPServer(("127.0.0.1", self._port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever,
                                         daemon=True)
        self._thread.start()

    def stop(self):
        self._server.shutdown()
        self._thread.join(timeout=5)


class TestErrdocNotesPersist:
    LOG_FILE = "test_020_errdoc_notes.log"

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        backend = _FailingBackend(env.http_port2)
        backend.start()

        conf = HttpdConf(env)
        conf.add([
            'LogFormat "notes:[%{proxy-status}n][%{proxy-source-port}n] '
            'uri=%U" errdoc_notes',
            f'CustomLog logs/{cls.LOG_FILE} errdoc_notes',
            'ProxyErrorOverride On',
            '<Location "/errdoc_notes/backend/">',
            '    ErrorDocument 500 /errdoc_notes/final.html',
            '</Location>',
            '<Location "/errdoc_notes/recursive/">',
            '    ErrorDocument 500 /errdoc_notes/missing.html',
            '</Location>',
            '<Location "/errdoc_notes/inline/">',
            '    ErrorDocument 500 "Custom inline error text"',
            '</Location>',
            f'ProxyPass "/errdoc_notes/backend/" "http://127.0.0.1:{env.http_port2}/"',
            f'ProxyPass "/errdoc_notes/recursive/" "http://127.0.0.1:{env.http_port2}/"',
            f'ProxyPass "/errdoc_notes/inline/" "http://127.0.0.1:{env.http_port2}/"',
        ])
        conf.install()
        assert env.apache_restart() == 0
        yield
        backend.stop()

    def _log_line(self, env, uri):
        log_path = os.path.join(env.server_logs_dir, self.LOG_FILE)
        with open(log_path) as f:
            lines = [l.strip() for l in f if f"uri={uri}" in l]
        assert len(lines) == 1, f"expected 1 log line for {uri}, got {lines}"
        return lines[0]

    def _clear_log(self, env):
        open(os.path.join(env.server_logs_dir, self.LOG_FILE), 'w').close()

    def test_core_020_01_notes_persist_after_errordoc_redirect(self, env):
        self._clear_log(env)
        r = env.curl_get(env.mkurl("http", "core", "/errdoc_notes/backend/x"))
        # ErrorDocument reports the original error status, even though the
        # body comes from the custom page
        assert r.response["status"] == 500, f"{r}"
        assert b"final error page content" in r.response["body"], f"{r}"

        line = self._log_line(env, "/errdoc_notes/backend/x")
        # proxy-status must show the backend's real status, not "-"
        assert "notes:[500][" in line, \
            f"proxy-status note did not survive the ErrorDocument redirect: {line}"
        # proxy-source-port must show a real port, not "-"
        assert "][-]" not in line, \
            f"proxy-source-port note did not survive the ErrorDocument redirect: {line}"

    def test_core_020_02_notes_persist_into_genuine_recursive_error(self, env):
        # the ErrorDocument target is itself missing: a genuine recursive
        # error, reported directly instead of being chased through another
        # ErrorDocument (see test_015), but the request this gets logged
        # against must still carry the original backend's notes
        self._clear_log(env)
        r = env.curl_get(env.mkurl("http", "core", "/errdoc_notes/recursive/x"))
        assert r.response["status"] == 500, f"{r}"
        assert b"Additionally, a 404 Not Found" in r.response["body"], f"{r}"

        line = self._log_line(env, "/errdoc_notes/recursive/x")
        assert "notes:[500][" in line, \
            f"proxy-status note did not survive into the recursive-error " \
            f"request: {line}"
        assert "][-]" not in line, \
            f"proxy-source-port note did not survive into the " \
            f"recursive-error request: {line}"

    def test_core_020_03_inline_text_errordoc_unaffected(self, env):
        # the inline quoted-text ErrorDocument form never creates a new
        # request via an internal redirect, so this path must keep working
        # exactly as before: notes were never lost here in the first place
        self._clear_log(env)
        r = env.curl_get(env.mkurl("http", "core", "/errdoc_notes/inline/x"))
        assert r.response["status"] == 500, f"{r}"
        assert b"Custom inline error text" in r.response["body"], f"{r}"

        line = self._log_line(env, "/errdoc_notes/inline/x")
        assert "notes:[500][" in line, f"{line}"
        assert "][-]" not in line, f"{line}"
