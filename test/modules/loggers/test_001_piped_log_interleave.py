import inspect
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from pyhttpd.conf import HttpdConf
from .env import LoggersTestEnv

# PR 54339: a log line longer than PIPE_BUF (4096 bytes on Linux) written
# to a piped CustomLog can be interleaved with another process' or
# thread's write to the same pipe, corrupting both records. The fix
# truncates such a line to PIPE_BUF instead of serializing writes, so a
# payload longer than that comes out shorter but still intact. This
# drives many concurrent requests, each carrying a long, per-request
# homogeneous header value, through a piped CustomLog, and asserts that
# every captured record is structurally well-formed: "<reqid>:<payload>"
# where payload is some number (possibly truncated, but always
# non-empty and homogeneous) of copies of a single character chosen
# from reqid. Interleaving mixes characters from two different requests
# into one record, which the regex/homogeneity check below catches
# regardless of timing or truncation point.

PAYLOAD_LEN = 20000
N_REQUESTS = 150
CONCURRENCY = 40
LINE_RE = re.compile(r"^(\d+):([A-Za-z]+)$")


class TestPipedLogInterleave:

    @staticmethod
    def _wait_file_size_stable(path, timeout):
        deadline = time.time() + timeout
        prev = -1
        while time.time() < deadline:
            cur = os.path.getsize(path) if os.path.exists(path) else 0
            if cur == prev:
                return
            prev = cur
            time.sleep(1)

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        capture_script = os.path.join(
            os.path.dirname(inspect.getfile(TestPipedLogInterleave)),
            "piped_log_capture.py")
        cls.log_path = os.path.join(env.gen_dir, "test_piped_log_interleave.log")
        if os.path.exists(cls.log_path):
            os.remove(cls.log_path)
        conf = HttpdConf(env, extras={
            "base": [
                "LimitRequestFieldSize 1048576",
                'LogFormat "%{X-Reqid}i:%{X-Payload}i" reqtest',
                f'CustomLog "|{sys.executable} {capture_script} {cls.log_path}" reqtest',
            ]
        })
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], doc_root="htdocs/test1")
        conf.end_vhost()
        assert conf.install_conf_fast() == 0
        # Every request's payload is well over PIPE_BUF, so the fix's
        # truncation kicks in on purpose; its one-per-process warning
        # is expected here, not a real error.
        env.httpd_error_log.add_ignored_matches([
            r'.*a piped log entry was longer than \d+ bytes and has '
            r'been truncated.*',
        ])

    def test_loggers_001_01_piped_log_not_interleaved(self, env):
        host = f"test1.{env.http_tld}:{env.http_port}"

        def one_request(reqid):
            fillchar = chr(ord('A') + (reqid % 26))
            payload = fillchar * PAYLOAD_LEN
            req = (f"GET / HTTP/1.1\r\n"
                   f"Host: {host}\r\n"
                   f"X-Reqid: {reqid}\r\n"
                   f"X-Payload: {payload}\r\n"
                   f"Connection: close\r\n\r\n")
            resp = env.raw_request(req)
            assert resp.startswith(b"HTTP/1.1 200"), resp[:200]

        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            list(pool.map(one_request, range(N_REQUESTS)))

        # The piped receiver throttles itself on purpose (see
        # piped_log_capture.py); wait for it to fully drain the pipe.
        # (env.apache_stop() first would avoid this poll, but its
        # process-group reap can SIGTERM a still-draining receiver.)
        self._wait_file_size_stable(self.log_path, timeout=60)

        with open(self.log_path, "rb") as f:
            raw = f.read()
        ends_with_newline = raw.endswith(b"\n")
        all_lines = [l for l in raw.decode("ascii", errors="replace").split("\n") if l]
        # "-:-" is an unrelated request without our test headers (e.g. a
        # harness liveness check against the same vhost); not part of
        # what this test drives, so it is not evidence either way.
        lines = [l for l in all_lines if l != "-:-"]
        # Only the true last line of the file (not of the filtered list)
        # can be a partial write still in flight.
        last_is_eof = bool(all_lines) and bool(lines) and all_lines[-1] == lines[-1]

        bad = []
        seen = set()
        n = len(lines)
        for i, line in enumerate(lines):
            is_last = (i == n - 1)
            m = LINE_RE.match(line)
            if not m:
                # An unterminated final record (the capture process'
                # write was still in flight when we read the file) can
                # fail to match; anywhere else, it is real corruption.
                if is_last and last_is_eof and not ends_with_newline:
                    continue
                bad.append((i + 1, "does not match <reqid>:<payload>", line[:60]))
                continue

            reqid, payload = int(m.group(1)), m.group(2)
            expected = chr(ord('A') + (reqid % 26))
            homogeneous = len(payload) > 0 and all(c == expected for c in payload)

            if not homogeneous:
                bad.append((i + 1, f"payload not homogeneous (expected '{expected}')", line[:60]))
            elif len(payload) > PAYLOAD_LEN:
                bad.append((i + 1, f"payload length {len(payload)} > {PAYLOAD_LEN}", line[:60]))
            elif reqid in seen:
                bad.append((i + 1, f"duplicate reqid {reqid}", line[:60]))
            else:
                seen.add(reqid)

        assert len(lines) == N_REQUESTS, f"expected {N_REQUESTS} records, got {len(lines)}"
        assert not bad, f"interleaved/corrupted log records: {bad[:10]}"
