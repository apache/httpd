import glob
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from .env import H3Conf, data_bytes

SPOOL_SIZE = 65536
MAX_SIZE = 20 * 1024 * 1024


def _worker_pid(env, timeout=10):
    """pid of the most recently started event-MPM worker: the forked child
    handling QUIC connections, whose RSS is what H3RequestBodySpoolSize is
    meant to bound (not the foreground master's)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        pid = None
        with open(env.httpd_error_log.path) as fd:
            for line in fd:
                if "event thread started" in line:
                    pid = int(line.split("pid ")[1].split(":")[0])
        if pid is not None:
            return pid
        time.sleep(0.1)
    raise RuntimeError("worker pid not found in error log")


def _rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as fd:
            for line in fd:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except FileNotFoundError:
        return None
    return None


def _spool_files():
    return glob.glob(os.path.join(tempfile.gettempdir(), "h3body.*"))


def _start_piped_put(env, url):
    """A curl PUT reading its body from a pipe, to control exactly how much
    is sent before killing it. pyhttpd.curl.CurlPiper does the same thing
    but hardcodes a plain POST without --http3-only, so this mirrors it
    narrowly for an HTTP/3 PUT instead of extending shared test infra for
    one test."""
    args, _ = env.curl_complete_args([url], timeout=30, options=[
        "--http3-only", "-T", "-", "-X", "PUT",
    ])
    args.append(url)
    return subprocess.Popen(args, stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


class TestBodySpool:
    """H3RequestBodySpoolSize: a request body above the threshold is
    spooled to a temp file instead of growing an in-memory buffer without
    bound. H3MaxRequestBodySize remains the hard cap either way."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost(directives=[
            f"H3RequestBodySpoolSize {SPOOL_SIZE}",
            f"H3MaxRequestBodySize {MAX_SIZE}",
        ]).install()
        assert env.apache_restart() == 0

    @pytest.mark.parametrize("size", [
        SPOOL_SIZE - 1024, SPOOL_SIZE, SPOOL_SIZE + 5 * 1024 * 1024,
    ])
    def test_h3_114_01_served_correctly_around_threshold(self, env, size):
        body = data_bytes(size)
        r = env.h3_client(timeout=30).request("POST", "/cgi/raw-echo.py", body=body)
        assert r.status == 200, f"{r}"
        assert r.body == body

    def test_h3_114_02_over_max_size_rejected(self, env):
        r = env.h3_client(timeout=30).request(
            "POST", "/cgi/raw-echo.py", body=data_bytes(MAX_SIZE + 1024 * 1024))
        assert r.status == 413, f"{r}"

    def test_h3_114_03_no_leftover_spool_file_after_success(self, env):
        before = set(_spool_files())
        body = data_bytes(SPOOL_SIZE + 1024 * 1024)
        r = env.h3_client(timeout=30).request("POST", "/cgi/raw-echo.py", body=body)
        assert r.status == 200, f"{r}"
        after = set(_spool_files())
        assert after == before, f"leftover spool files: {after - before}"


class TestBodySpoolProxied:
    """mod_proxy sets the buckets of a request body aside between reads,
    which must not cost later reads the spool file."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost(directives=[
            f"H3RequestBodySpoolSize {SPOOL_SIZE}",
            f"H3MaxRequestBodySize {MAX_SIZE}",
            f"ProxyPass /proxy/ http://127.0.0.1:{env.http_port}/",
        ]).install()
        assert env.apache_restart() == 0

    @pytest.mark.parametrize("size", [
        SPOOL_SIZE, SPOOL_SIZE + 1, SPOOL_SIZE + 5 * 1024 * 1024,
    ])
    def test_h3_114_05_proxied_around_threshold(self, env, size):
        body = data_bytes(size)
        r = env.h3_client(timeout=30).request("POST", "/proxy/cgi/raw-echo.py", body=body)
        assert r.status == 200, f"{r}"
        assert r.body == body

    def test_h3_114_06_proxied_curl_upload(self, env):
        env.require_curl_http3()
        url = env.mkurl("https", "test1", "/proxy/cgi/raw-echo.py")
        srcfile = os.path.join(env.gen_dir, "h3_114_proxied.bin")
        with open(srcfile, "wb") as fd:
            fd.write(data_bytes(SPOOL_SIZE + 1024 * 1024))
        r = env.curl_raw(url, timeout=30, options=[
            "--http3-only", "-X", "POST", "-T", srcfile, "-o", "/dev/null",
        ])
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200, f"{r.response}"

    def test_h3_114_07_no_leftover_spool_file_after_proxied(self, env):
        before = set(_spool_files())
        body = data_bytes(SPOOL_SIZE + 1024 * 1024)
        r = env.h3_client(timeout=30).request("POST", "/proxy/cgi/raw-echo.py", body=body)
        assert r.status == 200, f"{r}"
        after = set(_spool_files())
        assert after == before, f"leftover spool files: {after - before}"


class TestBodySpoolConcurrency:
    """Memory stays bounded by H3RequestBodySpoolSize * concurrent streams,
    not by body size * concurrent streams, which is the leak BZ 70412
    reports."""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost(directives=[
            f"H3RequestBodySpoolSize {SPOOL_SIZE}",
            f"H3MaxRequestBodySize {MAX_SIZE}",
            "H3IdleTimeout 5",
        ]).install()
        assert env.apache_restart() == 0

    def test_h3_114_10_concurrent_uploads_bounded_memory(self, env):
        env.require_curl_http3()
        url = env.mkurl("https", "test1", "/cgi/raw-echo.py")
        n = 6
        body_size = 8 * 1024 * 1024
        srcfile = os.path.join(env.gen_dir, "h3_114_body.bin")
        with open(srcfile, "wb") as fd:
            fd.write(data_bytes(body_size))

        pid = _worker_pid(env)
        baseline_kb = _rss_kb(pid)

        def do_put(_i):
            return env.curl_raw(url, timeout=60, options=[
                "--http3-only", "-X", "PUT", "-T", srcfile,
                "--limit-rate", "2M", "-o", "/dev/null",
            ])

        peak_kb = baseline_kb
        with ThreadPoolExecutor(max_workers=n) as pool:
            futures = [pool.submit(do_put, i) for i in range(n)]
            while not all(f.done() for f in futures):
                sample = _rss_kb(pid)
                if sample is not None:
                    peak_kb = max(peak_kb, sample)
                time.sleep(0.2)
            results = [f.result() for f in futures]

        for r in results:
            assert r.exit_code == 0, f"{r}"
            assert r.response["status"] == 200, f"{r.response}"

        delta_kb = peak_kb - baseline_kb
        # A generous fixed per-connection overhead (TLS, QUIC, pools), well
        # above what spooling itself costs (n * H3RequestBodySpoolSize) and
        # well below what a regression to full body-size buffering would
        # cost (n * body_size, here 48MB).
        budget_kb = n * 4 * 1024
        assert delta_kb < budget_kb, \
            f"worker RSS grew {delta_kb}KB for {n} concurrent {body_size}-byte " \
            f"uploads (budget {budget_kb}KB); request bodies may not be spooling"

    def test_h3_114_11_client_abort_mid_upload_leaves_no_spool_file(self, env):
        env.require_curl_http3()
        url = env.mkurl("https", "test1", "/cgi/raw-echo.py")
        proc = _start_piped_put(env, url)
        try:
            chunk = data_bytes(1024 * 1024)
            for _ in range(4):
                proc.stdin.write(chunk)
                proc.stdin.flush()
                time.sleep(0.2)
            assert _spool_files(), "expected a spool file for an upload past the threshold"
        finally:
            proc.kill()
            proc.wait(timeout=10)

        deadline = time.time() + 15
        while time.time() < deadline:
            if not _spool_files():
                break
            time.sleep(0.5)
        else:
            pytest.fail("spool file(s) left behind after the client was killed")


class TestBodySpoolMktempFailure:
    """Regression test for the heap overflow once present in on_recv_data():
    once apr_file_mktemp() fails and a stream permanently falls back to its
    in-memory buffer, growing that buffer past H3RequestBodySpoolSize must
    not corrupt the heap. LD_PRELOAD forces every mktemp()/mkostemp() call
    for the spool file's own template to fail, so the fallback path is
    exercised deterministically without needing to exhaust a real
    filesystem."""

    SHIM_SRC = """\
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>

static int should_fail(const char *template)
{
    const char *base = strrchr(template, '/');
    base = base ? base + 1 : template;
    return strncmp(base, "h3body.", 7) == 0;
}

#define WRAP(name, params, args) \\
    int name params { \\
        if (should_fail(tmpl)) { errno = ENOSPC; return -1; } \\
        static int (*real) params = NULL; \\
        if (!real) real = (int (*) params)dlsym(RTLD_NEXT, #name); \\
        return real args; \\
    }

WRAP(mkstemp, (char *tmpl), (tmpl))
WRAP(mkstemp64, (char *tmpl), (tmpl))
WRAP(mkostemp, (char *tmpl, int flags), (tmpl, flags))
WRAP(mkostemp64, (char *tmpl, int flags), (tmpl, flags))
"""

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env, tmp_path_factory):
        H3Conf(env).add_h3_vhost(directives=[
            f"H3RequestBodySpoolSize {SPOOL_SIZE}",
            f"H3MaxRequestBodySize {MAX_SIZE}",
        ]).install()

        src = tmp_path_factory.mktemp("h3_114_shim") / "h3mktempfail.c"
        so = src.with_suffix(".so")
        src.write_text(cls.SHIM_SRC)
        subprocess.run(["gcc", "-shared", "-fPIC", "-Wall", "-Wextra",
                        "-o", str(so), str(src), "-ldl"],
                       capture_output=True, check=True, timeout=30)

        env.set_httpd_env("LD_PRELOAD", str(so))
        env.httpd_error_log.add_ignored_matches([
            r".*could not create request body spool file.*",
            r".*exit signal Abort.*",
        ])
        assert env.apache_restart() == 0
        yield
        env.set_httpd_env("LD_PRELOAD", None)
        env.httpd_error_log.clear_ignored_matches()
        assert env.apache_restart() == 0

    def test_h3_114_20_mktemp_failure_falls_back_without_crashing(self, env):
        pid_before = _worker_pid(env)
        body = data_bytes(5 * 1024 * 1024)
        r = env.h3_client(timeout=30).request("POST", "/cgi/raw-echo.py", body=body)
        assert r.status == 200, f"{r}"
        assert r.body == body
        assert _worker_pid(env) == pid_before, "worker crashed and respawned"

    def test_h3_114_21_mktemp_failure_over_max_size_still_413(self, env):
        pid_before = _worker_pid(env)
        r = env.h3_client(timeout=30).request(
            "POST", "/cgi/raw-echo.py", body=data_bytes(MAX_SIZE + 1024 * 1024))
        assert r.status == 413, f"{r}"
        assert _worker_pid(env) == pid_before, "worker crashed and respawned"
