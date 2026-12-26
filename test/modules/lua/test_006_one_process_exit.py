import signal
import subprocess
import tempfile
import textwrap
import threading
import time

import pytest

from pyhttpd.conf import HttpdConf
from pyhttpd.instance import signal_group
from pyhttpd.log import HttpdErrorLog

# os/unix/unixd.c's AP_ONE_PROCESS_EXIT_GUARD_CODE: used when the guard
# has to bail out for an exit() reached through a path outside httpd's
# own code (os.exit() here), with no way to recover the status that
# exit() call intended.
GUARD_EXIT_CODE = 70


def _log_since(env, pos):
    with open(env.httpd_error_log.path, errors='replace') as fd:
        fd.seek(pos)
        return fd.read()


class TestOneProcessLuaExit:
    """BZ 69668: a worker thread calling libc exit() directly -- which
    mod_lua's os.exit() does, a real and already-shipped way to reach
    this, not a synthetic one -- bypasses the normal -X (one-process)
    shutdown sequence that otherwise joins the listener and worker
    threads before anything destroys the pools they use. The process
    must still exit cleanly in every case below, with no use-after-free
    and no hang.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("lua"), "mod_lua not built",
                    dep="mod_lua")
        if env.mpm_module != 'mpm_event':
            pytest.skip("only mpm_event arms the one-process exit guard "
                        "this tests; mpm_worker hangs on os.exit() here "
                        "through a separate, pre-existing bug")
        conf = HttpdConf(env, extras={
            'base': textwrap.dedent(f"""
            <Directory "{env.server_docs_dir}/test1/lua">
                SetHandler lua-script
                AllowOverride FileInfo
            </Directory>
            """),
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _run_one_process(self, env, requests, signal_after=None):
        """Start "httpd -X", fire the given requests concurrently (each a
        curl invocation run in a background thread), optionally send
        SIGTERM to the server after `signal_after` seconds, and wait for
        the process to exit on its own. Returns (returncode, stderr,
        log text since start)."""
        inst = env.instance
        assert env.apache_stop() == 0
        pos = env.httpd_error_log.current_pos()
        with tempfile.TemporaryFile() as err:
            proc = subprocess.Popen(
                inst.argv('-X'), env=inst.env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
            try:
                deadline = time.monotonic() + 30
                up = False
                while time.monotonic() < deadline and proc.poll() is None:
                    if inst.all_ports_open():
                        up = True
                        break
                    time.sleep(0.1)
                err.seek(0)
                assert up, f"-X did not come up: {proc.poll()}: {err.read()!r}"

                threads = [threading.Thread(target=env.curl_get, args=(url,),
                                            kwargs={'options': ['--max-time', '6']})
                          for url in requests]
                for t in threads:
                    t.start()
                if signal_after is not None:
                    time.sleep(signal_after)
                    proc.send_signal(signal.SIGTERM)
                for t in threads:
                    t.join(timeout=10)

                try:
                    rc = proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pytest.fail("-X did not exit (hang)")
            finally:
                if proc.poll() is None:
                    signal_group(proc.pid, signal.SIGKILL)
                    proc.wait()
                # whatever it started and outlived it would hold the
                # ports for the next start
                inst._reap_group(proc.pid)
            err.seek(0)
            stderr = err.read().decode(errors='replace')
        text = _log_since(env, pos)
        return rc, stderr, text

    def _assert_clean(self, rc, stderr, text, expected_codes=(0,)):
        assert rc in expected_codes, f"-X exited with {rc}: {stderr}"
        for bad in ('double free', 'corruption', 'exit signal',
                    'Segmentation', 'Abort', 'Sanitizer'):
            assert bad not in stderr, f"-X: {bad!r} on stderr: {stderr}"
        for line in text.splitlines():
            assert not HttpdErrorLog.RE_ERRLOG_CRASH.match(line), \
                f"crash: {line}"
            # Harmlessly always true on a non-ASan build, meaningfully
            # catches the use-after-free on one built with ASan.
            assert not HttpdErrorLog.RE_ERRLOG_ASAN.match(line), \
                f"sanitizer: {line}"

    def test_lua_006_01_plain_sigterm(self, env):
        """No exit() is injected: plain SIGTERM must still work exactly
        as before this fix."""
        rc, stderr, text = self._run_one_process(env, [], signal_after=0.5)
        self._assert_clean(rc, stderr, text)

    def test_lua_006_02_one_process_exit(self, env):
        """The worker thread handling this request calls os.exit(0)
        instead of finishing the response, so the request itself may
        error out or time out -- only the process outcome and the logs
        matter here. exit() is reached through a path outside httpd's
        own code, so the guard cannot recover the status os.exit(0)
        intended and reports GUARD_EXIT_CODE instead of masquerading
        as a clean 0."""
        url = env.mkurl("http", "test1", "/lua/exit.lua")
        rc, stderr, text = self._run_one_process(env, [url])
        self._assert_clean(rc, stderr, text, expected_codes=(GUARD_EXIT_CODE,))

    def test_lua_006_03_sigterm_races_exit(self, env):
        """SIGTERM arrives while a worker is about to call os.exit(0):
        must not hang or crash. os.exit(0) always wins this race in
        practice (the signal-handling thread has more synchronization
        steps to get through first), so the exit code is deterministic."""
        url = env.mkurl("http", "test1", "/lua/exit_slow.lua")
        rc, stderr, text = self._run_one_process(env, [url], signal_after=0.1)
        self._assert_clean(rc, stderr, text, expected_codes=(GUARD_EXIT_CODE,))

    def test_lua_006_04_two_concurrent_exits(self, env):
        """Two requests call os.exit(0) around the same time: neither
        may hang or crash the process."""
        url = env.mkurl("http", "test1", "/lua/exit_slow.lua")
        rc, stderr, text = self._run_one_process(env, [url, url])
        self._assert_clean(rc, stderr, text, expected_codes=(GUARD_EXIT_CODE,))
