import os
import re
import socket
import ssl
import time

import pytest

from .env import H2Conf, H2TestEnv


# BZ 70410: a client RST_STREAM(CANCEL) racing a response nghttp2 has not
# yet written to the wire makes nghttp2 call on_frame_not_send_cb with the
# stream already gone (NGHTTP2_ERR_STREAM_CLOSED). Returning non-zero there
# used to tear down the whole connection (AH03402 "proto error -> shutdown"),
# killing every other stream on it, not just the cancelled one.
#
# The race is a genuine timing window, not something this test can force
# deterministically, so it is driven as a best-effort loop: a small worker
# pool and pinning client and server to one CPU (both best effort, skipped
# where unavailable) make it reproduce reliably in practice, but a run that
# never hits the window at all is treated as inconclusive, not a pass.
@pytest.mark.skipif(condition=H2TestEnv.is_unsupported(), reason="mod_http2 not supported here")
class TestRstFrameNotSend:

    DELAYS = [0, 0.00005, 0.0001, 0.0002, 0.0005, 0.001, 0.002]
    STREAMS_PER_CONN = 20
    MAX_ATTEMPTS = 20

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        # a single, tightly constrained worker narrows the gap between
        # submitting the response and the actual socket write, which is
        # what gives the client's immediate RST a window to race it at all
        conf = H2Conf(env, extras={
            'base': [
                "<IfModule mpm_event_module>",
                "    StartServers 1",
                "    ServerLimit 1",
                "    ThreadsPerChild 4",
                "    MaxRequestWorkers 4",
                "    MinSpareThreads 1",
                "    MaxSpareThreads 4",
                "</IfModule>",
            ],
        })
        conf.add_vhost_cgi()
        conf.install()
        assert env.apache_restart() == 0
        # the tight worker pool above is what narrows the race window, but it
        # also means a burst of streams can genuinely hit MaxRequestWorkers;
        # that is expected here, not a sign of a stuck/leaked worker
        env.httpd_error_log.add_ignored_lognos(['AH00484'])
        yield
        env.httpd_error_log.remove_ignored_lognos(['AH00484'])

    @staticmethod
    def _frame(ftype, flags, sid, payload=b""):
        return (len(payload).to_bytes(3, 'big') + bytes([ftype, flags])
                + (sid & 0x7fffffff).to_bytes(4, 'big') + payload)

    @staticmethod
    def _lit_indexed_name(idx, value):
        # literal header field without indexing, indexed name (idx < 16)
        v = value.encode()
        return bytes([idx, len(v)]) + v

    def _pin_to_one_cpu(self, env):
        # best effort: narrows the scheduling window so the race reproduces
        # reliably; silently skipped where sched_setaffinity is unavailable
        if not hasattr(os, 'sched_setaffinity'):
            return
        try:
            cpu = next(iter(os.sched_getaffinity(0)))
            os.sched_setaffinity(0, {cpu})
            with open(os.path.join(env.server_dir, 'logs', 'httpd.pid')) as f:
                master_pid = int(f.read().strip())
            # the master forked its (single, ServerLimit=1) child before we
            # ever get here, so pin every httpd process, parent and child
            for pid_s in os.listdir('/proc'):
                if not pid_s.isdigit():
                    continue
                try:
                    with open(f'/proc/{pid_s}/comm') as f:
                        comm = f.read().strip()
                    with open(f'/proc/{pid_s}/status') as f:
                        ppid = next(int(ln.split()[1]) for ln in f if ln.startswith('PPid:'))
                except OSError:
                    continue
                if comm == 'httpd' and (int(pid_s) == master_pid or ppid == master_pid):
                    # affinity is per-thread on Linux: pin every thread of
                    # the (possibly multi-threaded) process, not just its
                    # thread-group leader
                    task_dir = f'/proc/{pid_s}/task'
                    for tid_s in os.listdir(task_dir):
                        os.sched_setaffinity(int(tid_s), {cpu})
        except OSError:
            pass

    def _race_once(self, env, authority):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        raw = socket.create_connection(("127.0.0.1", env.https_port), timeout=10)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s = ctx.wrap_socket(raw, server_hostname=authority)
        if s.selected_alpn_protocol() != "h2":
            s.close()
            pytest.skip("server did not negotiate h2")
        buf = bytearray()
        killed = False

        def recv_some(timeout):
            s.settimeout(timeout)
            try:
                chunk = s.recv(65536)
            except (socket.timeout, ssl.SSLError):
                return False
            if not chunk:
                return False
            buf.extend(chunk)
            return True

        def handle():
            nonlocal killed
            while len(buf) >= 9:
                ln = int.from_bytes(buf[:3], 'big')
                if len(buf) < 9 + ln:
                    return
                ftype, flags = buf[3], buf[4]
                payload = bytes(buf[9:9 + ln])
                del buf[:9 + ln]
                if ftype == 0x04 and not flags & 0x1:          # SETTINGS
                    s.sendall(self._frame(0x04, 0x1, 0))
                elif ftype == 0x06 and not flags & 0x1:        # PING
                    s.sendall(self._frame(0x06, 0x1, 0, payload))
                elif ftype == 0x07:                            # GOAWAY
                    err = int.from_bytes(payload[4:8], 'big')
                    if err != 0:
                        killed = True

        def pump(wait):
            end = time.time() + wait
            while True:
                left = end - time.time()
                if left <= 0 and not s.pending():
                    return
                if s.pending() or recv_some(max(left, 0.001)):
                    handle()
                else:
                    return

        try:
            s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
                      self._frame(0x04, 0, 0, (4).to_bytes(2, 'big')
                                  + (2 ** 31 - 1).to_bytes(4, 'big')))
            pump(0.05)
            sid = 1
            hdrs_tail = (self._lit_indexed_name(4, "/alive.json")
                         + self._lit_indexed_name(1, authority))
            for i in range(self.STREAMS_PER_CONN):
                s.sendall(self._frame(0x01, 0x05, sid, b"\x82\x87" + hdrs_tail))
                d = self.DELAYS[i % len(self.DELAYS)]
                if d:
                    time.sleep(d)
                s.sendall(self._frame(0x03, 0, sid, (8).to_bytes(4, 'big')))  # RST_STREAM, CANCEL
                pump(0.01)
                sid += 2
            pump(0.3)
        except (BrokenPipeError, ConnectionResetError, OSError):
            killed = True
        finally:
            try:
                s.close()
            except OSError:
                pass
        return killed

    def test_h2_117_01_rst_races_response_does_not_kill_connection(self, env):
        authority = f"cgi.{env.http_tld}"
        self._pin_to_one_cpu(env)
        pos = env.httpd_error_log.current_pos()
        for _ in range(self.MAX_ATTEMPTS):
            killed = self._race_once(env, authority)
            assert not killed, \
                "client RST racing the response killed the whole connection (BZ 70410)"

        # the race actually firing is what this test needs to say anything;
        # a run that never hits the window is inconclusive, not a pass
        if not env.httpd_error_log.wait_for(
                re.compile(r'.*not sent FRAME.*'), pos, timeout=0.1):
            pytest.skip("RST/response race did not trigger in any attempt")

        # the connection's worker pool must still be fully functional
        r = env.curl_get(env.mkurl("https", "cgi", "/alive.json"), options=["--http2"])
        assert r.response, f"{r}"
        assert 200 == r.response["status"]
