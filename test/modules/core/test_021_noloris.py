"""mod_noloris: counting the clients which are slow to send their request."""
import os
import socket
import sys
import time

import pytest

from pyhttpd.conf import HttpdConf
from pyhttpd.env import HttpdTestEnv


@pytest.mark.skipif(condition=not HttpdTestEnv.has_shared_module("noloris"),
                    reason="mod_noloris was not built")
@pytest.mark.skipif(condition=sys.platform != "linux",
                    reason="needs all addresses of 127.0.0.0/8")
class TestNoloris:

    THREADS = 64
    # the parent process runs its monitor hooks every 10 seconds
    MONITOR_WAIT = 12

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        if env.mpm_module not in ("mpm_event", "mpm_worker"):
            pytest.skip("needs a child process with many threads")

    def start(self, env, max_connections):
        conf = HttpdConf(env)
        if "noloris" not in env.static_modules():
            conf.add(f'LoadModule noloris_module "{env.libexec_dir}/mod_noloris.so"')
        conf.add([
            # mod_noloris finds the client address in the scoreboard
            "ExtendedStatus On",
            "StartServers 1",
            "ServerLimit 1",
            f"ThreadLimit {self.THREADS}",
            f"ThreadsPerChild {self.THREADS}",
            f"MaxRequestWorkers {self.THREADS}",
            "MinSpareThreads 1",
            f"MaxSpareThreads {self.THREADS}",
            "ClientRecheckTime 1",
            f"MaxClientConnections {max_connections}",
        ])
        conf.add_vhost_test1()
        conf.install()
        # ThreadLimit does not change with a graceful restart
        assert env.apache_stop() == 0
        assert env.apache_restart() == 0

    # a client which does not get to the end of its request
    def slow_client(self, env, address):
        s = socket.create_connection(("127.0.0.1", env.http_port), timeout=5,
                                     source_address=(address, 0))
        s.sendall(b"GET / HTTP/1.1\r\nHost: ")
        return s

    def is_served(self, env, address):
        s = self.slow_client(env, address)
        try:
            s.sendall(f"test1.{env.http_tld}\r\nConnection: close\r\n\r\n".encode())
            return s.recv(8) == b"HTTP/1.1"
        except OSError:
            return False
        finally:
            s.close()

    # The clients are counted in the parent process, with the limits of the
    # configuration above, and there are more of them than a quarter of the
    # threads.
    def test_core_021_01_ban(self, env):
        self.start(env, max_connections=1)
        pid = env.read_pid_file()
        clients = [self.slow_client(env, f"127.0.1.{i}")
                   for i in range(1, self.THREADS - 8)]
        time.sleep(self.MONITOR_WAIT)
        os.kill(pid, 0)
        assert self.is_served(env, "127.0.0.1")
        assert not self.is_served(env, "127.0.1.1")
        assert not self.is_served(env, f"127.0.1.{self.THREADS - 9}")
        for s in clients:
            s.close()
        env.httpd_error_log.ignore_recent(matches=[
            r'.*noloris: banning.*', r'.*Dropping connection from banned IP.*',
        ])

    @pytest.mark.parametrize("value", ["0", "-1", "abc"])
    def test_core_021_02_config(self, env, value):
        conf = HttpdConf(env)
        if "noloris" not in env.static_modules():
            conf.add(f'LoadModule noloris_module "{env.libexec_dir}/mod_noloris.so"')
        conf.add(f"MaxClientConnections {value}")
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() != 0
        env.httpd_error_log.ignore_recent(matches=[r'.*'])
