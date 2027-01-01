import re
import socket

import pytest

from pyhttpd.conf import HttpdConf


class TestForwardProxy:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        conf = HttpdConf(env)
        conf.start_vhost(domains=[env.d_forward], port=env.http_port)
        conf.add([
            "ProxyRequests On",
            "ProxyVia On",
            "LogLevel proxy:trace5",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0

    def _proxy_connect(self, env, hostname):
        start_pos = env.httpd_error_log.current_pos()
        env.curl_raw(f"https://{hostname}:8443", options=[
            '-x', f'http://localhost:{env.http_port}',
            '-k',
            '--connect-timeout', '5',
            '--max-time', '10',
        ])
        return start_pos

    def _check_no_ah10262(self, env, start_pos):
        found = env.httpd_error_log.wait_for(
            re.compile(r'.*AH10262.*'), start_pos, timeout=2)
        env.httpd_error_log.ignore_recent(
            lognos=["AH00898", "AH00961", "AH02327"],
            matches=[r'.*proxy:error.*', r'.*proxy_connect:error.*'])
        return found

    # Long DNS name (>14 chars) must not trigger AH10262 "overlong proxy
    # URL scheme".
    def test_proxy_010_01(self, env):
        long_host = "www.thisisaverylonghostaddressblablablabla123.com"
        start_pos = self._proxy_connect(env, long_host)
        found = self._check_no_ah10262(env, start_pos)
        assert not found, "Long hostname should not trigger AH10262"

    # Short DNS name — control test.
    def test_proxy_010_02(self, env):
        short_host = "www.vshn.com"
        start_pos = self._proxy_connect(env, short_host)
        found = self._check_no_ah10262(env, start_pos)
        assert not found, "Short hostname should not trigger AH10262"

    # The bytes after a rejected CONNECT can be data for the tunnel. They
    # must not be answered as a request (RFC 9931, section 8).
    @pytest.mark.parametrize("target", [
        "localhost:1",                 # port not in AllowCONNECT
        "doesnotexist.invalid:443",    # host not found
    ])
    def test_proxy_010_03(self, env, target):
        with socket.create_connection(('localhost', env.http_port),
                                      timeout=10) as s:
            s.sendall(f"CONNECT {target} HTTP/1.1\r\n"
                      f"Host: {target}\r\n\r\n"
                      f"GET / HTTP/1.1\r\n"
                      f"Host: {env.d_forward}\r\n\r\n".encode())
            data = b''
            while chunk := s.recv(4096):
                data += chunk
        env.httpd_error_log.ignore_recent(
            lognos=["AH00898"],
            matches=[r'.*proxy:error.*', r'.*proxy_connect:error.*'])
        assert data.count(b'HTTP/1.1 ') == 1, data
        assert b'\r\nConnection: close\r\n' in data, data
