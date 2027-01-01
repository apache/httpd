"""Security hardening tests for mod_proxy_connect:

- AllowCONNECT rejects out-of-range (>65535), overflow, signed/negative range
  bounds, and inverted port ranges (end < start), while accepting valid ports,
  ranges (including 0-65535), and None.
- Disallowed ports, AllowCONNECT None, hostname-matched ProxyBlock targets,
  and malformed authority-form CONNECT targets (missing port / host) are
  rejected BEFORE any DNS lookup is performed.
- Valid CONNECT tunnels and chained ProxyRemote CONNECT requests work as
  expected.
"""
import re
import socket

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.conf import HttpdConf
from .backend_fakers import Backend

NOT_BACKPORTED = not_backported("gh-1436", "mod_proxy_connect hardening")
SKIP_NOT_BACKPORTED = skip_not_backported(
    "gh-1436", "mod_proxy_connect hardening")


def _send_raw(port, raw_bytes):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(raw_bytes)
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def _status_code(raw_resp):
    first_line = raw_resp.split(b"\r\n", 1)[0].decode("latin1")
    m = re.match(r"HTTP/\d\.\d (\d{3})\b", first_line)
    assert m, f"unexpected status line: {first_line!r}"
    return int(m.group(1))


class _EchoTunnelBackend(Backend):
    """TCP listener used as an allowed CONNECT target."""

    def _make_response(self, data):
        self.requests += 1
        return b"ECHO:" + data


class _UpstreamConnectProxy(Backend):
    """Minimal upstream CONNECT proxy that accepts CONNECT and echoes bytes."""

    def _handle_connection(self, c, read_buffer):
        c.settimeout(5)
        req = b""
        while b"\r\n\r\n" not in req:
            chunk = c.recv(4096)
            if not chunk:
                return
            req += chunk
        self._request = req
        self.requests += 1
        c.sendall(b"HTTP/1.0 200 Connection Established\r\n\r\n")
        payload = c.recv(4096)
        if payload:
            c.sendall(b"CHAINED:" + payload)


class TestProxyConnectConfig:

    @pytest.mark.parametrize("directive", [
        pytest.param("AllowCONNECT 65536", marks=NOT_BACKPORTED),
        pytest.param("AllowCONNECT 99999999999999999999999999",
                     marks=NOT_BACKPORTED),
        pytest.param("AllowCONNECT 443-65536", marks=NOT_BACKPORTED),
        pytest.param("AllowCONNECT 443--1", marks=NOT_BACKPORTED),
        pytest.param("AllowCONNECT 443-+500", marks=NOT_BACKPORTED),
        "AllowCONNECT 443-",
        pytest.param("AllowCONNECT 8443-443", marks=NOT_BACKPORTED),
        "AllowCONNECT -443",
        "AllowCONNECT +443",
    ])
    def test_proxy_22_01_invalid_allowconnect_rejected(self, env, directive):
        env.require(env.has_shared_module("proxy_connect"),
                    "mod_proxy_connect not available",
                    dep="mod_proxy_connect")
        r = env.configtest(["ProxyRequests On", directive])
        assert r.exit_code != 0, (
            f"{directive!r} unexpectedly passed syntax check"
        )

    @pytest.mark.parametrize("directive", [
        "AllowCONNECT 443",
        "AllowCONNECT 443 563",
        "AllowCONNECT 443-443",
        "AllowCONNECT 443-8443",
        "AllowCONNECT 65535",
        "AllowCONNECT 0-65535",
        "AllowCONNECT None",
    ])
    def test_proxy_22_02_valid_allowconnect_accepted(self, env, directive):
        env.require(env.has_shared_module("proxy_connect"),
                    "mod_proxy_connect not available",
                    dep="mod_proxy_connect")
        r = env.configtest(["ProxyRequests On", directive])
        assert r.exit_code == 0, (
            f"{directive!r} failed syntax check: {r.stderr}"
        )


class TestProxyConnectOrdering:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("proxy_connect"),
                    "mod_proxy_connect not available",
                    dep="mod_proxy_connect")
        cls.echo = _EchoTunnelBackend("127.0.0.1")
        cls.echo.start()
        cls.upstream = _UpstreamConnectProxy("127.0.0.1")
        cls.upstream.start()
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port)
        conf.add([
            "ProxyRequests On",
            f"AllowCONNECT 443 {cls.echo.port}",
            "ProxyBlock blocked-host.invalid",
            f"ProxyRemoteMatch ^chained\\.invalid:443$ "
            f"http://127.0.0.1:{cls.upstream.port}",
        ])
        conf.end_vhost()
        conf.add([f"Listen {env.http_port2}"])
        conf.start_vhost(domains=[f"none.{env.http_tld}"], port=env.http_port2)
        conf.add([
            "ProxyRequests On",
            "AllowCONNECT None",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield
        cls.echo.stop()
        cls.upstream.stop()

    @SKIP_NOT_BACKPORTED
    def test_proxy_22_03_disallowed_port_skips_dns(self, env):
        pos = env.httpd_error_log.current_pos()
        raw = _send_raw(
            env.http_port,
            f"CONNECT no-dns-disallowed-port.invalid:8443 HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n\r\n".encode(),
        )
        assert _status_code(raw) == 403
        found_dns = env.httpd_error_log.wait_for(
            re.compile(r".*AH02327:.*no-dns-disallowed-port\.invalid.*"),
            pos, timeout=0.5,
        )
        env.httpd_error_log.ignore_recent(lognos=["AH00898"])
        assert not found_dns, "DNS lookup occurred for disallowed CONNECT port"

    @SKIP_NOT_BACKPORTED
    def test_proxy_22_04_allowconnect_none_skips_dns(self, env):
        pos = env.httpd_error_log.current_pos()
        raw = _send_raw(
            env.http_port2,
            f"CONNECT no-dns-none.invalid:443 HTTP/1.1\r\n"
            f"Host: none.{env.http_tld}\r\n\r\n".encode(),
        )
        assert _status_code(raw) == 403
        found_dns = env.httpd_error_log.wait_for(
            re.compile(r".*AH02327:.*no-dns-none\.invalid.*"),
            pos, timeout=0.5,
        )
        env.httpd_error_log.ignore_recent(lognos=["AH00898"])
        assert not found_dns, "DNS lookup occurred under AllowCONNECT None"

    @SKIP_NOT_BACKPORTED
    @pytest.mark.parametrize("target", [
        "blocked-host.invalid:443",
        "BLOCKED-HOST.INVALID:443",
    ])
    def test_proxy_22_05_proxyblock_hostname_skips_dns(self, env, target):
        pos = env.httpd_error_log.current_pos()
        raw = _send_raw(
            env.http_port,
            f"CONNECT {target} HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n\r\n".encode(),
        )
        assert _status_code(raw) == 403
        found_dns = env.httpd_error_log.wait_for(
            re.compile(r".*AH02327:.*blocked-host\.invalid.*", re.IGNORECASE),
            pos, timeout=0.5,
        )
        env.httpd_error_log.ignore_recent(lognos=["AH00898", "AH00916"])
        assert not found_dns, "DNS lookup occurred for ProxyBlock hostname"

    @SKIP_NOT_BACKPORTED
    @pytest.mark.parametrize("target", [
        "missing-port.invalid",
        ":443",
        "port-zero.invalid:0",
        "wrap-high.invalid:65979",
        "wrap-neg.invalid:-65093",
        "plus-port.invalid:+443",
        "octal-port.invalid:0443",
        "user@userinfo.invalid:443",
        "[::1]:65979",
    ])
    def test_proxy_22_06_malformed_authority_rejected_400(self, env, target):
        pos = env.httpd_error_log.current_pos()
        raw = _send_raw(
            env.http_port,
            f"CONNECT {target} HTTP/1.1\r\n"
            f"Host: test1.{env.http_tld}\r\n\r\n".encode(),
        )
        assert _status_code(raw) == 400, f"{target!r} -> {raw!r}"
        found_dns = env.httpd_error_log.wait_for(
            re.compile(r".*AH02327:.*"),
            pos, timeout=0.2,
        )
        env.httpd_error_log.ignore_recent(lognos=["AH00898"])
        assert not found_dns, f"DNS lookup occurred for invalid target {target!r}"

    def test_proxy_22_07_allowed_connect_tunnel_succeeds(self, env):
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=10) as s:
            req = (
                f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\n"
                f"Host: test1.{env.http_tld}\r\n\r\n"
            ).encode()
            s.sendall(req)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = s.recv(4096)
                assert chunk, f"EOF before 200: {head!r}"
                head += chunk
            assert _status_code(head) == 200
            s.sendall(b"ping")
            s.shutdown(socket.SHUT_WR)
            reply = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                reply += chunk
            assert reply == b"ECHO:ping"

    def test_proxy_22_08_chained_remote_connect(self, env):
        with socket.create_connection(("127.0.0.1", env.http_port),
                                      timeout=10) as s:
            req = (
                f"CONNECT chained.invalid:443 HTTP/1.1\r\n"
                f"Host: test1.{env.http_tld}\r\n\r\n"
            ).encode()
            s.sendall(req)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = s.recv(4096)
                assert chunk, f"EOF before 200: {head!r}"
                head += chunk
            assert _status_code(head) == 200
            s.sendall(b"hello")
            s.shutdown(socket.SHUT_WR)
            reply = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                reply += chunk
            assert reply == b"CHAINED:hello"
            assert self.upstream._request.startswith(
                b"CONNECT chained.invalid:443 HTTP/1.0\r\n"
            )
