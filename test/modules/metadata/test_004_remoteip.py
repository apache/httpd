import os
import re
import socket
import time

import pytest

from pyhttpd.backport import not_backported, skip_not_backported
from pyhttpd.depends import needs_dependency

from pyhttpd.conf import HttpdConf
from .env import MetadataTestEnv

# on the cases that fail without it (the others pass there as well)
PER_VHOST = not_backported("r1938908", "mod_remoteip per-vhost lists",
                           backported_in="2.4.71")


@needs_dependency("mod_remoteip", MetadataTestEnv.has_shared_module("remoteip"),
                  reason="mod_remoteip not available")
class TestRemoteIp:
    LOG_FILE = "test_remoteip.log"
    PEER = "127.0.0.1"
    CLIENT = "203.0.113.7"
    CDN = "198.51.100.9"

    # The test requests come from the internal proxy PEER and carry
    # "X-Forwarded-For: CLIENT, CDN". The proxies are given directly or in
    # a list file, in the server config or in the vhost. Each case expects
    # the client and the (external) proxies seen by mod_remoteip.
    @pytest.mark.parametrize(["scope", "directives", "listed", "proxies"], [
        ["vhost", [f"RemoteIPInternalProxy {PEER}", f"RemoteIPTrustedProxy {CDN}"],
         [], CDN],
        pytest.param("vhost", [f"RemoteIPInternalProxy {PEER}",
                               "RemoteIPTrustedProxyList {list}"],
                     [CDN], CDN, marks=PER_VHOST),
        pytest.param("vhost", ["RemoteIPTrustedProxyList {list}",
                               f"RemoteIPInternalProxy {PEER}"],
                     [CDN], CDN, marks=PER_VHOST),
        pytest.param("vhost", ["RemoteIPTrustedProxy 10.142.1.99",
                               "RemoteIPInternalProxyList {list}"],
                     [PEER, CDN], "-", marks=PER_VHOST),
        ["server", [f"RemoteIPInternalProxy {PEER}", "RemoteIPTrustedProxyList {list}"],
         [CDN], CDN],
    ])
    def test_metadata_004_01(self, env, scope, directives, listed, proxies):
        list_file = os.path.join(env.gen_dir, "remoteip_proxies.lst")
        with open(list_file, "w") as f:
            f.write("".join(f"{ip}\n" for ip in listed))
        lines = [d.format(list=list_file) for d in directives]
        conf = HttpdConf(env, extras={
            "base": [
                "RemoteIPHeader X-Forwarded-For",
                f'CustomLog logs/{self.LOG_FILE} "%a %{{remoteip-proxy-ip-list}}n"',
            ] + (lines if scope == "server" else [])
        })
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], doc_root="htdocs/test1")
        if scope == "vhost":
            conf.add(lines)
        conf.end_vhost()
        assert conf.install_conf_fast() == 0

        log_path = os.path.join(env.server_logs_dir, self.LOG_FILE)
        open(log_path, 'w').close()
        r = env.curl_get(env.mkurl("https", "test1", "/"), options=[
            '-H', f"X-Forwarded-For: {self.CLIENT}, {self.CDN}"])
        assert r.response["status"] == 200
        with open(log_path) as f:
            lines = [l.strip() for l in f if l.strip()
                     and not l.startswith(f"{self.PEER} -")]
            assert len(lines) == 1, f"expected 1 test line, got {lines}"
            assert lines[0] == f"{self.CLIENT} {proxies}"

    WARNING = r".*both the main server and the virtual host"

    # The proxy entries of the main server and of a vhost are merged, the
    # ones of the vhost taking precedence where subnets overlap, and a
    # warning tells when both have some.
    @pytest.mark.parametrize(["main", "vhost", "proxies", "warning"], [
        # only one of the scopes
        [[f"RemoteIPInternalProxy {PEER}", f"RemoteIPTrustedProxy {CDN}"],
         [], CDN, False],
        [[], [f"RemoteIPInternalProxy {PEER}", f"RemoteIPTrustedProxy {CDN}"],
         CDN, False],
        # (both scopes: merged, and warned about, only with the change)
        # RemoteIPInternalProxy in the main server, a list in the vhost
        pytest.param([f"RemoteIPInternalProxy {PEER}"], ["RemoteIPInternalProxyList {cdn}"],
                     "-", True, marks=PER_VHOST),
        pytest.param([f"RemoteIPInternalProxy {PEER}"], ["RemoteIPTrustedProxyList {cdn}"],
                     CDN, True, marks=PER_VHOST),
        # a list in the main server, a direct entry in the vhost
        pytest.param(["RemoteIPInternalProxyList {peer}"], [f"RemoteIPTrustedProxy {CDN}"],
                     CDN, True, marks=PER_VHOST),
        # direct entries in both
        pytest.param([f"RemoteIPInternalProxy {PEER}"], [f"RemoteIPTrustedProxy {CDN}"],
                     CDN, True, marks=PER_VHOST),
        # the CDN is trusted by the main server and internal for the vhost
        pytest.param([f"RemoteIPInternalProxy {PEER}", f"RemoteIPTrustedProxy {CDN}"],
                     [f"RemoteIPInternalProxy {CDN}"], "-", True, marks=PER_VHOST),
        pytest.param([f"RemoteIPInternalProxy {PEER}", f"RemoteIPTrustedProxy {CDN}"],
                     ["RemoteIPInternalProxyList {cdn}"], "-", True, marks=PER_VHOST),
    ])
    def test_metadata_004_02(self, env, main, vhost, proxies, warning):
        files = {"cdn": self.CDN, "peer": self.PEER}
        for name, ip in files.items():
            with open(os.path.join(env.gen_dir, f"remoteip_{name}.lst"), "w") as f:
                f.write(f"{ip}\n")
        paths = {n: os.path.join(env.gen_dir, f"remoteip_{n}.lst") for n in files}
        conf = HttpdConf(env, extras={
            "base": [
                "RemoteIPHeader X-Forwarded-For",
                f'CustomLog logs/{self.LOG_FILE} "%a %{{remoteip-proxy-ip-list}}n"',
            ] + [d.format(**paths) for d in main]
        })
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], doc_root="htdocs/test1")
        conf.add([d.format(**paths) for d in vhost])
        conf.end_vhost()
        pos = env.httpd_error_log.current_pos()
        assert conf.install_conf_fast() == 0
        warned = env.httpd_error_log.wait_for(re.compile(self.WARNING), pos, timeout=1)
        assert warned == warning
        if warned:
            env.httpd_error_log.ignore_recent(matches=[self.WARNING])

        log_path = os.path.join(env.server_logs_dir, self.LOG_FILE)
        open(log_path, 'w').close()
        r = env.curl_get(env.mkurl("https", "test1", "/"), options=[
            '-H', f"X-Forwarded-For: {self.CLIENT}, {self.CDN}"])
        assert r.response["status"] == 200
        with open(log_path) as f:
            lines = [l.strip() for l in f if l.strip()
                     and not l.startswith(f"{self.PEER} -")]
            assert len(lines) == 1, f"expected 1 test line, got {lines}"
            assert lines[0] == f"{self.CLIENT} {proxies}"

    # -- PROXY protocol --------------------------------------------------

    # A v2 header: the signature, then version/command, family/transport,
    # the length of what follows, and the addresses.  The commands are LOCAL
    # (0) and PROXY (1); a health checker such as an AWS NLB sends LOCAL,
    # for which the receiver must keep the connection's own address and
    # ignore any address information present (bug 63893).
    PP2_SIG = b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"
    PP2_LOCAL = 0x20
    PP2_PROXY = 0x21
    PP2_UNSPEC = 0x00
    PP2_TCP4 = 0x11
    # CLIENT:4321 -> CDN:80, as a PROXY protocol TCPv4 address block
    PP2_ADDRS = (socket.inet_aton(CLIENT) + socket.inet_aton(CDN)
                 + (4321).to_bytes(2, "big") + (80).to_bytes(2, "big"))

    @classmethod
    def pp2_header(cls, cmd, fam=0x00, addrs=b""):
        return cls.PP2_SIG + bytes([cmd, fam]) + len(addrs).to_bytes(2, "big") + addrs

    def pp_install(self, env):
        """PROXY protocol on its own port, so the harness's own requests
        on the usual ports are unaffected; log the client address seen."""
        conf = HttpdConf(env, extras={
            "base": [
                f"Listen {env.http_port2}",
            ]
        })
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port2,
                         doc_root="htdocs/test1")
        conf.add(["RemoteIPProxyProtocol On",
                  f'CustomLog logs/{self.LOG_FILE} "%a"'])
        conf.end_vhost()
        assert conf.install_conf_fast() == 0

    def pp_request(self, env, header, request=True):
        """Send a PROXY protocol header, then a request unless told not to;
        return (status, client address logged) - None for each if nothing
        came back."""
        log_path = os.path.join(env.server_logs_dir, self.LOG_FILE)
        open(log_path, 'w').close()
        sock = socket.create_connection(("127.0.0.1", env.http_port2), timeout=5)
        sock.sendall(header)
        if request:
            sock.sendall(f"GET / HTTP/1.1\r\nHost: test1.{env.http_tld}\r\n"
                         f"Connection: close\r\n\r\n".encode())
        data = b""
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, ConnectionError):
            pass
        sock.close()
        status = int(data.split(b" ", 2)[1]) if data.startswith(b"HTTP/") else None
        logged = None
        for _ in range(20):
            with open(log_path) as f:
                logged = f.read().strip() or None
            if logged or status is None:
                break
            time.sleep(0.1)
        return status, logged

    # Control: a PROXY command is honoured, the client is the one it names.
    def test_metadata_004_03(self, env):
        self.pp_install(env)
        hdr = self.pp2_header(self.PP2_PROXY, self.PP2_TCP4, self.PP2_ADDRS)
        assert self.pp_request(env, hdr) == (200, self.CLIENT)

    # A LOCAL command (ver_cmd 0x20) is valid: the request is served as
    # coming from the connection's own address, and nothing is logged as
    # an error.  Bug 63893.
    @skip_not_backported("r1938927", "PROXY protocol EOF is not an error",
                         backported_in="2.4.71")
    def test_metadata_004_04(self, env):
        self.pp_install(env)
        hdr = self.pp2_header(self.PP2_LOCAL, self.PP2_UNSPEC)
        assert self.pp_request(env, hdr) == (200, self.PEER)

    # LOCAL with an address block present: it must be ignored.
    @skip_not_backported("r1938927", "PROXY protocol EOF is not an error",
                         backported_in="2.4.71")
    def test_metadata_004_05(self, env):
        self.pp_install(env)
        hdr = self.pp2_header(self.PP2_LOCAL, self.PP2_TCP4, self.PP2_ADDRS)
        assert self.pp_request(env, hdr) == (200, self.PEER)

    # A health check which connects, sends an incomplete header and goes
    # away is not an error worth logging (bug 63893 comment 12).
    @skip_not_backported("r1938927", "PROXY protocol EOF is not an error",
                         backported_in="2.4.71")
    def test_metadata_004_06(self, env):
        self.pp_install(env)
        pos = env.httpd_error_log.current_pos()
        assert self.pp_request(env, self.PP2_SIG, request=False) == (None, None)
        logged = env.httpd_error_log.wait_for(re.compile(r".*AH10184"), pos,
                                              timeout=1)
        assert not logged, "peer going away mid-header was logged as an error"

    # -- REMOTE_PORT -----------------------------------------------------

    # The port the request came from must be the one mod_remoteip found,
    # the same one %{remote}p logs and mod_rewrite's %{REMOTE_PORT} gives,
    # wherever a configuration asks for it: the REMOTE_PORT variable of
    # ap_expr (here via mod_headers) and the CGI/SSI REMOTE_PORT variable
    # (here via mod_include).  Bug 70295.
    REMOTE_PORT_FIX = not_backported("gh-896", "REMOTE_PORT from the useragent address",
                                     backported_in="2.4.72")

    def remote_port_install(self, env):
        """A PROXY protocol vhost on http_port2 and an X-Forwarded-For one
        on http_port, both exposing REMOTE_PORT three ways: the response
        header 'X-Remote-Port' (ap_expr), the body of remote_port.shtml
        (CGI variables via mod_include) and the access log (%{remote}p)."""
        docs = os.path.join(env.server_docs_dir, "test1")
        os.makedirs(docs, exist_ok=True)
        with open(os.path.join(docs, "remote_port.shtml"), "w") as f:
            f.write('<!--#echo var="REMOTE_PORT" -->\n')
        exposed = [
            'Header set X-Remote-Port "expr=%{REMOTE_PORT}"',
            "Options +Includes",
            "AddType text/html .shtml",
            "AddOutputFilter INCLUDES .shtml",
            f'CustomLog logs/{self.LOG_FILE} "%a %{{remote}}p"',
        ]
        conf = HttpdConf(env, extras={
            "base": [
                f"Listen {env.http_port2}",
            ]
        })
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port2,
                         doc_root="htdocs/test1")
        conf.add(["RemoteIPProxyProtocol On"] + exposed)
        conf.end_vhost()
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs/test1")
        conf.add(["RemoteIPHeader X-Forwarded-For",
                  f"RemoteIPInternalProxy {self.PEER}"] + exposed)
        conf.end_vhost()
        # drop what an earlier test logged, so that remote_port_clear_log()
        # waits for the probe of this restart and not for a stale line
        open(os.path.join(env.server_logs_dir, self.LOG_FILE), 'w').close()
        assert conf.install_conf_fast() == 0

    def remote_port_logged(self, env):
        log_path = os.path.join(env.server_logs_dir, self.LOG_FILE)
        for _ in range(20):
            with open(log_path) as f:
                lines = [l.strip() for l in f if l.strip()]
            if lines:
                break
            time.sleep(0.1)
        assert len(lines) == 1, f"expected 1 log line, got {lines}"
        return lines[0]

    def remote_port_clear_log(self, env):
        # The readiness probe of apache_restart() is logged after its
        # response is sent, so it can land after the restart returned:
        # wait for that line, or it would be taken for the test's own.
        log_path = os.path.join(env.server_logs_dir, self.LOG_FILE)
        for _ in range(20):
            if os.path.getsize(log_path) > 0:
                break
            time.sleep(0.1)
        open(log_path, 'w').close()

    # PROXY protocol: the client's port is known (4321 in PP2_ADDRS) and
    # every place must report it, not the proxy's TCP source port.
    @REMOTE_PORT_FIX
    def test_metadata_004_07(self, env):
        self.remote_port_install(env)
        self.remote_port_clear_log(env)
        hdr = self.pp2_header(self.PP2_PROXY, self.PP2_TCP4, self.PP2_ADDRS)
        sock = socket.create_connection(("127.0.0.1", env.http_port2), timeout=5)
        sock.sendall(hdr + f"GET /remote_port.shtml HTTP/1.0\r\n"
                           f"Host: test1.{env.http_tld}\r\n\r\n".encode())
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        sock.close()
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        assert lines[0].split(" ")[1] == "200", lines[0]
        headers = {k.strip().lower(): v.strip() for k, v in
                   (l.split(":", 1) for l in lines[1:] if ":" in l)}
        assert self.remote_port_logged(env) == f"{self.CLIENT} 4321"
        assert headers.get("x-remote-port") == "4321"
        assert body.decode().strip() == "4321"

    # RemoteIPHeader: the client's port is not known, mod_remoteip reports
    # 0 for it rather than the proxy's, and so must every place.
    @REMOTE_PORT_FIX
    def test_metadata_004_08(self, env):
        self.remote_port_install(env)
        self.remote_port_clear_log(env)
        r = env.curl_get(env.mkurl("http", "test1", "/remote_port.shtml"), options=[
            '-H', f"X-Forwarded-For: {self.CLIENT}"])
        assert r.response["status"] == 200
        assert self.remote_port_logged(env) == f"{self.CLIENT} 0"
        assert r.response["header"]["x-remote-port"] == "0"
        assert r.response["body"].decode().strip() == "0"

    # --- PROXY protocol parsing robustness -------------------------------

    # An oversized v1 line, well past the 108-byte limit, is refused: the
    # connection is closed without an answer (AH10185).
    def test_metadata_004_09_oversized_v1_long(self, env):
        self.pp_install(env)
        status, logged = self.pp_request(env, ("PROXY" + "a" * 262 +
                                               "\r\n").encode())
        assert status is None, "an oversized v1 header was answered"
        assert logged is None
        env.httpd_error_log.ignore_recent(lognos=["AH10185"])

    # The same just over the limit: also refused, not answered.
    def test_metadata_004_10_oversized_v1_short(self, env):
        self.pp_install(env)
        status, logged = self.pp_request(env, ("PROXY" + "a" * 131 +
                                               "\r\n").encode())
        assert status is None, "an oversized v1 header was answered"
        assert logged is None
        env.httpd_error_log.ignore_recent(lognos=["AH10185"])

    # A PROXY command naming TCPv4 but carrying no address block: the
    # length does not match the family, so the header is refused rather
    # than read past (r1936357).
    def test_metadata_004_11_v2_tc4_zero_addrs(self, env):
        self.pp_install(env)
        status, logged = self.pp_request(
            env, self.pp2_header(self.PP2_PROXY, self.PP2_TCP4))
        assert status is None, "a zero-length TCPv4 address block was answered"
        assert logged is None
        env.httpd_error_log.ignore_recent(
            matches=[r".*address length.*too short.*"])

    # A LOCAL command with a TCPv4 family and no address block: the
    # addresses of a LOCAL header are not read, so the request is served
    # as the connection's own.
    def test_metadata_004_12_v2_local_zero_addrs(self, env):
        self.pp_install(env)
        status, logged = self.pp_request(
            env, self.pp2_header(self.PP2_LOCAL, self.PP2_TCP4))
        assert (status, logged) == (200, self.PEER)

    # A PROXY command with an UNSPEC family: an unsupported protocol, so
    # the header is refused and the connection closed.
    def test_metadata_004_13_v2_unspec_zero_addrs(self, env):
        self.pp_install(env)
        status, logged = self.pp_request(
            env, self.pp2_header(self.PP2_PROXY, self.PP2_UNSPEC))
        assert status is None, "an UNSPEC family header was answered"
        assert logged is None
        env.httpd_error_log.ignore_recent(lognos=["AH10183"])

    # --- numeric addresses only -------------------------------------------

    # The client address is never looked up in DNS: only numeric addresses
    # are accepted from RemoteIPHeader and from a PROXY protocol v1 header.
    # Bug 70263, bug 65584.
    NUMERIC_ONLY = not_backported("gh-1251", "mod_remoteip numeric addresses only")

    def header_install(self, env, directive="RemoteIPInternalProxy"):
        """A RemoteIPHeader vhost which logs the client address and what
        mod_remoteip left in the header: nothing if it used the value."""
        conf = HttpdConf(env)
        conf.start_vhost(domains=[f"test1.{env.http_tld}"], port=env.http_port,
                         doc_root="htdocs/test1")
        conf.add(["RemoteIPHeader X-Forwarded-For",
                  f"{directive} {self.PEER}",
                  f'CustomLog logs/{self.LOG_FILE} "%a %{{X-Forwarded-For}}i"'])
        conf.end_vhost()
        open(os.path.join(env.server_logs_dir, self.LOG_FILE), 'w').close()
        assert conf.install_conf_fast() == 0

    def header_request(self, env, value, **kwargs):
        self.header_install(env, **kwargs)
        self.remote_port_clear_log(env)
        r = env.curl_get(env.mkurl("http", "test1", "/"), options=[
            '-H', f"X-Forwarded-For: {value}"])
        assert r.response["status"] == 200
        return self.remote_port_logged(env)

    @pytest.mark.parametrize("addr", ["203.0.113.7", "2001:db8::7"])
    def test_metadata_004_14_header_numeric(self, env, addr):
        assert self.header_request(env, addr) == f"{addr} -"

    # Anything else is ignored and left in the header. "localhost" stands
    # for any host name: it resolves without a DNS server, so this fails
    # if the resolver is asked. "203.0.113" is a short form which only
    # inet_aton() accepts, as 203.0.0.113.
    @pytest.mark.parametrize("value", [
        pytest.param("localhost", marks=NUMERIC_ONLY),
        pytest.param("203.0.113", marks=NUMERIC_ONLY),
        "203.0.113.7:4321",
        "[2001:db8::7]",
    ])
    def test_metadata_004_15_header_not_numeric(self, env, value):
        assert self.header_request(env, value) == f"{self.PEER} {value}"

    @pytest.mark.parametrize(["family", "addr", "dest"], [
        ["TCP4", "203.0.113.7", "198.51.100.9"],
        ["TCP6", "2001:db8::7", "2001:db8::9"],
    ])
    def test_metadata_004_16_v1_numeric(self, env, family, addr, dest):
        self.pp_install(env)
        hdr = f"PROXY {family} {addr} {dest} 4321 80\r\n".encode()
        assert self.pp_request(env, hdr) == (200, addr)

    # These pass the check for valid characters but are not addresses: the
    # header is refused and the connection closed.
    @pytest.mark.parametrize(["family", "addr"], [
        pytest.param("TCP4", "203.0.113", marks=NUMERIC_ONLY),
        ["TCP4", "203.0.113.7.1"],
        # macOS resolves this one to an IPv4-mapped address
        pytest.param("TCP6", "203.0.113.7", marks=not_backported(
            "gh-1251", "mod_remoteip numeric addresses only",
            platform="darwin")),
    ])
    def test_metadata_004_17_v1_not_numeric(self, env, family, addr):
        self.pp_install(env)
        hdr = f"PROXY {family} {addr} {self.CDN} 4321 80\r\n".encode()
        status, logged = self.pp_request(env, hdr)
        assert status is None, f"a v1 header with address {addr} was answered"
        assert logged is None
        env.httpd_error_log.ignore_recent(lognos=["AH03502"])

    # An IPv4-mapped IPv6 address is used as the IPv4 address: from a
    # RemoteIPTrustedProxy, which may only present public addresses, it is
    # accepted or refused as such.
    @pytest.mark.parametrize(["value", "accepted"], [
        # Linux (glibc) always took this one as IPv4
        pytest.param("::ffff:203.0.113.7", "203.0.113.7", marks=not_backported(
            "gh-1251", "mod_remoteip numeric addresses only",
            platform="darwin")),
        ["::ffff:10.1.2.3", None],
    ])
    def test_metadata_004_18_header_v4_mapped(self, env, value, accepted):
        logged = self.header_request(env, value,
                                     directive="RemoteIPTrustedProxy")
        assert logged == (f"{accepted} -" if accepted
                          else f"{self.PEER} {value}")
