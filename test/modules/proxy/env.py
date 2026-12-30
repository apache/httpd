import inspect
import logging
import os
import socket
import sys
from threading import Thread

from pyhttpd.certs import CertificateSpec

from pyhttpd.env import HttpdTestEnv, HttpdTestSetup
from pyhttpd.result import ExecResult

log = logging.getLogger(__name__)


class TCPFaker:
    # tcp backend for custom responses

    def __init__(self, host, port):
        self._thread = None
        self._socket = None
        self._host = host
        self._port = port
        self._done = False
        self._request = None

    # Whether each connection is served in a thread of its own, for a
    # backend that serves a connection for as long as its peer keeps it open
    # not to hold up the others.
    threaded = False

    @property
    def port(self):
        """The port bound to (after bind() or start() when 0 was asked)."""
        return self._port

    def bind(self):
        """Bind the socket, if not done yet: with port 0, to a free port that
        is then known as port, before the faker is started."""
        if self._socket is None:
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._socket.bind((self._host, self._port))
            self._port = self._socket.getsockname()[1]

    def start(self):
        def process():
            self._socket.listen(1)
            self._socket.settimeout(0.5)
            self._process()

        self.bind()
        self._thread = Thread(target=process, daemon=True)
        self._thread.start()

    def stop(self):
        self._done = True
        if self._thread:
            self._thread.join(timeout=5)
        if self._socket:
            self._socket.close()

    def _make_response(self, data):
        return """HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 5

Hello""".encode()
    
    def _serve_connection(self, c, read_buffer):
        try:
            self._handle_connection(c, read_buffer)
        finally:
            c.close()

    def _process(self):
        _read_buffer = 8192 if sys.platform == "win32" else 4096
        while not self._done:
            try:
                c, client_address = self._socket.accept()
                if self.threaded:
                    Thread(target=self._serve_connection,
                           args=(c, _read_buffer), daemon=True).start()
                else:
                    self._serve_connection(c, _read_buffer)
            except socket.timeout:
                pass
            except ConnectionAbortedError:
                self._done = True

    def _handle_connection(self, c, read_buffer):
        """Serve one accepted connection; override to read more than the
        first request (e.g. to capture tunneled data) before it closes."""
        data = c.recv(read_buffer)
        # capture request to backend
        self._request = data
        c.sendall(self._make_response(data))
        # Half-close for an orderly FIN instead of letting the
        # OS tear the socket down under us. An abrupt close()
        # right after sendall() can, depending on the platform's
        # TCP stack and buffering, surface to the peer as a
        # reset rather than a clean end of the response, which
        # httpd's proxy and cache code treat as an aborted
        # connection and a reason to discard the cache entry.
        try:
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class ProxyTestSetup(HttpdTestSetup):

    def __init__(self, env: 'HttpdTestEnv'):
        super().__init__(env=env)
        self.add_source_dir(os.path.dirname(inspect.getfile(ProxyTestSetup)))
        self.add_modules(["proxy", "proxy_http", "proxy_balancer",
                          "proxy_connect", "lbmethod_byrequests", "remoteip"])
        # Modules only some tests use: a build without one skips those
        # tests (env.require()) instead of failing setup for the package.
        self.add_optional_modules(["proxy_hcheck", "proxy_beacon",
                                   "proxy_scgi", "proxy_ajp",
                                   "proxy_uwsgi", "proxy_fcgi", "info",
                                   "proxy_express", "include",
                                   "authnz_fcgi", "lbmethod_bybusyness",
                                   "buffer", "proxy_ftp"])


class ProxyTestEnv(HttpdTestEnv):

    def __init__(self, pytestconfig=None):
        super().__init__(pytestconfig=pytestconfig)
        self.add_httpd_conf([
        ])
        self._d_reverse = f"reverse.{self.http_tld}"
        self._d_forward = f"forward.{self.http_tld}"
        self._d_mixed = f"mixed.{self.http_tld}"

        log_modules = ["proxy", "proxy_http", "proxy_balancer",
                       "lbmethod_byrequests", "ssl"]
        if self.has_shared_module("proxy_hcheck"):
            log_modules.append("proxy_hcheck")
        self.add_httpd_log_modules(log_modules)
        self.add_cert_specs([
            CertificateSpec(domains=[
                self._d_forward, self._d_reverse, self._d_mixed
            ]),
            CertificateSpec(domains=[f"noh2.{self.http_tld}"],
                            key_type='rsa2048'),
        ])

    def setup_httpd(self, setup: HttpdTestSetup = None):
        super().setup_httpd(setup=ProxyTestSetup(env=self))

    @property
    def d_forward(self):
        return self._d_forward

    @property
    def d_reverse(self):
        return self._d_reverse

    @property
    def d_mixed(self):
        return self._d_mixed

    def configtest(self, lines, first=()) -> ExecResult:
        """Run `httpd -t` on a standalone config of the generated
        modules.conf plus `lines`, leaving the running server alone.
        The lines in `first` go before the modules are loaded."""
        conf_path = os.path.join(self.gen_dir, "proxy-configtest.conf")
        modules_conf = os.path.join(self.server_conf_dir, "modules.conf")
        with open(conf_path, 'w') as fd:
            fd.write('\n'.join([
                f'ServerRoot "{self.server_dir}"',
                *first,
                f'Include "{modules_conf}"',
                f'DocumentRoot "{self.server_docs_dir}"',
                f'Listen {self.http_port2}',
            ] + lines) + '\n')
        return self.run([os.path.join(self.bin_dir, 'httpd'), '-t',
                         '-f', conf_path])
