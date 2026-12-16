import os
import socket
import subprocess
import sys
import time

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), '../..'))

from pyhttpd.log import HttpdErrorLog

# mod_http3 is experimental (see modules/http3/README_FIRST.md) and is not
# wired into pyhttpd's env/instance machinery (no QUIC/UDP listener support
# there). This suite manages its own minimal httpd instance instead, against
# an already configured-and-installed --enable-http3 tree, so it stays real
# (a genuine httpd + curl --http3) without depending on infrastructure that
# does not exist yet for this module. The package still plugs into the
# shared modules/conftest.py fixtures (_function_scope, _module_scope,
# _package_scope), which every modules/ package is expected to support, via
# the small Env adapter below.
#
# Point HTTPD3_ROOT at an install prefix built with (at least):
#   ./configure --prefix=<prefix> --enable-ssl --enable-http3 \
#               --enable-dav --enable-dav-fs
#   make install
# The suite skips cleanly if HTTPD3_ROOT is unset, the prefix lacks
# mod_http3.so, or curl has no HTTP/3 support.


def _curl_has_http3():
    try:
        out = subprocess.run(["curl", "-V"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "HTTP3" in out.stdout


def _free_port_pair(host="127.0.0.1"):
    """A port with no TCP or UDP listener on it right now (mod_http3 needs both)."""
    for _ in range(50):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((host, 0))
        port = tcp.getsockname()[1]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind((host, port))
        except OSError:
            tcp.close()
            udp.close()
            continue
        tcp.close()
        udp.close()
        return port
    raise RuntimeError("could not find a free TCP+UDP port pair")


class H3Instance:

    def __init__(self, root, port):
        self.root = root
        self.port = port
        self.base_url = f"https://localhost:{port}"
        self.proc = None

    def put(self, path, data: bytes, timeout=30, rate=None):
        src = os.path.join(self.root, "_put_src.bin")
        with open(src, "wb") as f:
            f.write(data)
        args = ["curl", "-sk", "--http3-only", "-X", "PUT",
                f"{self.base_url}{path}", "-T", src,
                "-o", os.path.join(self.root, "_put_resp.txt"),
                "-w", "%{http_code}"]
        if rate:
            args[1:1] = ["--limit-rate", rate]
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r

    def served_path(self, rel):
        return os.path.join(self.root, "htdocs", "upload", rel)

    @staticmethod
    def rss_kb(pid):
        try:
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1])
        except FileNotFoundError:
            pass
        return None

    def worker_pid(self):
        # The QUIC-accepting child process is the one that logs this line;
        # its memory is what H3RequestBodySpoolSize is meant to bound.
        for _ in range(50):
            with open(os.path.join(self.root, "logs", "error_log")) as f:
                for line in f:
                    if "event thread started" in line:
                        return int(line.split("pid ")[1].split(":")[0])
            time.sleep(0.1)
        raise RuntimeError("worker pid not found in error_log")

    def stop(self):
        if self.proc is None:
            return True
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)
        self.proc = None
        return True


class Env:
    """Minimal stand-in for pyhttpd's HttpdTestEnv: just enough of its
    interface for the shared modules/conftest.py autouse fixtures."""

    def __init__(self, inst: H3Instance):
        self.inst = inst
        self.httpd_error_log = HttpdErrorLog(os.path.join(inst.root, "logs", "error_log"))

    def set_current_test_name(self, val):
        pass

    def check_error_log(self):
        errors, warnings = self.httpd_error_log.get_missed()
        assert (len(errors), len(warnings)) == (0, 0), \
            f"httpd logged {len(errors)} errors and {len(warnings)} warnings:\n" \
            + "\n".join(errors) + "\n" + "\n".join(warnings)

    def archive_test_conf(self, *args, **kwargs):
        pass

    def archive_logs(self, *args, **kwargs):
        pass

    def apache_stop(self):
        return 0 if self.inst.stop() else -1


@pytest.fixture(scope="package")
def h3root():
    root = os.environ.get("HTTPD3_ROOT")
    if not root:
        pytest.skip("HTTPD3_ROOT not set; point it at an --enable-http3 install prefix")
    if not os.path.exists(os.path.join(root, "modules", "mod_http3.so")):
        pytest.skip(f"no mod_http3.so under {root}/modules")
    if not _curl_has_http3():
        pytest.skip("curl has no HTTP/3 support (needs ngtcp2 + nghttp3)")
    return root


def _make_instroot(tmp_path_factory, name="h3"):
    instroot = str(tmp_path_factory.mktemp(name))
    for d in ("logs", "htdocs/upload", "conf/certs"):
        os.makedirs(os.path.join(instroot, d), exist_ok=True)
    return instroot


def _write_conf(h3root, instroot, port, spool_line="H3RequestBodySpoolSize 65536",
                 max_body_size=20971520):
    crt = os.path.join(instroot, "conf/certs/localhost.crt")
    key = os.path.join(instroot, "conf/certs/localhost.key")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
         "-out", crt, "-days", "2", "-nodes", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        capture_output=True, check=True, timeout=30)

    conf = os.path.join(instroot, "h3test.conf")
    with open(conf, "w") as f:
        f.write(f"""\
ServerRoot "{h3root}"
Listen {port} https
PidFile "{instroot}/logs/httpd.pid"
ErrorLog "{instroot}/logs/error_log"
LogLevel info
ServerName localhost

LoadModule authz_core_module modules/mod_authz_core.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule log_config_module modules/mod_log_config.so
LoadModule mime_module modules/mod_mime.so
LoadModule dir_module modules/mod_dir.so
LoadModule alias_module modules/mod_alias.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule dav_module modules/mod_dav.so
LoadModule dav_fs_module modules/mod_dav_fs.so
DavLockDB "{instroot}/logs/davlock"
LoadModule ssl_module modules/mod_ssl.so
LoadModule http3_module modules/mod_http3.so

EnableMMAP Off
CoreDumpDirectory "{instroot}/logs"

H3Port {port}
H3IdleTimeout 5
H3MaxRequestBodySize {max_body_size}
{spool_line}

SSLEngine on
SSLCertificateFile "{crt}"
SSLCertificateKeyFile "{key}"
Protocols h3 h2 http/1.1
H3CertificatePath     "{crt}"
H3CertificateKeyPath  "{key}"

DocumentRoot "{instroot}/htdocs"
<Directory "{instroot}/htdocs">
    Require all granted
</Directory>
Alias /upload "{instroot}/htdocs/upload"
<Location /upload>
    Dav On
    Require all granted
</Location>
<Directory "{instroot}/htdocs/upload">
    Require all granted
</Directory>
""")
    return conf


def _start_httpd(h3root, instroot, conf, port, extra_env=None):
    httpd = os.path.join(h3root, "bin", "httpd")
    check = subprocess.run([httpd, "-f", conf, "-t"], capture_output=True, text=True)
    assert check.returncode == 0, f"config check failed: {check.stderr}"

    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen([httpd, "-f", conf, "-DFOREGROUND"], env=env)
    inst = H3Instance(instroot, port)
    inst.proc = proc

    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            with open(os.path.join(instroot, "logs", "error_log")) as f:
                if "event thread started" in f.read():
                    break
        except FileNotFoundError:
            pass
        time.sleep(0.1)
    else:
        proc.terminate()
        raise RuntimeError("httpd did not start in time")

    return inst


@pytest.fixture(scope="package")
def h3server(h3root, tmp_path_factory):
    instroot = _make_instroot(tmp_path_factory)
    port = _free_port_pair()
    spool_line = "" if os.environ.get("H3_TEST_NO_SPOOL_DIRECTIVE") else "H3RequestBodySpoolSize 65536"
    conf = _write_conf(h3root, instroot, port, spool_line=spool_line)
    return _start_httpd(h3root, instroot, conf, port)


@pytest.fixture(scope="package")
def env(h3server):
    return Env(h3server)


@pytest.fixture(scope="session")
def mktemp_fail_shim(tmp_path_factory):
    """Build an LD_PRELOAD shim that makes mkstemp()/mkostemp() (and their
    64-bit variants) fail with ENOSPC, but only for apr_file_mktemp()'s own
    "h3body.XXXXXX" spool-file template; every other caller, including the
    rest of httpd's own temp-file use, passes through untouched. Lets a test
    force spool_request_body()'s apr_file_mktemp() failure path on demand,
    without needing to exhaust or break a real filesystem.
    """
    src = tmp_path_factory.mktemp("shim") / "h3mktempfail.c"
    so = src.with_suffix(".so")
    src.write_text("""\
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
""")
    subprocess.run(["gcc", "-shared", "-fPIC", "-Wall", "-Wextra",
                    "-o", str(so), str(src), "-ldl"],
                   capture_output=True, check=True, timeout=30)
    return str(so)


@pytest.fixture
def h3server_mktemp_fails(h3root, tmp_path_factory, mktemp_fail_shim):
    """A dedicated, function-scoped instance (not the shared package-scoped
    h3server) with LD_PRELOAD forcing every request body's spool file
    creation to fail, so request bodies always take the in-memory fallback
    path regardless of size."""
    instroot = _make_instroot(tmp_path_factory, "h3mktempfail")
    port = _free_port_pair()
    conf = _write_conf(h3root, instroot, port, max_body_size=20971520)
    inst = _start_httpd(h3root, instroot, conf, port,
                         extra_env={"LD_PRELOAD": mktemp_fail_shim})
    yield inst
    inst.stop()
