import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
import uuid

import pytest

from pyhttpd.conf import HttpdConf

# sysvsem is what PR63305 hit in production, and is the mutex mechanism
# where a lock on an already destroyed mutex cleanly fails (APR_EINVAL)
# rather than faulting; it is POSIX-only, so this whole suite is too.
pytestmark = pytest.mark.skipif(sys.platform == "win32",
                                reason="Mutex sysvsem is POSIX-only")


LDAP_PORT = 389


def _docker_ldap_server():
    """A disposable real OpenLDAP server with one test user, for
    test_ldap_002_02. Returns (name, port), or (None, None) if docker is
    not usable here. --network host avoids a readiness race between
    slapd and a published port's own NAT/forwarding setup.
    """
    if shutil.which("docker") is None:
        return None, None
    name = f"ldaptest-pr63305-{uuid.uuid4().hex[:8]}"
    image = "osixia/openldap:1.5.0"
    try:
        subprocess.run(["docker", "run", "-d", "--rm", "--name", name,
                        "--network", "host",
                        "-e", "LDAP_ORGANISATION=PR63305 Test",
                        "-e", "LDAP_DOMAIN=example.org",
                        "-e", "LDAP_ADMIN_PASSWORD=admin",
                        image],
                       check=True, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None, None

    port = LDAP_PORT
    try:
        # Wait for the server to actually handle an LDAP bind, not merely
        # accept the TCP connection: slapd can accept() before it has
        # finished loading its backend, and an early search then fails
        # with "Can't contact LDAP server" rather than a clean refusal.
        deadline = time.time() + 30
        ready = False
        while time.time() < deadline:
            r = subprocess.run(
                ["docker", "exec", name, "ldapwhoami", "-x",
                 "-D", "cn=admin,dc=example,dc=org", "-w", "admin",
                 "-H", f"ldap://127.0.0.1:{port}"],
                capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                ready = True
                break
            time.sleep(0.5)
        if not ready:
            raise RuntimeError("openldap container never became ready for LDAP binds")

        ldif = textwrap.dedent("""\
            dn: uid=pr63305,dc=example,dc=org
            objectClass: inetOrgPerson
            objectClass: posixAccount
            objectClass: shadowAccount
            uid: pr63305
            cn: PR63305 Test User
            sn: User
            uidNumber: 10000
            gidNumber: 10000
            homeDirectory: /home/pr63305
            loginShell: /bin/bash
            userPassword: pr63305pw
            """)
        for _ in range(10):
            r = subprocess.run(
                ["docker", "exec", "-i", name, "ldapadd", "-x",
                 "-D", "cn=admin,dc=example,dc=org", "-w", "admin",
                 "-H", "ldap://localhost"],
                input=ldif, capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError(f"ldapadd never succeeded: {r.stderr}")
    except Exception:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        raise

    return name, port


@pytest.fixture(scope="class")
def real_ldap_port():
    # Opt-in only: pulls a ~370MB image and runs it with --network host
    # on port 389, which no CI job has asked for. A local/manual
    # verification aid, skipped unless LDAP_DOCKER_TEST is set.
    if not os.environ.get("LDAP_DOCKER_TEST"):
        pytest.skip("set LDAP_DOCKER_TEST=1 to run this against a real, "
                    "Docker-provided OpenLDAP server")
        return
    try:
        name, port = _docker_ldap_server()
    except Exception as e:
        pytest.skip(f"could not start a real OpenLDAP server via docker: {e}")
        return
    if name is None:
        pytest.skip("docker not available; a real LDAP server is needed "
                    "for this test")
        return
    try:
        yield port
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


class TestLockFailure:
    """PR63305: a request hitting mod_ldap's cache lock after the mutex
    was torn down (a restart-superseded generation) must treat the cache
    as unavailable and fall back to a live LDAP lookup, not abort.
    mod_ldaptest's break-lock handler reproduces that state on demand.
    """

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        env.require(env.has_ldap_modules, "mod_ldap/mod_authnz_ldap not built",
                    dep="mod_authnz_ldap",
                    detected=f"not found in {env.libexec_dir}")

    def _install_conf(self, env, extra_location=""):
        conf = HttpdConf(env, extras={
            'base': textwrap.dedent("""
            LDAPSharedCacheSize 1048576
            # sysvsem: the mechanism PR63305 hit in production (see
            # pytestmark above).
            Mutex sysvsem ldap-cache
            <Location "/ldaptest/break-lock">
                SetHandler ldaptest-break-lock
                Require all granted
            </Location>
            <Location "/ldaptest/secure">
                AuthType Basic
                AuthName "ldaptest"
                AuthBasicProvider ldap
                # Unreachable on purpose: the lock is taken/reported
                # before mod_ldap ever tries this URL.
                AuthLDAPURL "ldap://127.0.0.1:1/dc=example,dc=com?uid?sub?(objectClass=*)"
                Require valid-user
            </Location>
            """) + extra_location,
        })
        conf.install()
        assert env.apache_restart() == 0

    def test_ldap_002_01_lock_failure_does_not_abort(self, env):
        self._install_conf(env)
        url_break = env.mkurl("http", "test1", "/ldaptest/break-lock")
        url_secure = env.mkurl("http", "test1", "/ldaptest/secure")

        r = env.curl_get(url_break)
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200
        assert b"destroyed rv=0" in r.response["body"]

        # Each still gets a real HTTP response (500: the fallback LDAP
        # server is unreachable on purpose), not a dropped connection.
        for _ in range(5):
            r = env.curl_get(url_secure, options=["-u", "nobody:nopass"])
            assert r.exit_code == 0, r.stderr
            assert r.response["status"] == 500

        # The race was actually exercised: mod_ldap did observe and report
        # the failed lock.
        assert env.httpd_error_log.scan_recent(
            re.compile(r'.*AH10134: LDAP cache lock failed.*'), timeout=5)

        # And the server did not abort over it: no assertion failure, no
        # worker killed by a fatal signal.
        with open(env.httpd_error_log.path) as fd:
            log_tail = fd.read()
        assert "assertion \"0\" failed" not in log_tail
        assert "exit signal Abort" not in log_tail

        # The worker is still alive and serving: this ordinary request
        # still gets answered.
        r = env.curl_get(env.mkurl("http", "test1", "/"))
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] in (200, 403, 404)

    def test_ldap_002_02_lock_failure_still_authenticates_against_real_ldap(
            self, env, real_ldap_port):
        """With the cache lock broken but a real LDAP server reachable,
        authentication must still succeed: the broken lock only takes the
        cache out of the picture, it does not fail the LDAP operation
        itself."""
        doc_dir = os.path.join(env.server_docs_dir, "ldaptest")
        os.makedirs(doc_dir, exist_ok=True)
        with open(os.path.join(doc_dir, "secure-real.html"), "w") as f:
            f.write("ok\n")

        extra = textwrap.dedent(f"""
        <Location "/ldaptest/secure-real.html">
            AuthType Basic
            AuthName "ldaptest-real"
            AuthBasicProvider ldap
            AuthLDAPURL "ldap://127.0.0.1:{real_ldap_port}/dc=example,dc=org?uid?sub?(objectClass=*)"
            # The search phase needs a credentialed bind: this server
            # does not allow anonymous search.
            AuthLDAPBindDN "cn=admin,dc=example,dc=org"
            AuthLDAPBindPassword "admin"
            Require valid-user
        </Location>
        """)
        self._install_conf(env, extra_location=extra)

        r = env.curl_get(env.mkurl("http", "test1", "/ldaptest/break-lock"))
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200
        assert b"destroyed rv=0" in r.response["body"]

        url = env.mkurl("http", "test1", "/ldaptest/secure-real.html")
        r = env.curl_get(url, options=["-u", "pr63305:pr63305pw"])
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200, \
            "authentication against a reachable LDAP server must still " \
            "succeed once the cache lock is broken, not merely 'fail " \
            "like any other error'"

        # A wrong password must still be rejected: the fallback to a live
        # LDAP lookup did not quietly let everyone in.
        r = env.curl_get(url, options=["-u", "pr63305:wrongpw"])
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 401
        env.httpd_error_log.ignore_recent(lognos=["AH01617"])
