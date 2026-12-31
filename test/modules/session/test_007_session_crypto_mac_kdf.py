import base64
import hashlib
import os
import re

import pytest

from pyhttpd.conf import HttpdConf
from pyhttpd.depends import needs_dependency

from .env import SessionTestEnv

MASK64 = (1 << 64) - 1


def _rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK64


def _siphash24(key, data):
    """Reference SipHash-2-4 (2 compression rounds, 4 finalization
    rounds), matching the algorithm mod_session_crypto.c itself uses
    (either APR's apr_siphash24_auth() or its own built-in fallback).
    Verified against the published SipHash-2-4 test vectors."""
    k0 = int.from_bytes(key[0:8], "little")
    k1 = int.from_bytes(key[8:16], "little")
    v0 = k0 ^ 0x736f6d6570736575
    v1 = k1 ^ 0x646f72616e646f6d
    v2 = k0 ^ 0x6c7967656e657261
    v3 = k1 ^ 0x7465646279746573

    def sipround(v0, v1, v2, v3):
        v0 = (v0 + v1) & MASK64
        v1 = _rotl64(v1, 13) ^ v0
        v0 = _rotl64(v0, 32)
        v2 = (v2 + v3) & MASK64
        v3 = _rotl64(v3, 16) ^ v2
        v0 = (v0 + v3) & MASK64
        v3 = _rotl64(v3, 21) ^ v0
        v2 = (v2 + v1) & MASK64
        v1 = _rotl64(v1, 17) ^ v2
        v2 = _rotl64(v2, 32)
        return v0, v1, v2, v3

    length = len(data)
    rem = length & 7
    end = length - rem
    for off in range(0, end, 8):
        m = int.from_bytes(data[off:off + 8], "little")
        v3 ^= m
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
        v0 ^= m

    m = (length & 0xff) << 56
    for i, b in enumerate(data[end:]):
        m |= b << (8 * i)
    v3 ^= m
    v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    v0 ^= m

    v2 ^= 0xff
    for _ in range(4):
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)

    return (v0 ^ v1 ^ v2 ^ v3).to_bytes(8, "little")


def _pre_fix_mac(passphrase, payload):
    """The MAC mod_session_crypto.c used to compute before the fix:
    plain, unsalted, single-round MD5 of the passphrase as the SipHash
    key, independent of the per-message salt."""
    key = hashlib.md5(passphrase.encode()).digest()
    return _siphash24(key, payload)


@needs_dependency("mod_session_crypto",
                  SessionTestEnv.has_shared_module("session_crypto"),
                  reason="mod_session_crypto not available")
class TestSessionCryptoMacKdf:
    """mod_session_crypto derives its SipHash MAC key with the same
    PBKDF2 cost as the AES key, instead of a bare, unsalted MD5 of the
    passphrase."""

    PASSPHRASE = "CorrectHorseBatteryStaple"

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        cgi_dir = os.path.join(env.server_dir, "htdocs", "test1", "cgi")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        <Directory "{cgi_dir}">
            Options +ExecCGI
            AddHandler cgi-script .py
        </Directory>
        <Location />
            Session On
            SessionEnv On
            SessionCookieName session path=/
            SessionHeader X-Replace-Session
            SessionCryptoPassphrase {cls.PASSPHRASE}
        </Location>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def _oracle(self, env, cookie_value):
        """Send a session cookie and return whether the server passed
        decrypted data through to the CGI script (True) or rejected it
        (False)."""
        url = env.mkurl("http", "test1", "/cgi/session_crypto.py")
        r = env.curl_get(url, options=[
            "-b", f"session={cookie_value}",
        ])
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200
        body = r.response["body"].decode()
        return "OMG, OMG I got cookie! motto=This+is+the+end" in body

    def _issue_cookie(self, env):
        url = env.mkurl("http", "test1", "/cgi/session_crypto.py")
        r = env.curl_get(url, options=["-c", "-"])
        assert r.exit_code == 0, r.stderr
        assert r.response["status"] == 200
        set_cookie = r.response["header"].get("set-cookie", "")
        m = re.match(r'session=([^;]+)', set_cookie)
        assert m, f"Expected a 'session' Set-Cookie header, got: {set_cookie!r}"
        session_value = m.group(1)
        assert session_value, "Session cookie value must not be empty"
        return session_value

    def test_session_007_01_roundtrip(self, env):
        """A legitimately issued, encrypted session cookie must round
        trip through the server and decrypt back to the same content."""
        session_value = self._issue_cookie(env)
        assert self._oracle(env, session_value), \
            "The original encrypted cookie should be accepted and decrypt correctly"

    def test_session_007_02_old_mac_algorithm_rejected(self, env):
        """A MAC computed the pre-fix way -- plain MD5(passphrase) as
        the SipHash key, ignoring the salt -- must no longer validate.
        This proves both that the MAC key derivation actually changed,
        and that a cookie using the old algorithm is safely treated as
        an invalid session rather than being accepted or crashing the
        server."""
        session_value = self._issue_cookie(env)
        decoded = base64.b64decode(session_value)

        auth_size = 8
        payload = decoded[auth_size:]
        forged_auth = _pre_fix_mac(self.PASSPHRASE, payload)
        forged_cookie = base64.b64encode(forged_auth + payload).decode()

        assert not self._oracle(env, forged_cookie), \
            "A cookie signed with the pre-fix MD5(passphrase) MAC key " \
            "must be rejected by the patched server"

        # The rejected forgery logs its failure; expected.
        env.httpd_error_log.ignore_recent(
            matches=[r".*session_crypto.*"])
