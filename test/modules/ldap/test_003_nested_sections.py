"""Nested sections: a section which sets one of the AuthLDAP*
directives keeps the others of the enclosing section.

mod_authnz_ldap had no per-directory merger, so the nested section
below, which only sets AuthLDAPMaxSubGroupDepth, silently lost the
enclosing section's AuthLDAPURL and every request to it failed with
AH02558 "no AuthLDAPURL" instead of being authenticated against the
configured server.  The URL here points at a closed port, so
authentication still fails -- but it must fail trying to use the
inherited URL (AH01691), not for want of one.
"""

import os
import re
import socket
import threading

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

CHANGE = ("gh-1402", "merging of the AuthLDAP* directives")
MERGE = not_backported(*CHANGE)


class TestLdapNestedSections:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("ldap"), "mod_ldap not built",
                    dep="mod_ldap")
        env.require(env.has_shared_module("authnz_ldap"),
                    "mod_authnz_ldap not built", dep="mod_authnz_ldap")
        conf = HttpdConf(env, extras={
            'base': """
            LogLevel authnz_ldap:debug
            LDAPRetries 0
            LDAPConnectionTimeout 2
            """,
            f"test1.{env.http_tld}": """
            <Location /ldapnested>
                AuthType Basic
                AuthName ldapnested
                AuthBasicProvider ldap
                AuthLDAPURL "ldap://127.0.0.1:1/dc=example?uid"
                AuthLDAPBindDN "cn=bind,dc=example"
                AuthLDAPBindPassword secretbindpw
                Require valid-user
            </Location>
            <Location /ldapnested/depth>
                AuthLDAPMaxSubGroupDepth 1
            </Location>
            <Location /ldapnested/groupattr>
                AuthLDAPGroupAttribute member
            </Location>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    @pytest.mark.parametrize("path", [
        "/ldapnested/",
        pytest.param("/ldapnested/depth/", marks=MERGE),
        pytest.param("/ldapnested/groupattr/", marks=MERGE),
    ])
    def test_ldap_003_nested_inherits_url(self, env, path):
        pos = env.httpd_error_log.current_pos()
        r = env.curl_get(env.mkurl("http", "test1", path),
                         options=["-u", "alice:wonderland"])
        # the inherited URL is a closed port, so this cannot succeed;
        # what matters is that it was tried at all.  The ignore_recent
        # is in a finally so that, without the merge, the AH02558 the
        # nested sections log is still claimed: otherwise it surfaces
        # as a teardown error, which a not_backported mark does not
        # cover, instead of the expected failure of this test.
        try:
            assert r.response["status"] == 500
            assert env.httpd_error_log.wait_for(
                re.compile(r".*AH01691: auth_ldap authenticate: using URL "
                           r"ldap://127\.0\.0\.1:1/dc=example\?uid.*"),
                pos, timeout=5)
            with open(env.httpd_error_log.path) as fd:
                fd.seek(pos)
                assert "AH02558" not in fd.read()
        finally:
            env.httpd_error_log.ignore_recent(
                lognos=["AH01320", "AH02558"])


# A minimal LDAP server, just enough of RFC 4511 for mod_authnz_ldap
# to authenticate alice and to answer group compares: every bind
# succeeds, every search finds alice, and a compare is true only for
# the memberUid attribute.  The attributes compared are recorded, so
# a test can see which group attributes a request actually used.
def _ber(tag, content):
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    length = len(content).to_bytes(2, "big").lstrip(b"\x00")
    return bytes([tag, 0x80 | len(length)]) + length + content


def _ber_str(value):
    return _ber(0x04, value.encode())


def _ber_result(tag, code):
    return _ber(tag, _ber(0x0a, bytes([code])) + _ber_str("") + _ber_str(""))


def _read_ber(data, offset):
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7f
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    return tag, data[offset:offset + length], offset + length


class _FakeLdap:
    def __init__(self):
        self.compares = []
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def close(self):
        self._sock.close()

    def _accept(self):
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,),
                             daemon=True).start()

    def _serve(self, conn):
        with conn, conn.makefile("rb") as fd:
            while True:
                head = fd.read(2)
                if len(head) < 2:
                    return
                length = head[1]
                if length & 0x80:
                    raw = fd.read(length & 0x7f)
                    length = int.from_bytes(raw, "big")
                message = fd.read(length)
                if len(message) < length:
                    return
                response = self._handle(message)
                if response is None:
                    return
                conn.sendall(response)

    def _handle(self, message):
        _, message_id, offset = _read_ber(message, 0)
        id_tlv = _ber(0x02, message_id)
        tag, op, _ = _read_ber(message, offset)
        if tag == 0x60:  # BindRequest
            return _ber(0x30, id_tlv + _ber_result(0x61, 0))
        if tag == 0x63:  # SearchRequest: alice is the only entry
            attrs = _ber(0x30, _ber_str("uid")
                         + _ber(0x31, _ber_str("alice")))
            entry = _ber(0x64, _ber_str("uid=alice,dc=example")
                         + _ber(0x30, attrs))
            return _ber(0x30, id_tlv + entry) \
                + _ber(0x30, id_tlv + _ber_result(0x65, 0))
        if tag == 0x6e:  # CompareRequest
            _, _, offset = _read_ber(op, 0)
            _, ava, _ = _read_ber(op, offset)
            _, attr, _ = _read_ber(ava, 0)
            attr = attr.decode()
            self.compares.append(attr)
            # compareTrue (6) only for memberUid, else compareFalse (5)
            return _ber(0x30, id_tlv
                        + _ber_result(0x6f, 6 if attr == "memberUid" else 5))
        return None  # UnbindRequest and anything else: close


class TestLdapGroupAttributeOrder:
    """The group defaults must not be filled into a section's own
    configuration at request time.

    The <Location> below sets no AuthLDAPGroupAttribute, so a request
    to it alone uses the member/uniqueMember defaults.  If those
    defaults were written into the <Location>'s shared configuration,
    the later merge for the <Directory> below it -- <Directory> is
    the base and <Location> the overriding section -- would see a
    non-empty list in the <Location> and use the defaults instead of
    the <Directory>'s memberUid, and alice would be denied.
    """

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        env.require(env.has_shared_module("ldap"), "mod_ldap not built",
                    dep="mod_ldap")
        env.require(env.has_shared_module("authnz_ldap"),
                    "mod_authnz_ldap not built", dep="mod_authnz_ldap")
        cls.ldap = _FakeLdap()
        # The test1 vhost's DocumentRoot is htdocs/test1, and
        # <Directory> paths are matched against the canonicalised
        # filename, so the ".." in server_docs_dir must go.
        docs = os.path.join(os.path.normpath(env.server_docs_dir), "test1")
        for sub in ("", "sub"):
            directory = os.path.join(docs,
                                     "ldapgrouporder", sub)
            os.makedirs(directory, exist_ok=True)
            with open(os.path.join(directory, "index.html"), "w",
                      newline="") as fd:
                fd.write("ok\n")
        conf = HttpdConf(env, extras={
            'base': "LogLevel authnz_ldap:debug\nLDAPRetries 0\n",
            f"test1.{env.http_tld}": f"""
            <Location /ldapgrouporder>
                AuthType Basic
                AuthName ldapgrouporder
                AuthBasicProvider ldap
                AuthLDAPURL "ldap://127.0.0.1:{cls.ldap.port}/dc=example?uid"
                AuthzSendForbiddenOnFailure On
                Require ldap-group cn=group,dc=example
            </Location>
            <Directory "{docs}/ldapgrouporder/sub">
                AuthLDAPGroupAttribute memberUid
            </Directory>
            """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0
        yield
        cls.ldap.close()

    @MERGE
    def test_ldap_003_group_defaults_do_not_override_directory(self, env):
        try:
            # First a request outside the <Directory>: no group
            # attribute is configured for it, so the defaults apply
            # and alice, who is only a memberUid of the group, is
            # denied.
            r = env.curl_get(env.mkurl("http", "test1", "/ldapgrouporder/"),
                             options=["-u", "alice:wonderland"])
            assert r.response["status"] == 403
            assert self.ldap.compares == ["member", "uniqueMember"]
            # Then the same user below the <Directory>, whose
            # memberUid must win over the defaults the first request
            # used.
            r = env.curl_get(env.mkurl("http", "test1",
                                       "/ldapgrouporder/sub/"),
                             options=["-u", "alice:wonderland"])
            assert self.ldap.compares[2:] == ["memberUid"]
            assert r.response["status"] == 200
        finally:
            env.httpd_error_log.ignore_recent(lognos=["AH01631"])
