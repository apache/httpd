import http.client
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from pyhttpd.conf import HttpdConf

URLS = 12
CLIENTS = 32
REQUESTS_PER_CLIENT = 3000


def _client(env, seed):
    host = f"test1.{env.http_tld}"
    conn = http.client.HTTPConnection(env.http_addr, env.http_port, timeout=30)
    try:
        for i in range(REQUESTS_PER_CLIENT):
            conn.request("GET", f"/ldapurlrace/{(seed + i) % URLS}", headers={
                "Host": host, "Authorization": "Basic dXNlcjpwdw==",
            })
            r = conn.getresponse()
            r.read()
            assert r.status == 500, r.status  # no real LDAP server
    finally:
        conn.close()


# More AuthLDAPURLs than LDAPCacheEntries, so that the URL cache is
# purged all the time while other threads look their URL node up.
# A worker using a purged node crashes and drops all its connections.
@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="configures the Unix MPMs")
class TestLdapUrlCacheRace:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        env.require(env.has_shared_module("ldap"), "mod_ldap not built",
                    dep="mod_ldap")
        env.require(env.has_shared_module("authnz_ldap"), "mod_authnz_ldap not built",
                    dep="mod_authnz_ldap")
        # The race needs threads sharing one process heap.
        mpm_pin = "StartServers 1\nServerLimit 1\n"
        if env.mpm_module in ("mpm_worker", "mpm_event"):
            mpm_pin += f"""
            ThreadsPerChild {CLIENTS}
            MaxRequestWorkers {CLIENTS}
            MinSpareThreads 1
            MaxSpareThreads {CLIENTS}
            """
        locations = "".join(f"""
            <Location /ldapurlrace/{i}>
                AuthType Basic
                AuthName race
                AuthBasicProvider ldap
                AuthLDAPURL "ldap://127.0.0.1:1/dc=race{i}?uid"
                Require valid-user
            </Location>
            """ for i in range(URLS))
        conf = HttpdConf(env, extras={
            'base': f"""
            LDAPSharedCacheSize 0
            LDAPCacheEntries 4
            {mpm_pin}
            """,
            f"test1.{env.http_tld}": locations,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    def test_ldap_002_01_url_cache_purge_race(self, env):
        with ThreadPoolExecutor(max_workers=CLIENTS) as pool:
            for f in [pool.submit(_client, env, n) for n in range(CLIENTS)]:
                f.result()
