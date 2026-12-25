import os
import re
import sqlite3

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

# The SessionDBD*Label directives of an enclosing section must be
# inherited by a nested section that sets some other mod_session_dbd
# directive.  The custom labels below point at the tenant_session
# table, the default labels at the session table, so a nested section
# which loses the custom labels reads and writes the wrong table.
MERGE = not_backported("gh-1327", "mod_session_dbd label merging")

CUSTOM_LABELS = """
            SessionDBDSelectLabel tenantselectsession
            SessionDBDInsertLabel tenantinsertsession
            SessionDBDUpdateLabel tenantupdatesession
            SessionDBDDeleteLabel tenantdeletesession
"""

DEFAULT_LABELS = """
            SessionDBDSelectLabel selectsession
            SessionDBDInsertLabel insertsession
            SessionDBDUpdateLabel updatesession
            SessionDBDDeleteLabel deletesession
"""


def prepared(table, prefix):
    # Labels are <prefix>selectsession and so on: the default labels
    # with an empty prefix, tenantselectsession with prefix "tenant".
    return f"""
        DBDPrepareSQL "select value from {table} where key = %s and (expiry = 0 or expiry > %lld)" {prefix}selectsession
        DBDPrepareSQL "insert into {table} (value, expiry, key) values (%s, %lld, %s)" {prefix}insertsession
        DBDPrepareSQL "update {table} set value = %s, expiry = %lld, key = %s where key = %s" {prefix}updatesession
        DBDPrepareSQL "delete from {table} where key = %s" {prefix}deletesession
"""


class TestSessionDbdLabels:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        for mod in ("dbd", "session_dbd"):
            env.require(env.has_shared_module(mod),
                        f"mod_{mod} not available", dep=f"mod_{mod}",
                        detected=f"no mod_{mod}.so in {env.libexec_dir}")
        # DBDriver loads the driver while reading the configuration, so
        # an apr-util without the sqlite3 driver would fail the whole
        # server: check it alone first.
        conf_path = os.path.join(env.gen_dir, "session-dbd-configtest.conf")
        with open(conf_path, "w") as fd:
            fd.write(f'ServerRoot "{env.server_dir}"\n')
            fd.write(f'Include "{env.server_conf_dir}/modules.conf"\n')
            fd.write(f'Listen {env.http_port2}\n')
            fd.write("DBDriver sqlite3\n")
        r = env.run([os.path.join(env.bin_dir, "httpd"), "-t",
                     "-f", conf_path])
        env.require(r.exit_code == 0, "no sqlite3 DBD driver in apr-util",
                    dep="apr_dbd_sqlite3", detected=r.stderr.strip())

        cls.db_file = os.path.join(env.server_dir, "session_dbd.sqlite3")
        if os.path.exists(cls.db_file):
            os.remove(cls.db_file)
        con = sqlite3.connect(cls.db_file)
        for table in ("session", "tenant_session"):
            con.execute(f"CREATE TABLE {table} "
                        "(key VARCHAR(256), value VARCHAR(4096), "
                        "expiry INTEGER)")
        con.commit()
        con.close()

        cgi_dir = os.path.join(env.server_dir, "htdocs", "test1", "cgi")
        conf = HttpdConf(env, extras={
            f"test1.{env.http_tld}": f"""
        DBDriver sqlite3
        DBDParams "{cls.db_file}"
        {prepared("session", "")}
        {prepared("tenant_session", "tenant")}
        <Directory "{cgi_dir}">
            Options +ExecCGI
            AddHandler cgi-script .py
        </Directory>
        <Location /cgi>
            Session On
            SessionEnv On
            SessionHeader X-Replace-Session
            SessionDBDCookieName session path=/
            {CUSTOM_LABELS}
        </Location>
        <Location /cgi/session.py>
            SessionDBDCookieRemove Off
        </Location>
        <Location /cgi/session-clear.py>
            SessionDBDCookieRemove Off
        </Location>
        <Location /cgi/session_env.py>
            {DEFAULT_LABELS}
        </Location>
        """,
        })
        conf.add_vhost_test1()
        conf.install()
        assert env.apache_restart() == 0

    @pytest.fixture(autouse=True)
    def _clean_tables(self):
        con = sqlite3.connect(self.db_file, timeout=10)
        con.execute("DELETE FROM session")
        con.execute("DELETE FROM tenant_session")
        con.commit()
        con.close()

    def rows(self, table):
        con = sqlite3.connect(self.db_file, timeout=10)
        try:
            return con.execute(
                f"SELECT key, value FROM {table} ORDER BY key").fetchall()
        finally:
            con.close()

    def get(self, env, path, cookie=None):
        options = ["--cookie", cookie] if cookie else []
        r = env.curl_raw(env.mkurl("http", "test1", path), options=options)
        assert r.exit_code == 0
        assert r.response["status"] == 200, f"{r.stdout}"
        return r

    def session_cookie(self, r):
        cookie = r.response["header"].get("set-cookie", "")
        m = re.match(r"session=([^;]+)", cookie)
        assert m, f"no session cookie: {r.response['header']}"
        return f"session={m.group(1)}"

    @MERGE
    def test_session_008_01_labels_inherited(self, env):
        # The nested section sets only SessionDBDCookieRemove, so the
        # session must be inserted through the inherited custom labels.
        r = self.get(env, "/cgi/session.py")
        cookie = self.session_cookie(r)
        tenant = self.rows("tenant_session")
        assert len(tenant) == 1 and "key1=foo" in tenant[0][1], tenant
        assert self.rows("session") == []

        # Loading it back, and saving it again, must use the inherited
        # select and update labels too: no row appears in the default
        # table and the tenant row is updated in place.
        r = self.get(env, "/cgi/session.py", cookie=cookie)
        assert "HTTP_SESSION=key1=foo" in r.stdout, r.stdout
        assert len(self.rows("tenant_session")) == 1
        assert self.rows("session") == []

    @MERGE
    def test_session_008_02_delete_label_inherited(self, env):
        # Seed a one-entry session in the tenant table, then clear it
        # from the nested section: the row must be loaded and deleted
        # through the inherited custom select and delete labels.
        key = "123e4567-e89b-12d3-a456-426614174000"
        con = sqlite3.connect(self.db_file, timeout=10)
        con.execute("INSERT INTO tenant_session (key, value, expiry) "
                    "VALUES (?, 'key1=foo', 0)", (key,))
        con.commit()
        con.close()
        self.get(env, "/cgi/session-clear.py", cookie=f"session={key}")
        assert self.rows("tenant_session") == []
        assert self.rows("session") == []

    def test_session_008_03_labels_overridden(self, env):
        # Labels set in the nested section itself still win over the
        # enclosing section (this also passes without the merge fix).
        self.get(env, "/cgi/session_env.py")
        default = self.rows("session")
        assert len(default) == 1 and "key1=foo" in default[0][1], default
        assert self.rows("tenant_session") == []
