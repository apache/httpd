"""mod_authn_dbm/mod_authz_dbm config merging: a nested section which
sets only AuthDBMUserFile/AuthDBMGroupFile must inherit the enclosing
section's AuthDBMType/AuthzDBMType, and vice versa.  Without a dir
merger the unset half silently reverts to the default DBM type (or to
no file at all), so authentication against a non-default DBM file
fails in the nested section.
"""

import os

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf

USER = "dbmuser"
PASSWORD = "dbmpass2617"
GROUP = "editors"

# Without the merge, the nested requests log AH10285/AH01799 (dbm file
# opened with the wrong type) or AH01798 (no group file), which the
# error log check would fail on even as an expected failure.
MERGE = skip_not_backported("gh-XXXX", "mod_authn_dbm/mod_authz_dbm config merging")


def _htdbm(env, *args):
    return env.run([os.path.join(env.bin_dir, "htdbm"), *args])


class TestDbmMerge:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        for module in ("auth_basic", "authn_dbm", "authz_dbm"):
            env.require(env.has_shared_module(module),
                        f"mod_{module} not built", dep=f"mod_{module}")
        if not os.path.isfile(os.path.join(env.bin_dir, "htdbm")):
            pytest.skip("htdbm is not installed")

        user_file = os.path.join(env.server_dir, "dbm-merge-users")
        group_file = os.path.join(env.server_dir, "dbm-merge-groups")
        for path in (user_file, group_file):
            for suffix in ("", ".pag", ".dir", ".db"):
                if os.path.exists(path + suffix):
                    os.remove(path + suffix)
        # A GDBM file: only opened successfully when the configured
        # type really is GDBM, which is what makes the merge (or its
        # absence) observable.  Skip where APR-util has no GDBM driver,
        # or where GDBM happens to be its default type.
        r = _htdbm(env, "-bcs", "-TGDBM", user_file, USER, PASSWORD)
        if r.exit_code != 0:
            pytest.skip("htdbm cannot create a GDBM file here")
        r = _htdbm(env, "-vb", "-Tdefault", user_file, USER, PASSWORD)
        if r.exit_code == 0:
            pytest.skip("GDBM is the default DBM type here")
        # Group file in the combined format: key is the user, value is
        # "password:group"; mod_authz_dbm reads the part after the
        # colon.  Plaintext (-p) so the colon and group survive.
        r = _htdbm(env, "-bcp", "-TGDBM", group_file, USER,
                   f"unused:{GROUP}")
        assert r.exit_code == 0, r.stderr

        docs = env.server_docs_dir
        for tree, child in (("dbmmerge", "fileonly"),
                            ("dbmmerge2", "typeonly")):
            child_dir = os.path.join(docs, tree, child)
            os.makedirs(child_dir, exist_ok=True)
            with open(os.path.join(child_dir, "index.html"), "w", newline="") as fd:
                fd.write("dbm merge ok\n")

        auth = [
            "    AuthType Basic",
            '    AuthName "DBM Merge Realm"',
            "    AuthBasicProvider dbm",
            f"    Require dbm-group {GROUP}",
        ]
        types = [
            "    AuthDBMType GDBM",
            "    AuthzDBMType GDBM",
        ]
        files = [
            f'    AuthDBMUserFile "{user_file}"',
            f'    AuthDBMGroupFile "{group_file}"',
        ]
        conf = HttpdConf(env)
        conf.add([
            # Parent sets the types, child only the files.
            f'<Directory "{docs}/dbmmerge">',
            *auth, *types,
            "</Directory>",
            f'<Directory "{docs}/dbmmerge/fileonly">',
            *files,
            "</Directory>",
            # Parent sets the files, child only the types.
            f'<Directory "{docs}/dbmmerge2">',
            *auth, *files,
            "</Directory>",
            f'<Directory "{docs}/dbmmerge2/typeonly">',
            *types,
            "</Directory>",
        ])
        with env.preserved_test_conf():
            conf.install()
            assert env.apache_restart() == 0
            yield

    def _get(self, env, path):
        url = env.mkurl("http", "aaa", path)
        return env.curl_get(url, options=["-u", f"{USER}:{PASSWORD}"])

    @MERGE
    def test_dbm_merge_01_file_only_child_inherits_type(self, env):
        r = self._get(env, "/dbmmerge/fileonly/index.html")
        assert r.response["status"] == 200, r.response
        assert r.response["body"].decode() == "dbm merge ok\n"

    @MERGE
    def test_dbm_merge_02_type_only_child_inherits_file(self, env):
        r = self._get(env, "/dbmmerge2/typeonly/index.html")
        assert r.response["status"] == 200, r.response
        assert r.response["body"].decode() == "dbm merge ok\n"
