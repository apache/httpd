# test mod_md ACME account key RSA-to-EC fallback (BZ 70404)

import json
import os
import re
import sys

import pytest

from pyhttpd.depends import needs_dependency

from .md_env import MDTestEnv


@needs_dependency("a2md", MDTestEnv.has_a2md(), reason="no a2md available")
@needs_dependency("ACME test server", MDTestEnv.has_acme_server(),
                  reason="no ACME test server configured",
                  detected=f"ACME={MDTestEnv.get_acme_server()}")
@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="RSA keygen failure is injected via an LD_PRELOAD "
                           "shim (test/clients/fail_rsa_keygen.c), Linux-only")
class TestRegEcFallback:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env, acme):
        acme.start(config='default')
        env.check_acme()

    @pytest.fixture(autouse=True, scope='function')
    def _method_scope(self, env):
        env.check_acme()
        env.clear_store()

    # test case: when the account key's RSA keygen fails (libcrypto policy,
    # FIPS, ...), mod_md falls back to an EC key and a real ACME newAccount
    # round trip still succeeds with it.
    def test_md_121_000(self, env):
        preload = os.path.join(env.clients_dir, "fail_rsa_keygen.so")
        assert os.path.isfile(preload), f"test helper not built: {preload}"
        args = [env.a2md_bin, "-a", env.acme_url, "-d", env.store_dir,
                "-C", env.acme_ca_pemfile, "-t", "accepted",
                "acme", "newreg", "ec-fallback@not-forbidden.org"]
        child_env = dict(os.environ)
        child_env["LD_PRELOAD"] = preload
        r = env.run(args, env=child_env)
        assert r.exit_code == 0, r
        m = re.match("registered: (.*)$", r.stdout)
        assert m, f"did not match: {r.stdout}"
        acct = m.group(1)
        with open(env.path_account(acct)) as f:
            acctj = json.load(f)
        key = acctj['registration']['key']
        assert key['kty'] == 'EC', f"account key was not EC: {key}"
        assert key['crv'] == 'P-384', f"unexpected curve: {key}"

    # test case: without the LD_PRELOAD shim, the same flow still produces
    # an RSA account key -- the fallback only engages when RSA keygen fails.
    def test_md_121_001(self, env):
        args = [env.a2md_bin, "-a", env.acme_url, "-d", env.store_dir,
                "-C", env.acme_ca_pemfile, "-t", "accepted",
                "acme", "newreg", "rsa-baseline@not-forbidden.org"]
        r = env.run(args)
        assert r.exit_code == 0, r
        m = re.match("registered: (.*)$", r.stdout)
        assert m, f"did not match: {r.stdout}"
        acct = m.group(1)
        with open(env.path_account(acct)) as f:
            acctj = json.load(f)
        key = acctj['registration']['key']
        assert key['kty'] == 'RSA', f"account key was not RSA: {key}"
