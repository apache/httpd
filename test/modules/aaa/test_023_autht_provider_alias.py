"""<AuthtProviderAlias> is for the providers of tokens."""

import pytest

from pyhttpd.conf import HttpdConf
from pyhttpd.env import HttpdTestEnv


@pytest.mark.skipif(condition=not HttpdTestEnv.has_shared_module("autht_core"),
                    reason="mod_autht_core not built")
class TestAuthtProviderAlias:

    # a provider for passwords (mod_authn_file) is not one for tokens
    def test_aaa_023_01_password_provider(self, env):
        conf = HttpdConf(env)
        if "autht_core" not in env.static_modules():
            conf.add(f'LoadModule autht_core_module "{env.libexec_dir}/mod_autht_core.so"')
        conf.add([
            "<AuthtProviderAlias file tokenfile>",
            "</AuthtProviderAlias>",
        ])
        conf.install()
        assert env.apache_restart() != 0
        assert "Unknown Autht provider: file" in env.apachectl_stderr
