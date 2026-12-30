"""The mod_lbmethod_* modules can be loaded before mod_proxy (PR 62557): some
configurations load the modules in alphabetical order.
"""

import os

import pytest

from pyhttpd.backport import not_backported


class TestLbmethodLoadOrder:

    @pytest.mark.parametrize("lbmethod", [
        "byrequests",
        "bytraffic",
        pytest.param("bybusyness", marks=not_backported(
            "gh-XXXX", "mod_lbmethod_bybusyness loaded before mod_proxy")),
        "heartbeat",
    ])
    def test_proxy_21_01_before_mod_proxy(self, env, lbmethod):
        name = f"lbmethod_{lbmethod}"
        path = os.path.join(env.libexec_dir, f"mod_{name}.so")
        env.require(os.path.isfile(path), f"mod_{name} not built as a DSO",
                    dep=f"mod_{name}")
        r = env.configtest([], first=[f'LoadModule {name}_module "{path}"'])
        assert r.exit_code == 0, r.stderr
