import os
import re
import tomllib

import pytest

from pyhttpd.backport import not_backported
from pyhttpd.conf import HttpdConf

MODULE_DATA = not_backported("r1926737", "mod_so -D DUMP_MODULE_DATA")

# One line of the output: "<name>.<key> = <value>", the value an integer or
# a basic string.
DATA_LINE = re.compile(r'^(\w+)\.(\w+) = (?:(\d+)|"([^"\\]*)")$')


class TestDumpModuleData:

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        conf = HttpdConf(env)
        conf.add_vhost_test1()
        conf.install()

    # have httpd parse the configuration, like "httpd -t" does
    def run_httpd(self, env, *args):
        r = env.run([os.path.join(env.bin_dir, 'httpd'),
                     "-d", env.server_dir,
                     "-f", os.path.join(env.server_dir, 'conf', 'httpd.conf'),
                     *args])
        assert r.exit_code == 0, f"{r.stderr}"
        return r

    def dump_data(self, env, *args):
        args = args or ("-t", "-D", "DUMP_MODULES")
        return self.run_httpd(env, *args, "-D", "DUMP_MODULE_DATA").stdout

    # the output as { name: { key: value } }
    def module_data(self, env, *args):
        mods = {}
        for line in self.dump_data(env, *args).splitlines():
            m = DATA_LINE.match(line)
            assert m, f"unexpected line: {line!r}"
            name, key, num, text = m.groups()
            assert key not in mods.setdefault(name, {}), f"repeated: {line!r}"
            mods[name][key] = int(num) if num is not None else text
        return mods

    # the modules "httpd -M" lists, as { name: is_static }
    def loaded_modules(self, env):
        lines = self.run_httpd(env, "-M").stdout.splitlines()
        assert lines[0] == "Loaded Modules:"
        mods = {}
        for line in lines[1:]:
            m = re.match(r'^ (\w+) \((static|shared)\)$', line)
            assert m, f"unexpected line: {line!r}"
            mods[m.group(1)] = int(m.group(2) == "static")
        return mods

    # the server's (major, minor) module magic number
    def server_mmn(self, env):
        out = self.run_httpd(env, "-V").stdout
        m = re.search(r'^Server\'s Module Magic Number: (\d+):(\d+)\s*$', out, re.M)
        assert m, out
        return int(m.group(1)), int(m.group(2))

    # every module has exactly the four keys, and nothing else is printed
    @MODULE_DATA
    def test_core_019_001(self, env):
        mods = self.module_data(env)
        assert mods
        for name, data in mods.items():
            assert sorted(data) == ["major", "minor", "source", "static"], name
            assert isinstance(data["source"], str), name
            for key in ("major", "minor", "static"):
                assert isinstance(data[key], int), f"{name}.{key}"

    # the output is valid TOML
    @MODULE_DATA
    def test_core_019_002(self, env):
        assert tomllib.loads(self.dump_data(env)) == self.module_data(env)

    # the same modules are listed as without DUMP_MODULE_DATA, in the same
    # order, each as static or shared
    @MODULE_DATA
    def test_core_019_003(self, env):
        mods = self.module_data(env)
        loaded = self.loaded_modules(env)
        assert list(mods) == list(loaded)
        assert {n: d["static"] for n, d in mods.items()} == loaded
        assert 0 in loaded.values(), "no shared module in the test config"

    # "source" is the module's source file
    @MODULE_DATA
    def test_core_019_004(self, env):
        mods = self.module_data(env)
        assert mods["core_module"]["source"] == "core.c"
        assert mods["core_module"]["static"] == 1
        assert mods["so_module"]["source"] == "mod_so.c"
        for name, data in mods.items():
            if data["source"].startswith("mod_"):
                assert data["source"] == f"mod_{name[:-len('_module')]}.c"

    # "major" and "minor" are the module magic number each module was built
    # with, which for these is the server's
    @MODULE_DATA
    def test_core_019_005(self, env):
        major, minor = self.server_mmn(env)
        for name, data in self.module_data(env).items():
            assert (data["major"], data["minor"]) == (major, minor), name

    # -M is a synonym for -t -D DUMP_MODULES here as well
    @MODULE_DATA
    def test_core_019_006(self, env):
        assert self.module_data(env, "-M") == self.module_data(env)

    # DUMP_MODULE_DATA on its own does not dump the modules
    def test_core_019_007(self, env):
        r = self.run_httpd(env, "-t", "-D", "DUMP_MODULE_DATA")
        assert "_module" not in r.stdout
