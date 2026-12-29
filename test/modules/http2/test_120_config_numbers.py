import os

import pytest

from pyhttpd.backport import not_backported

from .env import H2Conf

STRICT = not_backported("gh-PRNUM", "strict parsing of numeric mod_http2 directives")

INT32_MAX = 2 ** 31 - 1
INT64_MAX = 2 ** 63 - 1

# directive line, the lowest and highest value it takes, an ordinary value
DIRECTIVES = [
    ("H2MaxSessionStreams {}", 1, INT32_MAX, 100),
    ("H2WindowSize {}", 1024, INT32_MAX, 65536),
    ("H2MinWorkers {}", 1, INT32_MAX, 10),
    ("H2MaxWorkers {}", 1, INT32_MAX, 64),
    ("H2StreamMaxMemSize {}", 1024, INT32_MAX, 65536),
    ("H2MaxDataFrameLen {}", 0, INT32_MAX, 16384),
    ("H2MaxHeaderBlockLen {}", 0, INT32_MAX, 65536),
    ("H2MaxStreamErrors {}", 0, INT32_MAX, 8),
    ("H2TLSWarmUpSize {}", 0, INT64_MAX, 1048576),
    ("H2TLSCoolDownSecs {}", 0, INT32_MAX, 1),
    ("H2PushDiarySize {}", 0, 32768, 256),
    ("H2Padding {}", 0, 8, 8),
    ("H2PushPriority * after {}", 1, INT32_MAX, 16),
]


def name_of(line):
    return line.split()[0]


def valid_cases():
    return [pytest.param(line, value, id=f"{name_of(line)}-{value}")
            for line, low, high, usual in DIRECTIVES
            for value in [low, usual, high, f"+{usual}", f"00{usual}"]]


# not a whole number: without the change, the number at the start is used and
# a value without one is taken as 0
def text_cases():
    cases = []
    for line, low, _, usual in DIRECTIVES:
        for value in [f"{usual}abc", f"{usual}k", f"{usual}.5", "abc", "0x8"]:
            # "abc" and "0x8" read as 0, which a lower limit above 0 refuses
            lacks = value not in ["abc", "0x8"] or low == 0
            cases.append(pytest.param(line, value, marks=STRICT if lacks else (),
                                      id=f"{name_of(line)}-{value}"))
    return cases


# a number which does not fit in the directive: without the change it is cut
# to 32 bits, so that 2^32 + n means n (H2TLSWarmUpSize, a 64 bit value, is
# clamped instead)
def overflow_cases():
    cases = []
    for line, _, high, usual in DIRECTIVES:
        value = 10 ** 20 if high == INT64_MAX else 2 ** 32 + usual
        cases.append(pytest.param(line, value, marks=STRICT,
                                  id=f"{name_of(line)}-{value}"))
    return cases


# just outside the limits: most of these were refused already
def range_cases():
    unchecked = {
        "H2TLSWarmUpSize": [-1, INT64_MAX + 1],
        "H2TLSCoolDownSecs": [-1, INT32_MAX + 1],
    }
    return [pytest.param(line, value,
                         marks=STRICT if value in unchecked.get(name_of(line), []) else (),
                         id=f"{name_of(line)}-{value}")
            for line, low, high, _ in DIRECTIVES
            for value in [low - 1, high + 1]]


class TestConfigNumbers:

    # have httpd parse the configuration, like "httpd -t" does
    def check_config(self, env, line):
        conf = H2Conf(env)
        conf.add(line)
        conf.install()
        return env.run([os.path.join(env.bin_dir, 'httpd'),
                        "-t", "-d", env.server_dir,
                        "-f", os.path.join(env.server_dir, 'conf', 'httpd.conf')])

    @pytest.mark.parametrize("line, value", valid_cases())
    def test_h2_120_001(self, env, line, value):
        r = self.check_config(env, line.format(value))
        assert r.exit_code == 0, f"{r.stderr}"

    @pytest.mark.parametrize("line, value", text_cases())
    def test_h2_120_002(self, env, line, value):
        r = self.check_config(env, line.format(value))
        assert r.exit_code != 0, f"{value} was accepted"
        assert "Syntax error" in r.stderr, f"{r.stderr}"

    @pytest.mark.parametrize("line, value", overflow_cases())
    def test_h2_120_003(self, env, line, value):
        r = self.check_config(env, line.format(value))
        assert r.exit_code != 0, f"{value} was accepted"
        assert "Syntax error" in r.stderr, f"{r.stderr}"

    @pytest.mark.parametrize("line, value", range_cases())
    def test_h2_120_004(self, env, line, value):
        r = self.check_config(env, line.format(value))
        assert r.exit_code != 0, f"{value} was accepted"
        assert "Syntax error" in r.stderr, f"{r.stderr}"

    # the message names the directive and the value
    @STRICT
    @pytest.mark.parametrize("line", [d[0] for d in DIRECTIVES],
                             ids=[name_of(d[0]) for d in DIRECTIVES])
    def test_h2_120_005(self, env, line):
        r = self.check_config(env, line.format("12monkeys"))
        assert r.exit_code != 0
        assert f"{name_of(line)}: '12monkeys' is not a whole number" in r.stderr, f"{r.stderr}"
