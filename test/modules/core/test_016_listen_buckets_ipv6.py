import os
import re
import socket
import subprocess
import sys
from collections import Counter

import pytest

from pyhttpd.conf import HttpdConf


def link_local_address():
    """An IPv6 link-local address of this host and its interface name, as
    (address, interface, scope_id), or None. Read from the kernel and
    checked by binding a socket to it."""
    path = "/proc/net/if_inet6"
    if not os.path.isfile(path):
        return None
    with open(path) as fd:
        for line in fd:
            hexaddr, ifindex, _plen, scope, _flags, ifname = line.split()
            if scope != '20' or ifname == 'lo':  # 0x20: link-local
                continue
            addr = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(hexaddr))
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
                    s.bind((addr, 0, 0, int(ifindex, 16)))
            except OSError:
                continue
            return addr, ifname, int(ifindex, 16)
    return None


def apr_compiled_version(env):
    """APR version httpd was compiled with, as a tuple, from httpd -V."""
    out = subprocess.run([os.path.join(env.bin_dir, 'httpd'), '-V'],
                         capture_output=True, text=True).stdout
    m = re.search(r'Compiled using:\s+APR (\d+)\.(\d+)', out)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def free_port(addr: str, scope_id: int) -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        s.bind((addr, 0, 0, scope_id))
        return s.getsockname()[1]


def listening_count(port: int) -> int:
    """Number of IPv6 sockets in LISTEN state on *port*."""
    count = 0
    with open("/proc/net/tcp6") as fd:
        next(fd)  # header line
        for line in fd:
            fields = line.split()
            local_port = int(fields[1].split(':')[1], 16)
            if local_port == port and fields[3] == '0A':  # TCP_LISTEN
                count += 1
    return count


def listening_families(port: int):
    """Address families of all sockets in LISTEN state on *port*, read
    straight from the kernel instead of trusting what httpd logged."""
    families = []
    for family, path in [(socket.AF_INET, "/proc/net/tcp"),
                         (socket.AF_INET6, "/proc/net/tcp6")]:
        if not os.path.isfile(path):
            continue
        with open(path) as fd:
            next(fd)  # header line
            for line in fd:
                fields = line.split()
                local_addr, state = fields[1], fields[3]
                local_port = int(local_addr.split(':')[1], 16)
                if local_port == port and state == '0A':  # TCP_LISTEN
                    families.append(family)
    return families


class TestListenBucketsIPv6:
    # ListenCoresBucketsRatio only kicks in with SO_REUSEPORT and more than
    # one bucket worth of online cores; on anything else it logs a warning
    # and keeps a single bucket, in which case there is nothing to check.
    RE_BUCKETS = re.compile(r'.*AH02819: Using (?P<n>\d+) listeners bucket.*')

    def test_core_016_01(self, env):
        # Target 2-3 buckets regardless of how many cores this host has;
        # a ratio of 1 would spawn one bucket (and child process) per core,
        # needlessly heavy on a many-core CI runner.
        cpu_count = os.cpu_count() or 1
        ratio = max(1, cpu_count // 3)
        conf = HttpdConf(env, extras={
            'base': f"""
            ListenCoresBucketsRatio {ratio}
            """,
        })
        conf.install()

        start_pos = env.httpd_error_log.current_pos()
        assert env.apache_restart() == 0
        num_buckets = self._num_buckets(env, start_pos, ratio)
        if num_buckets <= 1:
            pytest.skip("ListenCoresBucketsRatio did not create multiple "
                        "listener buckets on this host (no SO_REUSEPORT "
                        "or too few online cores)")

        families = listening_families(env.http_port)
        if socket.AF_INET6 not in families:
            pytest.skip("no IPv6 support on this host")
        # The "Listen <port>" directive has no address, so it resolves to
        # one or more wildcard sockets (one per address family that
        # open_listeners() keeps: on Linux with the default
        # --enable-v4-mapped that is a single dual-stack IPv6 socket; a
        # build configured --disable-v4-mapped would keep a separate IPv4
        # socket too). Whichever families the *original* bucket ends up
        # with, every other bucket must duplicate the same set: none of
        # them may silently gain or lose a family relative to the others.
        counts = Counter(families)
        for family, count in counts.items():
            assert count == num_buckets, (
                f"{family!s} appears in {count} of the {num_buckets} "
                f"listener buckets for port {env.http_port}, expected all "
                f"of them to have it: {families}"
            )

    def _num_buckets(self, env, start_pos, ratio):
        if env.httpd_error_log.wait_for(self.RE_BUCKETS, start_pos, timeout=5):
            with open(env.httpd_error_log.path) as fd:
                fd.seek(start_pos)
                for line in fd:
                    m = self.RE_BUCKETS.match(line)
                    if m:
                        return int(m.group('n'))
        # 2.4.x logs AH02819 with ap_log_perror(), so it does not reach the
        # error_log: compute the number of buckets as listen.c does, from
        # the online cores and the ratio (SO_REUSEPORT is there on Linux).
        if not sys.platform.startswith('linux'):
            return 0
        return os.sysconf('SC_NPROCESSORS_ONLN') // ratio

    # A link-local listener carries its interface as a scope; each
    # duplicated bucket must bind the same scoped address, or the bind
    # fails and httpd does not start.
    def test_core_016_02(self, env):
        # "Listen" only takes a scope ID when built against APR >= 1.7
        if apr_compiled_version(env) < (1, 7):
            pytest.skip("Listen scope IDs need APR 1.7 or later")
        ll = link_local_address()
        if ll is None:
            pytest.skip("no usable IPv6 link-local address on this host")
        addr, ifname, scope_id = ll
        port = free_port(addr, scope_id)
        cpu_count = os.cpu_count() or 1
        ratio = max(1, cpu_count // 3)
        conf = HttpdConf(env, extras={
            'base': f"""
            ListenCoresBucketsRatio {ratio}
            Listen [{addr}%{ifname}]:{port}
            """,
        })
        conf.install()

        start_pos = env.httpd_error_log.current_pos()
        assert env.apache_restart() == 0
        num_buckets = self._num_buckets(env, start_pos, ratio)
        if num_buckets <= 1:
            pytest.skip("ListenCoresBucketsRatio did not create multiple "
                        "listener buckets on this host")
        assert listening_count(port) == num_buckets
