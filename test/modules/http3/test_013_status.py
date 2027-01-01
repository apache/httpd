import json

import pytest

from .env import H3Conf

COUNTERS = {"live_workers", "active_requests", "total_connections",
            "total_streams", "total_requests", "total_bytes_read",
            "total_bytes_written"}


class TestStatus:

    def test_h3_013_01_counters(self, env):
        # only the child holding the UDP port has counters to report
        if env.mpm_module not in ("mpm_event", "mpm_worker"):
            pytest.skip(f"cannot limit {env.mpm_module} to one child")
        H3Conf(env).add_h3_vhost(directives=[
            "<Location /h3-status>",
            "  SetHandler http3-status",
            "</Location>",
        ]).add([
            "StartServers 1",
            "ServerLimit 1",
            "ThreadsPerChild 25",
            "MaxRequestWorkers 25",
            "MinSpareThreads 1",
            "MaxSpareThreads 25",
        ]).install()
        assert env.apache_restart() == 0
        assert env.wait_udp_port(env.https_port)
        r = env.curl_get(f"https://{env.h3_domain}:{env.https_port}/h3-status")
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        assert r.response["header"]["content-type"] == "application/json"
        status = json.loads(r.response["body"])
        assert set(status.keys()) == COUNTERS
        assert all(isinstance(v, int) and v >= 0 for v in status.values())

    def get(self, env):
        r = env.h3_get(f"https://{env.h3_domain}:{env.https_port}/alive.json")
        return r.response["status"]

    def status(self, env, query=""):
        r = env.curl_get(f"https://{env.h3_domain}:{env.https_port}/server-status{query}")
        assert r.response["status"] == 200
        return r.response["body"].decode()

    def values(self, env):
        return {k: int(v) for k, v in (line.split(": ") for line in
                self.status(env, "?auto").splitlines() if line.startswith("H3"))}

    def install(self, env, extended="On"):
        conf = H3Conf(env)
        conf.add_h3_vhost(directives=[
            "<Location /server-status>",
            "  SetHandler server-status",
            "</Location>",
        ]).add([f"ExtendedStatus {extended}"]).install()
        assert env.apache_restart() == 0
        assert env.wait_udp_port(env.https_port)

    def test_h3_013_02_server_status(self, env):
        # whatever child answers, it knows what the others serve
        self.install(env)
        before = self.values(env)
        assert before["H3ActiveConnections"] == 0
        for _ in range(3):
            assert self.get(env) == 200
        for _ in range(5):
            after = self.values(env)
            assert after["H3TotalRequests"] - before["H3TotalRequests"] == 3
            assert after["H3TotalConnections"] - before["H3TotalConnections"] == 3
            assert after["H3BytesSent"] > before["H3BytesSent"]
        assert "<h2>HTTP/3</h2>" in self.status(env)

    def test_h3_013_03_restart(self, env):
        # the counters survive a graceful restart
        self.install(env)
        assert self.get(env) == 200
        before = self.values(env)["H3TotalRequests"]
        assert before >= 1
        assert env.apache_reload() == 0
        assert self.values(env)["H3TotalRequests"] == before

    @pytest.mark.parametrize("extended", ["On", "Off"])
    def test_h3_013_04_active_request(self, env, extended):
        # a request being processed is listed, with ExtendedStatus only
        self.install(env, extended)
        assert self.values(env)["H3ActiveRequests"] == 0
        r = env.h3_get(f"https://{env.h3_domain}:{env.https_port}/server-status?h3-listed")
        assert r.response["status"] == 200
        body = r.response["body"].decode()
        assert "1 requests currently being processed" in body
        assert ("GET /server-status?h3-listed HTTP/3.0" in body) == (extended == "On")
