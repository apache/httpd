import pytest

from .env import H3Conf


class TestALPN:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost().install()
        assert env.apache_restart() == 0

    @pytest.mark.parametrize("alpn", [None, ["hq-interop"]])
    def test_h3_116_01_not_negotiated(self, env, alpn):
        # RFC 9001 8.1: no handshake without a common application protocol
        with pytest.raises(ConnectionError):
            env.h3_client(alpn=alpn).get("/")
        env.httpd_error_log.ignore_recent(
            matches=[r'.*QUIC handshake did not complete.*local ERR_CRYPTO.*'])

    def test_h3_116_02_h3_among_others(self, env):
        r = env.h3_client(alpn=["hq-interop", "h3"]).get("/")
        assert r.status == 200, f"{r}"
