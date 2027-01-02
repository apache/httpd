import pytest

from .env import H3Conf


class TestTrailer:

    @pytest.fixture(autouse=True, scope="class")
    @classmethod
    def _class_scope(cls, env):
        H3Conf(env).add_h3_vhost(directives=[
            "<Location /h3test/trailer>",
            "  SetHandler h3test-trailer",
            "</Location>",
        ]).install()
        assert env.apache_restart() == 0

    def test_h3_206_01_trailer_with_body(self, env):
        r = env.h3_client().get("/h3test/trailer?1024")
        assert r.status == 200, f"{r}"
        assert len(r.body) == 1024, f"{r}"
        assert r.header("trailer") == "trailer-content-length", f"{r}"
        assert not r.header_values("trailer-content-length"), f"{r}"
        trailers = {k.decode(): v.decode() for k, v in r.trailers}
        assert trailers.get("trailer-content-length") == "1024", f"{r}"

    def test_h3_206_02_trailer_empty_body(self, env):
        r = env.h3_client().get("/h3test/trailer?0")
        assert r.status == 200, f"{r}"
        assert len(r.body) == 0, f"{r}"
        trailers = {k.decode(): v.decode() for k, v in r.trailers}
        assert trailers.get("trailer-content-length") == "0", f"{r}"

    def test_h3_206_03_trailer_with_body_delayed_eos(self, env):
        # the EOS arrives well after the body has been fully written and
        # acked, in its own flush_nghttp3() pass: trailers must still submit.
        r = env.h3_client().get("/h3test/trailer?1024&delay=300")
        assert r.status == 200, f"{r}"
        assert len(r.body) == 1024, f"{r}"
        trailers = {k.decode(): v.decode() for k, v in r.trailers}
        assert trailers.get("trailer-content-length") == "1024", f"{r}"

    def test_h3_206_04_trailer_empty_body_delayed_eos(self, env):
        r = env.h3_client().get("/h3test/trailer?0&delay=300")
        assert r.status == 200, f"{r}"
        assert len(r.body) == 0, f"{r}"
        trailers = {k.decode(): v.decode() for k, v in r.trailers}
        assert trailers.get("trailer-content-length") == "0", f"{r}"
