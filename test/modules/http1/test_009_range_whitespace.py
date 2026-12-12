import os

import pytest

from .env import H1Conf

DATA = "0123456789abcdefghij"


class TestRangeWhitespace:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docs = os.path.join(env.gen_dir, "apache", "htdocs", "test1")
        with open(os.path.join(docs, "range-20"), "wb") as fd:
            fd.write(DATA.encode())
        H1Conf(env).add_vhost_test1().install()
        assert env.apache_restart() == 0

    def get(self, env, range_value):
        url = env.mkurl("http", "test1", "/range-20")
        return env.curl_get(url, options=["-H", f"Range: {range_value}"])

    # RFC 9110, 14.1.1: the ranges of a range-set are separated by a comma
    # with optional whitespace around it
    @pytest.mark.parametrize("range_value", [
        "bytes=0-1,3-4",
        "bytes=0-1, 3-4",
        "bytes=0-1 ,3-4",
        "bytes=0-1 , 3-4",
        "bytes=0-1,\t3-4",
    ])
    def test_h1_009_01(self, env, range_value):
        r = self.get(env, range_value)
        assert r.response["status"] == 206
        ctype = r.response["header"]["content-type"]
        assert ctype.startswith("multipart/byteranges; boundary=")
        body = r.response["body"].decode()
        parts = body.split("--" + ctype.split("boundary=")[1])[1:-1]
        assert len(parts) == 2
        for part, (start, end) in zip(parts, [(0, 1), (3, 4)]):
            head, data = part.split("\r\n\r\n", 1)
            assert f"bytes {start}-{end}/{len(DATA)}" in head
            assert data == DATA[start:end + 1] + "\r\n"

    # a range which is not valid still gets the Range ignored
    def test_h1_009_02(self, env):
        r = self.get(env, "bytes=0-1, x")
        assert r.response["status"] == 200
        assert r.response["body"].decode() == DATA
