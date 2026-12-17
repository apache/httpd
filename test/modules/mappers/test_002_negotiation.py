import os
import re

import pytest

from pyhttpd.conf import HttpdConf


class TestNegotiation:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        docs = os.path.join(env.server_docs_dir, "negotiation")
        os.makedirs(docs, exist_ok=True)
        for lang in ("en", "fr"):
            fpath = os.path.join(docs, f"doc.html.{lang}")
            with open(fpath, "w") as fd:
                fd.write(f"variant {lang}\n")
        conf = HttpdConf(env)
        conf.start_vhost(
            domains=[f"negotiation.{env.http_tld}"],
            port=env.http_port,
            doc_root="htdocs/negotiation",
            with_ssl=False,
        )
        conf.add([
            "AddLanguage en .en",
            "AddLanguage fr .fr",
            f'<Directory "{env.server_docs_dir}/negotiation">',
            "  Options +MultiViews",
            "</Directory>",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        yield

    # BZ 69957: the ETag of a negotiated response lost its closing quote
    def test_negotiation_002_01_etag_quoted(self, env):
        url = f"http://negotiation.{env.http_tld}:{env.http_port}/doc.html"
        r = env.curl_get(url, options=["-H", "Accept-Language: fr"])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 200
        assert r.response["header"]["content-location"] == "doc.html.fr"
        etag = r.response["header"]["etag"]
        assert re.fullmatch(r'(W/)?"[^";]+;[^";]+"', etag), etag
        # the ETag must be usable as a validator
        r = env.curl_get(url, options=["-H", "Accept-Language: fr",
                                       "-H", f"If-None-Match: {etag}"])
        assert r.exit_code == 0, f"curl failed: {r}"
        assert r.response["status"] == 304
        assert r.response["header"]["etag"] == etag
