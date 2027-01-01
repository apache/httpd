import os
import time

import pytest

from pyhttpd.backport import skip_not_backported
from pyhttpd.conf import HttpdConf


class TestProxyHttp:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        # setup 3 vhosts on https: for reverse, forward and mixed proxying
        # setup 3 vhosts on http: with different document roots
        conf = HttpdConf(env)
        conf.add("ProxyPreserveHost on")
        conf.start_vhost(domains=[env.d_reverse], port=env.https_port)
        conf.add([
            f"ProxyPass / http://127.0.0.1:{env.http_port}/"
        ])
        conf.end_vhost()
        conf.add_vhost(domains=[env.d_reverse], port=env.http_port, doc_root='htdocs/test1')

        conf.start_vhost(domains=[env.d_forward], port=env.https_port)
        conf.add([
            "ProxyRequests on"
        ])
        conf.end_vhost()
        conf.add_vhost(domains=[env.d_forward], port=env.http_port, doc_root='htdocs/test2')

        conf.start_vhost(domains=[env.d_mixed], port=env.https_port)
        conf.add([
            f"ProxyPass / http://127.0.0.1:{env.http_port}/",
            "ProxyRequests on"
        ])
        conf.end_vhost()
        conf.add_vhost(domains=[env.d_mixed], port=env.http_port, doc_root='htdocs')
        conf.install()
        assert env.apache_restart() == 0

    @pytest.mark.parametrize(["via", "seen"], [
        ["reverse", "test1"],
        ["mixed", "generic"],
    ])
    def test_proxy_01_001(self, env, via, seen):
        # make requests to a reverse proxy https: vhost to the http: vhost
        # check that we see the document we expect there (host matching worked)
        r = env.curl_get(f"https://{via}.{env.http_tld}:{env.https_port}/alive.json", 5)
        assert r.response["status"] == 200
        assert r.json['host'] == seen

    @pytest.mark.parametrize(["via", "seen"], [
        ["reverse", "test1"],
        ["forward", "test2"],
        ["mixed", "generic"],
    ])
    def test_proxy_01_002(self, env, via, seen):
        # make requests to a forward proxy https: vhost to the http: vhost
        # check that we see the document we expect there (host matching worked)
        # we need to explicitly provide a Host: header since mod_proxy cannot
        # resolve the name via DNS.
        env.require(env.curl_is_at_least('8.0.0'),
                    'need at least curl v8.0.0 for this',
                    dep='curl >= 8.0.0',
                    detected=f"curl {env.curl_version_str()}")
        domain = f"{via}.{env.http_tld}"
        r = env.curl_get(f"http://127.0.0.1:{env.http_port}/alive.json", 5, options=[
            '-H', f"Host: {domain}",
            '--proxy', f"https://{domain}:{env.https_port}/",
            '--resolve', f"{domain}:{env.https_port}:127.0.0.1",
            '--proxy-cacert', f"{env.get_ca_pem_file(domain)}",

        ])
        assert r.exit_code == 0, f"{r.stdout}{r.stderr}"
        assert r.response["status"] == 200
        assert r.json['host'] == seen

    def test_proxy_01_003(self, env):
        domain = f"test1.{env.http_tld}"
        conf = HttpdConf(env)
        conf.add([
            "ProxyPreserveHost on",
            "<Proxy balancer://backends>",
            f"  BalancerMember https://localhost:{env.https_port}",
            "  SSLProxyEngine on",
            "</Proxy>",
        ])
        conf.start_vhost(domains=[domain], port=env.https_port, doc_root="htdocs/test1")
        conf.add([
            "ProxyPass /proxy balancer://backends",
            "ProxyPassReverse /proxy balancer://backends",
        ])
        conf.end_vhost()
        conf.install()
        assert env.apache_restart() == 0
        r = env.curl_get(f"https://{domain}:{env.https_port}/proxy/alive.json", 5)
        assert r.response["status"] == 200
        assert r.json['host'] == "test1"

    def _sticky_balancer(self, env, stickysession):
        # a balancer with the routes r1 and r2, the one used in X-Route
        domain = f"test1.{env.http_tld}"
        conf = HttpdConf(env)
        conf.add([
            "ProxyPreserveHost on",
            "<Proxy balancer://sticky>",
            f"  BalancerMember http://localhost:{env.http_port} route=r1",
            f"  BalancerMember http://127.0.0.1:{env.http_port} route=r2",
            f"  ProxySet stickysession={stickysession}",
            "</Proxy>",
        ])
        conf.start_vhost(domains=[domain], port=env.https_port, doc_root="htdocs/test1")
        conf.add([
            "ProxyPass /sticky balancer://sticky",
            'Header set X-Route "%{BALANCER_WORKER_ROUTE}e"',
        ])
        conf.end_vhost()
        conf.add_vhost(domains=[domain], port=env.http_port, doc_root="htdocs/test1")
        conf.install()
        assert env.apache_restart() == 0
        return f"https://{domain}:{env.https_port}/sticky/alive.json"

    def _sticky_route(self, env, url, cookie=None):
        options = ["-H", f"Cookie: {cookie}"] if cookie else None
        r = env.curl_get(url, options=options)
        assert r.exit_code == 0, f"{r}"
        assert r.response["status"] == 200
        return r.response["header"]["x-route"]

    # stickysession routes taken from a cookie or the query string
    def test_proxy_01_004(self, env):
        url = self._sticky_balancer(env, "ROUTEID|routeid")
        for route in ["r1", "r2"]:
            for _ in range(3):
                assert self._sticky_route(env, url, f"ROUTEID=s.{route}") == route
                assert self._sticky_route(env, f"{url}?routeid=s.{route}") == route
        # a later cookie with a value is still found
        assert self._sticky_route(env, url, "ROUTEID; ROUTEID=s.r2") == "r2"

    # a session name without a value selects no route (without the change,
    # an ASan build with APR pool debugging reports a read past the end of
    # the Cookie header or URL)
    @skip_not_backported("gh-843", "mod_proxy_balancer stickysession lookup")
    def test_proxy_01_005(self, env):
        url = self._sticky_balancer(env, "ROUTEID|routeid")
        for cookie in ["ROUTEID", "a=b; ROUTEID", "ROUTEID ", "ROUTEID="]:
            assert self._sticky_route(env, url, cookie) in ["r1", "r2"]
        for query in ["routeid", "a=b&routeid", "routeid="]:
            assert self._sticky_route(env, f"{url}?{query}") in ["r1", "r2"]

    # an empty path name, "stickysession=NAME|": only the cookie selects a
    # route.  Without the change the empty name is found everywhere in the
    # URL: it takes the value of any query string parameter for the route,
    # and without one the search runs past the end of the URL.
    @skip_not_backported("gh-843", "mod_proxy_balancer stickysession lookup")
    @pytest.mark.parametrize("query", ["", "?a=s.{other}"],
                             ids=["no-query", "other-parameter"])
    def test_proxy_01_006(self, env, query):
        url = self._sticky_balancer(env, "ROUTEID|")
        for route, other in [("r1", "r2"), ("r2", "r1")]:
            for _ in range(3):
                assert self._sticky_route(env, url + query.format(other=other),
                                          f"ROUTEID=s.{route}") == route
