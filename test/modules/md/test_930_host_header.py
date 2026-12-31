# test mod_md with requests that carry no Host header

from pyhttpd.backport import skip_not_backported

from .md_conf import MDConf


class TestNoHost:

    @skip_not_backported("gh-974", "mod_md requests without a Host",
                         backported_in="2.4.71")
    def test_md_930_001(self, env, request):
        domain = env.get_request_domain(request)
        conf = MDConf(env, local_ca=False, std_vhosts=False)
        conf.add("MDRenewMode manual")
        conf.add_md([domain])
        # an MD without a matching VirtualHost warns at startup
        conf.add_vhost(domain, port=env.http_port)
        conf.install()
        assert env.apache_restart() == 0, f'{env.apachectl_stderr}'

        resp = env.raw_request("GET /.well-known/acme-challenge/123 HTTP/1.0\r\n\r\n")
        assert resp.startswith(b'HTTP/1.1 404'), f'{resp!r}'
        resp = env.raw_request("GET /.httpd/certificate-status HTTP/1.0\r\n\r\n")
        assert resp.startswith(b'HTTP/1.1 404'), f'{resp!r}'
        # control: with a Host the same resource is served
        r = env.get_meta(domain, "/.httpd/certificate-status", use_https=False)
        assert r.response['status'] == 200
