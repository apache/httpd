/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* CONNECT method for Apache proxy */

#include "mod_proxy.h"
#include "apr_poll.h"
#include <errno.h>

#define CONN_BLKSZ AP_IOBUFSIZE

module AP_MODULE_DECLARE_DATA proxy_connect_module;

/*
 * This handles Netscape CONNECT method secure proxy requests.
 * A connection is opened to the specified host and data is
 * passed through between the WWW site and the browser.
 *
 * This code is based on the INTERNET-DRAFT document
 * "Tunneling SSL Through a WWW Proxy" currently at
 * http://www.mcom.com/newsref/std/tunneling_ssl.html.
 *
 * If proxyhost and proxyport are set, we send a CONNECT to
 * the specified proxy..
 *
 * FIXME: this doesn't log the number of bytes sent, but
 *        that may be okay, since the data is supposed to
 *        be transparent. In fact, this doesn't log at all
 *        yet. 8^)
 * FIXME: doesn't check any headers initially sent from the
 *        client.
 * FIXME: should allow authentication, but hopefully the
 *        generic proxy authentication is good enough.
 */

typedef struct {
    apr_array_header_t *allowed_connect_ports;
    int none; /* AllowCONNECT None: disallow CONNECT to all ports */
} connect_conf;

typedef struct {
    int first;
    int last;
} port_range;

static void *create_config(apr_pool_t *p, server_rec *s)
{
    connect_conf *c = apr_pcalloc(p, sizeof(connect_conf));
    c->allowed_connect_ports = apr_array_make(p, 10, sizeof(port_range));
    return c;
}

static void *merge_config(apr_pool_t *p, void *basev, void *overridesv)
{
    connect_conf *c = apr_pcalloc(p, sizeof(connect_conf));
    connect_conf *base = (connect_conf *) basev;
    connect_conf *overrides = (connect_conf *) overridesv;

    if (overrides->none) {
        /* "AllowCONNECT None" here disallows all ports regardless of base. */
        c->allowed_connect_ports =
            apr_array_copy(p, overrides->allowed_connect_ports);
        c->none = 1;
    }
    else if (apr_is_empty_array(overrides->allowed_connect_ports)) {
        /* Nothing set here: inherit the base. */
        c->allowed_connect_ports =
            apr_array_copy(p, base->allowed_connect_ports);
        c->none = base->none;
    }
    else if (base->none || apr_is_empty_array(base->allowed_connect_ports)) {
        /* Base was "None" or unset, so the ports set here stand alone; e.g.
         * "AllowCONNECT 443" in a vhost re-allows that port under a global
         * "AllowCONNECT None". */
        c->allowed_connect_ports =
            apr_array_copy(p, overrides->allowed_connect_ports);
    }
    else {
        /* Two port lists merge as a union, as they always have. */
        c->allowed_connect_ports = apr_array_append(p,
                                                base->allowed_connect_ports,
                                                overrides->allowed_connect_ports);
    }

    return c;
}


/* Parse an ASCII decimal port number strictly in [min_port, 65535].
 * Rejects signs, whitespace, overflow, and (when min_port > 0) multi-digit
 * values with leading zeros to avoid octal/decimal parser differentials.
 */
static int parse_port_strict(const char *str, int min_port, int *port_out)
{
    const char *q;
    char *endptr;
    long val;

    if (!str || !*str) {
        return 0;
    }
    if (min_port > 0 && str[0] == '0' && str[1] != '\0') {
        return 0;
    }
    for (q = str; *q; q++) {
        if (!apr_isdigit(*q)) {
            return 0;
        }
    }
    errno = 0;
    val = strtol(str, &endptr, 10);
    if (endptr == str || *endptr != '\0' || errno == ERANGE
        || val < min_port || val > 65535) {
        return 0;
    }
    *port_out = (int)val;
    return 1;
}

/* Validate a CONNECT target host (RFC 9110 section 9.3.6 authority-form):
 * non-empty, printable ASCII without whitespace, controls, obs-text, or
 * URI delimiters that could inject userinfo/path/query/fragment.
 */
static int is_valid_connect_host(const char *host)
{
    const unsigned char *q;

    if (!host || !*host) {
        return 0;
    }
    for (q = (const unsigned char *)host; *q; q++) {
        if (*q <= 0x20 || *q >= 0x7f
            || *q == '@' || *q == '/' || *q == '?' || *q == '#'
            || *q == '\\') {
            return 0;
        }
    }
    return 1;
}

/*
 * Set the ports CONNECT can use
 */
static const char *
    set_allowed_ports(cmd_parms *parms, void *dummy, const char *arg)
{
    server_rec *s = parms->server;
    int first, last;
    connect_conf *conf =
        ap_get_module_config(s->module_config, &proxy_connect_module);
    port_range *New;
    const char *dash;

    /* "None" disallows CONNECT to all ports, including the defaults, and
     * cannot be combined with a port list in the same context. */
    if (!ap_cstr_casecmp(arg, "None")) {
        if (!apr_is_empty_array(conf->allowed_connect_ports)) {
            return "AllowCONNECT: \"None\" cannot be combined with port numbers";
        }
        conf->none = 1;
        return NULL;
    }
    if (conf->none) {
        return "AllowCONNECT: \"None\" cannot be combined with port numbers";
    }

    if (!apr_isdigit(arg[0])) {
        return "AllowCONNECT: port numbers must be numeric or \"None\"";
    }

    /* Port 0 is accepted in ranges such as "AllowCONNECT 0-65535" for
     * compatibility; CONNECT requests to port 0 are still rejected at runtime.
     */
    dash = ap_strchr_c(arg, '-');
    if (dash) {
        char *first_str = apr_pstrmemdup(parms->temp_pool, arg, dash - arg);
        if (!parse_port_strict(first_str, 0, &first)
            || !parse_port_strict(dash + 1, 0, &last)) {
            return apr_psprintf(parms->temp_pool,
                                "AllowCONNECT: invalid port range '%s'", arg);
        }
    }
    else {
        if (!parse_port_strict(arg, 0, &first)) {
            return apr_psprintf(parms->temp_pool,
                                "AllowCONNECT: invalid port number '%s'", arg);
        }
        last = first;
    }

    if (last < first) {
        return apr_psprintf(parms->temp_pool,
                            "AllowCONNECT: invalid port range '%s' "
                            "(end port less than start port)", arg);
    }

    New = apr_array_push(conf->allowed_connect_ports);
    New->first = first;
    New->last  = last;
    return NULL;
}


static int allowed_port(connect_conf *conf, int port)
{
    int i;
    port_range *list = (port_range *) conf->allowed_connect_ports->elts;

    if (conf->none) {
        return 0;
    }

    if (apr_is_empty_array(conf->allowed_connect_ports)) {
        return port == APR_URI_HTTPS_DEFAULT_PORT
               || port == APR_URI_SNEWS_DEFAULT_PORT;
    }

    for (i = 0; i < conf->allowed_connect_ports->nelts; i++) {
        if (port >= list[i].first && port <= list[i].last)
            return 1;
    }
    return 0;
}

/* canonicalise CONNECT URLs. */
static int proxy_connect_canon(request_rec *r, char *url)
{

    if (r->method_number != M_CONNECT) {
    return DECLINED;
    }
    ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r, "canonicalising URL %s", url);

    return OK;
}

/* CONNECT handler */
static int proxy_connect_handler(request_rec *r, proxy_worker *worker,
                                 proxy_server_conf *conf,
                                 char *url, const char *proxyname,
                                 apr_port_t proxyport)
{
    connect_conf *c_conf =
        ap_get_module_config(r->server->module_config, &proxy_connect_module);

    apr_pool_t *p = r->pool;
    apr_socket_t *sock;
    conn_rec *c = r->connection;
    conn_rec *backconn;

    apr_status_t rv;
    apr_size_t nbytes;
    char buffer[HUGE_STRING_LEN];

    apr_bucket_brigade *bb;
    proxy_tunnel_rec *tunnel;
    int failed, rc;

    apr_uri_t uri;
    const char *connectname;
    apr_port_t connectport = 0;
    int target_port = 0;
    apr_sockaddr_t *nexthop;

    apr_interval_time_t current_timeout;

    /* is this for us? */
    if (r->method_number != M_CONNECT) {
        ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r, "declining URL %s", url);
        return DECLINED;
    }
    if (r->assbackwards) {
        return ap_proxyerror(r, HTTP_BAD_REQUEST,
                             "CONNECT is not allowed on HTTP/0.9 requests");
    }
    ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r, "serving URL %s", url);


    /*
     * Step One: Determine Who To Connect To
     *
     * Break up the URL to determine the host to connect to
     */

    /* we break the URL into host, port, uri and validate authority-form
     * strictly so apr_uri_parse_hostinfo() port wraparound/signed values or
     * malformed host characters cannot bypass AllowCONNECT or inject into
     * chained CONNECT requests.
     */
    if (APR_SUCCESS != apr_uri_parse_hostinfo(p, url, &uri)
        || !is_valid_connect_host(uri.hostname)
        || !parse_port_strict(uri.port_str, 1, &target_port)) {
        return ap_proxyerror(r, HTTP_BAD_REQUEST,
                             apr_pstrcat(p, "URI cannot be parsed: ", url,
                                         NULL));
    }
    uri.port = (apr_port_t)target_port;

    /* Check if it is an allowed port and hostname ProxyBlock before doing
     * any DNS resolution so disallowed CONNECT targets cannot trigger
     * outbound DNS lookups.
     */
    if (!allowed_port(c_conf, target_port)) {
        return ap_proxyerror(r, HTTP_FORBIDDEN,
                             "Connect to remote machine blocked");
    }
    if (ap_proxy_checkproxyblock(r, conf, uri.hostname, NULL) != OK) {
        return ap_proxyerror(r, HTTP_FORBIDDEN,
                             "Connect to remote machine blocked");
    }

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01019)
                  "connecting %s to %s:%d", url, uri.hostname, uri.port);

    /* Determine host/port of next hop; from request URI or of a proxy. */
    connectname = proxyname ? proxyname : uri.hostname;
    connectport = proxyname ? proxyport : uri.port;

    /* Do a DNS lookup for the next hop */
    rv = apr_sockaddr_info_get(&nexthop, connectname, APR_UNSPEC, 
                               connectport, 0, p);
    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO(02327)
                      "failed to resolve hostname '%s'", connectname);
        return ap_proxyerror(r, HTTP_BAD_GATEWAY,
                             apr_pstrcat(p, "DNS lookup failure for: ",
                                         connectname, NULL));
    }

    /* Check ProxyBlock directive on the resolved IP address(es). */
    if (!proxyname
        && ap_proxy_checkproxyblock(r, conf, uri.hostname, nexthop) != OK) {
        return ap_proxyerror(r, HTTP_FORBIDDEN,
                             "Connect to remote machine blocked");
    }

    ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r,
                  "connecting to remote proxy %s on port %d",
                  connectname, connectport);

    /*
     * Step Two: Make the Connection
     *
     * We have determined who to connect to. Now make the connection.
     */

    /*
     * At this point we have a list of one or more IP addresses of
     * the machine to connect to. If configured, reorder this
     * list so that the "best candidate" is first try. "best
     * candidate" could mean the least loaded server, the fastest
     * responding server, whatever.
     *
     * For now we do nothing, ie we get DNS round robin.
     * XXX FIXME
     */
    failed = ap_proxy_connect_to_backend(&sock, "CONNECT", nexthop,
                                         connectname, conf, r);

    /* handle a permanent error from the above loop */
    if (failed) {
        if (proxyname) {
            return DECLINED;
        }
        else {
            return HTTP_SERVICE_UNAVAILABLE;
        }
    }

    /*
     * Step Three: Send the Request
     *
     * Send the HTTP/1.1 CONNECT request to the remote server
     */

    backconn = ap_create_connection(c->pool, r->server, sock, 0, NULL,
                                    c->bucket_alloc, 1);
    if (!backconn) {
        /* peer reset */
        ap_log_rerror(APLOG_MARK, APLOG_INFO, 0, r, APLOGNO(01021)
                      "an error occurred creating a new connection "
                      "to %pI (%s)", nexthop, connectname);
        apr_socket_close(sock);
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    ap_proxy_ssl_engine(backconn, r->per_dir_config, 0);

    /*
     * save the timeout of the socket because core_pre_connection
     * will set it to base_server->timeout
     * (core TimeOut directive).
     */
    apr_socket_timeout_get(sock, &current_timeout);
    rc = ap_run_pre_connection(backconn, sock);
    if (rc != OK && rc != DONE) {
        backconn->aborted = 1;
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01022)
                      "pre_connection setup failed (%d)", rc);
        apr_socket_close(sock);
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    apr_socket_timeout_set(sock, current_timeout);

    ap_log_rerror(APLOG_MARK, APLOG_TRACE3, 0, r,
                  "connection complete to %pI (%s)",
                  nexthop, connectname);
    apr_table_setn(r->notes, "proxy-source-port", apr_psprintf(r->pool, "%hu",
                   backconn->local_addr->port));

    bb = apr_brigade_create(p, c->bucket_alloc);

    /* If we are connecting through a remote proxy, we need to pass
     * the CONNECT request on to it using the validated authority-form target.
     */
    if (proxyname) {
        const char *target = ap_strchr_c(uri.hostname, ':')
            ? apr_psprintf(p, "[%s]:%d", uri.hostname, target_port)
            : apr_psprintf(p, "%s:%d", uri.hostname, target_port);

        ap_log_rerror(APLOG_MARK, APLOG_TRACE2, 0, r,
                      "sending the CONNECT request to the remote proxy");
        rv = ap_fprintf(backconn->output_filters, bb,
                        "CONNECT %s HTTP/1.0" CRLF, target);
        if (rv == APR_SUCCESS) {
            rv = ap_fprintf(backconn->output_filters, bb,
                            "Proxy-agent: %s" CRLF CRLF,
                            ap_get_server_banner());
        }
        if (rv == APR_SUCCESS) {
            rv = ap_fflush(backconn->output_filters, bb);
        }
        if (rv != APR_SUCCESS) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO(10778)
                          "failed to send CONNECT request to remote proxy "
                          "%pI (%s)", nexthop, connectname);
            apr_brigade_cleanup(bb);
            backconn->aborted = 1;
            apr_socket_close(sock);
            return HTTP_BAD_GATEWAY;
        }
    }
    else {
        ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r, "Returning 200 OK");
        nbytes = apr_snprintf(buffer, sizeof(buffer),
                              "HTTP/1.0 200 Connection Established" CRLF);
        ap_xlate_proto_to_ascii(buffer, nbytes);
        rv = ap_fwrite(c->output_filters, bb, buffer, nbytes);
        if (rv == APR_SUCCESS) {
            nbytes = apr_snprintf(buffer, sizeof(buffer),
                                  "Proxy-agent: %s" CRLF CRLF,
                                  ap_get_server_banner());
            ap_xlate_proto_to_ascii(buffer, nbytes);
            rv = ap_fwrite(c->output_filters, bb, buffer, nbytes);
        }
        if (rv == APR_SUCCESS) {
            rv = ap_fflush(c->output_filters, bb);
        }
        if (rv != APR_SUCCESS) {
            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, rv, r, APLOGNO(10779)
                          "failed to send 200 Connection Established to client");
            apr_brigade_cleanup(bb);
            backconn->aborted = 1;
            apr_socket_close(sock);
            c->keepalive = AP_CONN_CLOSE;
            return DONE;
        }
#if 0
        /* This is safer code, but it doesn't work yet.  I'm leaving it
         * here so that I can fix it later.
         */
        r->status = HTTP_OK;
        r->header_only = 1;
        apr_table_set(r->headers_out, "Proxy-agent: %s", ap_get_server_banner());
        ap_rflush(r);
#endif
    }
    apr_brigade_cleanup(bb);

    /*
     * Step Four: Handle Data Transfer
     *
     * Handle two way transfer of data over the socket (this is a tunnel).
     */

    /* r->sent_bodyct = 1; */

    rv = ap_proxy_tunnel_create(&tunnel, r, backconn, "CONNECT");
    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO(10208)
                      "can't create tunnel for %pI (%s)",
                      nexthop, connectname);
        backconn->aborted = 1;
        apr_socket_close(sock);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    rc = ap_proxy_tunnel_run(tunnel);
    if (ap_is_HTTP_ERROR(rc)) {
        if (rc == HTTP_GATEWAY_TIME_OUT) {
            /* ap_proxy_tunnel_run() didn't log this */
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10224)
                          "tunnel timed out");
        }
        /* Don't send an error page if we sent data already */
        if (proxyname && !tunnel->replied) {
            backconn->aborted = 1;
            apr_socket_close(sock);
            return rc;
        }
    }

    /*
     * Step Five: Clean Up
     *
     * Close the socket and clean up
     */

    if (backconn->aborted)
        apr_socket_close(sock);
    else
        ap_lingering_close(backconn);

    return OK;
}

static void ap_proxy_connect_register_hook(apr_pool_t *p)
{
    proxy_hook_scheme_handler(proxy_connect_handler, NULL, NULL, APR_HOOK_MIDDLE);
    proxy_hook_canon_handler(proxy_connect_canon, NULL, NULL, APR_HOOK_MIDDLE);
}

static const command_rec cmds[] =
{
    AP_INIT_ITERATE("AllowCONNECT", set_allowed_ports, NULL, RSRC_CONF,
     "A list of ports or port ranges which CONNECT may connect to, or "
     "\"None\" to disallow all"),
    {NULL}
};

AP_DECLARE_MODULE(proxy_connect) = {
    STANDARD20_MODULE_STUFF,
    NULL,       /* create per-directory config structure */
    NULL,       /* merge per-directory config structures */
    create_config,       /* create per-server config structure */
    merge_config,       /* merge per-server config structures */
    cmds,       /* command apr_table_t */
    ap_proxy_connect_register_hook  /* register hooks */
};
