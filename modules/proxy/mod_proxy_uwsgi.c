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

/*
        
*** mod_proxy_uwsgi ***

Copyright 2009-2017 Unbit S.a.s. <info@unbit.it>
     
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

*/

#define APR_WANT_MEMFUNC
#define APR_WANT_STRFUNC
#include "apr_strings.h"
#include "apr_hooks.h"
#include "apr_optional_hooks.h"
#include "apr_buckets.h"

#include "httpd.h"
#include "http_config.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"
#include "util_script.h"

#include "mod_proxy.h"
#include "proxy_util.h"


#define UWSGI_SCHEME "uwsgi"

APLOG_USE_MODULE(proxy_uwsgi);
#define UWSGI_DEFAULT_PORT 3031
#ifndef UWSGI_MAX_RESPONSE_HEADERS
#define UWSGI_MAX_RESPONSE_HEADERS 1024
#endif
#ifndef UWSGI_MAX_RESPONSE_HEADER_BYTES
#define UWSGI_MAX_RESPONSE_HEADER_BYTES (256 * 1024)
#endif

module AP_MODULE_DECLARE_DATA proxy_uwsgi_module;


static int uwsgi_canon(request_rec *r, char *url)
{
    char *host, sport[sizeof(":65535")];
    const char *err, *path;
    apr_port_t port = UWSGI_DEFAULT_PORT;

    if (ap_cstr_casecmpn(url, UWSGI_SCHEME "://", sizeof(UWSGI_SCHEME) + 2)) {
        return DECLINED;
    }
    url += sizeof(UWSGI_SCHEME);        /* Keep slashes */

    err = ap_proxy_canon_netloc(r->pool, &url, NULL, NULL, &host, &port);
    if (err) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10097)
                      "error parsing URL %s: %s", url, err);
        return HTTP_BAD_REQUEST;
    }

    if (port != UWSGI_DEFAULT_PORT)
        apr_snprintf(sport, sizeof(sport), ":%u", port);
    else
        sport[0] = '\0';

    if (ap_strchr(host, ':')) { /* if literal IPv6 address */
        host = apr_pstrcat(r->pool, "[", host, "]", NULL);
    }

    if (apr_table_get(r->notes, "proxy-nocanon")
        || apr_table_get(r->notes, "proxy-noencode")) {
        path = url;   /* this is the raw/encoded path */
    }
    else {
        core_dir_config *d = ap_get_core_module_config(r->per_dir_config);
        int flags = d->allow_encoded_slashes && !d->decode_encoded_slashes ? PROXY_CANONENC_NOENCODEDSLASHENCODING : 0;

        path = ap_proxy_canonenc_ex(r->pool, url, strlen(url), enc_path, flags,
                                    r->proxyreq);
        if (!path) {
            return HTTP_BAD_REQUEST;
        }
    }
    /*
     * If we have a raw control character or a ' ' in nocanon path,
     * correct encoding was missed.
     */
    if (path == url && *ap_scan_vchar_obstext(path)) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10417)
                      "To be forwarded path contains control "
                      "characters or spaces");
        return HTTP_FORBIDDEN;
    }

    r->filename =
        apr_pstrcat(r->pool, "proxy:" UWSGI_SCHEME "://", host, sport, "/",
                    path, NULL);

    return OK;
}


static int uwsgi_send(proxy_conn_rec * conn, const char *buf,
                      apr_size_t length, request_rec *r)
{
    apr_status_t rv;
    apr_size_t written;

    while (length > 0) {
        written = length;
        if ((rv = apr_socket_send(conn->sock, buf, &written)) != APR_SUCCESS
            || written == 0) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR,
                          rv == APR_SUCCESS ? APR_EOF : rv, r, APLOGNO(10098)
                          "sending data to %s:%u failed",
                          conn->hostname, conn->port);
            return HTTP_SERVICE_UNAVAILABLE;
        }

        /* count for stats */
        conn->worker->s->transferred += written;
        buf += written;
        length -= written;
    }

    return OK;
}


/*
 * Send uwsgi header block
 */
static int uwsgi_send_headers(request_rec *r, proxy_conn_rec * conn)
{
    char *buf, *ptr;

    const apr_array_header_t *env_table;
    const apr_table_entry_t *env;

    int j;

    apr_size_t headerlen;
    apr_size_t pktsize, keylen, vallen;
    const char *script_name;
    const char *path_info;
    const char *auth;

    ap_add_common_vars(r);
    ap_add_cgi_vars(r);

    /*
       this is not a security problem (in Linux) as uWSGI destroy the env memory area readable in /proc
       and generally if you host untrusted apps in your server and allows them to read others uid /proc/<pid>
       files you have higher problems...
     */
    auth = apr_table_get(r->headers_in, "Authorization");
    if (auth) {
        apr_table_setn(r->subprocess_env, "HTTP_AUTHORIZATION", auth);
    }

    script_name = apr_table_get(r->subprocess_env, "SCRIPT_NAME");
    path_info = apr_table_get(r->subprocess_env, "PATH_INFO");

    if (script_name && path_info) {
        if (strcmp(path_info, "/")) {
            apr_size_t script_len = strlen(script_name);
            apr_size_t path_len = strlen(path_info);

            if (script_len >= path_len
                && !strcmp(script_name + script_len - path_len, path_info)) {
                apr_table_setn(r->subprocess_env, "SCRIPT_NAME",
                               apr_pstrndup(r->pool, script_name,
                                            script_len - path_len));
            }
        }
        else {
            if (!strcmp(script_name, "/")) {
                apr_table_setn(r->subprocess_env, "SCRIPT_NAME", "");
            }
        }
    }

    env_table = apr_table_elts(r->subprocess_env);
    env = (apr_table_entry_t *) env_table->elts;

    pktsize = 0;
    for (j = 0; j < env_table->nelts; ++j) {
        if (!env[j].key) {
            continue;
        }
        keylen = strlen(env[j].key);
        vallen = env[j].val ? strlen(env[j].val) : 0;
        if (keylen > APR_UINT16_MAX - 4
            || vallen > APR_UINT16_MAX - 4 - keylen
            || keylen + vallen + 4 > APR_UINT16_MAX - pktsize) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10259)
                          "can't send headers to %s:%u: packet size too "
                          "large (> %u)",
                          conn->hostname, conn->port,
                          (unsigned int)APR_UINT16_MAX);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        pktsize += 2 + keylen + 2 + vallen;
    }

    headerlen = 4 + pktsize;
    ptr = buf = apr_palloc(r->pool, headerlen);

    ptr += 4;

    for (j = 0; j < env_table->nelts; ++j) {
        if (!env[j].key) {
            continue;
        }
        keylen = strlen(env[j].key);
        *ptr++ = (apr_byte_t) (keylen & 0xff);
        *ptr++ = (apr_byte_t) ((keylen >> 8) & 0xff);
        memcpy(ptr, env[j].key, keylen);
        ptr += keylen;

        vallen = env[j].val ? strlen(env[j].val) : 0;
        *ptr++ = (apr_byte_t) (vallen & 0xff);
        *ptr++ = (apr_byte_t) ((vallen >> 8) & 0xff);
        if (env[j].val) {
            memcpy(ptr, env[j].val, vallen);
        }
        ptr += vallen;
    }

    buf[0] = 0;
    buf[1] = (apr_byte_t) (pktsize & 0xff);
    buf[2] = (apr_byte_t) ((pktsize >> 8) & 0xff);
    buf[3] = 0;

    return uwsgi_send(conn, buf, headerlen, r);
}


static int uwsgi_send_body(request_rec *r, proxy_conn_rec * conn)
{
    if (ap_should_client_block(r)) {
        char *buf = apr_palloc(r->pool, AP_IOBUFSIZE);
        int status;
        long readlen;

        readlen = ap_get_client_block(r, buf, AP_IOBUFSIZE);
        while (readlen > 0) {
            status = uwsgi_send(conn, buf, (apr_size_t)readlen, r);
            if (status != OK) {
                return HTTP_SERVICE_UNAVAILABLE;
            }
            readlen = ap_get_client_block(r, buf, AP_IOBUFSIZE);
        }
        if (readlen == -1) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10099)
                          "receiving request body failed");
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    return OK;
}

static request_rec *make_fake_req(conn_rec *c, request_rec *r)
{
    apr_pool_t *pool;
    request_rec *rp;

    apr_pool_create(&pool, c->pool);
    apr_pool_tag(pool, "proxy_uwsgi_rp");

    rp = apr_pcalloc(pool, sizeof(*r));

    rp->pool = pool;
    rp->status = HTTP_OK;

    rp->headers_in = apr_table_make(pool, 50);
    rp->subprocess_env = apr_table_make(pool, 50);
    rp->headers_out = apr_table_make(pool, 12);
    rp->err_headers_out = apr_table_make(pool, 5);
    rp->notes = apr_table_make(pool, 5);

    rp->server = r->server;
    rp->log = r->log;
    rp->proxyreq = r->proxyreq;
    rp->request_time = r->request_time;
    rp->connection = c;
    rp->output_filters = c->output_filters;
    rp->input_filters = c->input_filters;
    rp->proto_output_filters = c->output_filters;
    rp->proto_input_filters = c->input_filters;
    rp->useragent_ip = c->client_ip;
    rp->useragent_addr = c->client_addr;

    rp->request_config = ap_create_request_config(pool);
    proxy_run_create_req(r, rp);

    return rp;
}

static int uwsgi_response(request_rec *r, proxy_conn_rec * backend,
                          proxy_server_conf * conf)
{

    char buffer[HUGE_STRING_LEN];
    const char *buf;
    const char *err = NULL;
    char *value;
    char keepchar = '\0';
    int len;
    int status_code = 0;
    unsigned int header_count = 0;
    apr_size_t header_bytes = 0;
    int backend_broke = 0;
    int status_start;
    int status_end;
    int finish = 0;
    int rc;
    conn_rec *c = r->connection;
    apr_off_t readbytes;
    apr_status_t rv;
    apr_bucket *e;
    apr_read_type_e mode = APR_NONBLOCK_READ;
    apr_bucket_brigade *pass_bb;
    apr_bucket_brigade *bb;
    proxy_dir_conf *dconf;

    request_rec *rp = make_fake_req(backend->connection, r);
    rp->proxyreq = PROXYREQ_RESPONSE;

    bb = apr_brigade_create(r->pool, c->bucket_alloc);
    pass_bb = apr_brigade_create(r->pool, c->bucket_alloc);

    len = ap_getline(buffer, sizeof(buffer), rp, 0);
    if (len <= 0) {
        /* invalid or empty */
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO()
                      "error reading status line from uwsgi backend %s:%u",
                      backend->hostname, backend->port);
        return HTTP_BAD_GATEWAY;
    }
    backend->worker->s->read += len;
    status_start = 0;
    status_end = 0;
    if ((apr_size_t)len >= sizeof(buffer)) {
        /* too long */
        err = "line too long";
    }
    else if (apr_date_checkmask(buffer, "HTTP/#.# ###*")) {
        status_start = 9;
    }
    else if (apr_date_checkmask(buffer, "HTTP/# ###*")) {
        status_start = 7;
    }
    else {
        /* not HTTP */
        err = "missing HTTP prefix";
    }

    if (!err) {
        status_end = status_start + 3;
        keepchar = buffer[status_end];
        if (keepchar != ' ' && keepchar != '\0') {
            err = "invalid status code delimiter";
        }
        else if (keepchar == ' '
                 && *ap_scan_http_field_content(&buffer[status_end + 1])) {
            err = "invalid reason phrase";
        }
        else {
            buffer[status_end] = '\0';
            status_code = atoi(&buffer[status_start]);
            if (!ap_is_HTTP_VALID_RESPONSE(status_code)
                || ap_is_HTTP_INFO(status_code)) {
                err = "invalid status code";
            }
        }
    }
    if (err) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO()
                      "malformed status line from uwsgi backend %s:%u: %s",
                      backend->hostname, backend->port, err);
        return HTTP_BAD_GATEWAY;
    }

    r->status = status_code;
    if (keepchar != '\0') {
        buffer[status_end] = keepchar;
    }
    else {
        /* 2616 requires the space in Status-Line; the origin
         * server may have sent one but ap_rgetline will
         * have stripped it. */
        buffer[status_end] = ' ';
        buffer[status_end + 1] = '\0';
    }
    r->status_line = apr_pstrdup(r->pool, &buffer[status_start]);

    /* parse headers */
    while ((len = ap_getline(buffer, sizeof(buffer), rp, AP_GETLINE_FOLD)) > 0) {
        char *end;

        backend->worker->s->read += len;
        if ((apr_size_t)len >= sizeof(buffer)) {
            /* too long */
            err = "header line too long";
            len = -1;
            break;
        }
        if (++header_count > UWSGI_MAX_RESPONSE_HEADERS) {
            err = "too many response headers";
            len = -1;
            break;
        }
        if ((apr_size_t)len > UWSGI_MAX_RESPONSE_HEADER_BYTES - header_bytes) {
            err = "response header block too large";
            len = -1;
            break;
        }
        header_bytes += (apr_size_t)len;

        value = strchr(buffer, ':');
        if (!value || value == buffer) {
            /* invalid header or empty header name */
            err = "missing colon or empty header name";
            len = -1;
            break;
        }
        *value++ = '\0';
        if (*ap_scan_http_token(buffer)) {
            /* invalid name */
            err = "invalid header name";
            len = -1;
            break;
        }
        while (*value == ' ' || *value == '\t') {
            ++value;
        }
        end = value + strlen(value);
        while (end > value && (end[-1] == ' ' || end[-1] == '\t')) {
            --end;
        }
        *end = '\0';
        if (*ap_scan_http_field_content(value)) {
            /* invalid value */
            err = "invalid header value";
            len = -1;
            break;
        }
        apr_table_add(r->headers_out, buffer, value);
    }
    if (len < 0) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO()
                      "invalid response headers from uwsgi backend %s:%u: %s",
                      backend->hostname, backend->port,
                      err ? err : "read error");
        /* Reset status and headers, but not headers_out to NULL because
         * things below the chain expect this to be non NULL e.g. the
         * ap_content_length_filter.
         */
        r->status = HTTP_OK;
        r->status_line = NULL;
        r->headers_out = apr_table_make(r->pool, 1);
        return HTTP_BAD_GATEWAY;
    }
    
    if ((buf = apr_table_get(r->headers_out, "Content-Type"))) {
        ap_set_content_type(r, apr_pstrdup(r->pool, buf));
    }

    /* honor ProxyErrorOverride and ErrorDocument */
    dconf = ap_get_module_config(r->per_dir_config, &proxy_module);
    if (ap_proxy_should_override(dconf, r->status)) {
        int status = r->status;

        if (status == HTTP_UNAUTHORIZED) {
            /* The headers_out are not sent with the error response, keep
             * the challenges in the err_headers_out which are.
             */
            ap_proxy_keep_challenges(r);
        }
        r->status = HTTP_OK;
        r->status_line = NULL;
        apr_table_setn(r->notes, "proxy-error-override", "1");
        return status;
    }

    /* uwsgi responses have their own body framing mechanism (the end of
     * the connection), which the provided Content-Length (if any) may not
     * match: enforce it, or remove it, as configured, for a response that
     * sends the backend's body (not overridden above). This is done before
     * removing a Transfer-Encoding below, which overrides it. An invalid or
     * repeated one fails the response (logged already), and the connection
     * is always closed.
     */
    rc = ap_cgilike_setup_content_length(r);
    if (rc != OK) {
        return rc;
    }

    /* Per PEP 3333, WSGI applications must not generate hop-by-hop
    * headers. Remove any such headers received from the backend.
    */
    {
        static const char *hop_by_hop[] = {
            "Connection",
            "Keep-Alive",
            "Proxy-Authenticate",
            "Proxy-Authorization",
            "TE",
            "Trailer",
            "Transfer-Encoding",
            "Upgrade",
            NULL
        };
        int i;

        for (i = 0; hop_by_hop[i]; i++) {
            if (apr_table_get(r->headers_out, hop_by_hop[i])) {
                ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                            "uwsgi: removing hop-by-hop header '%s'",
                            hop_by_hop[i]);
                apr_table_unset(r->headers_out, hop_by_hop[i]);
                backend->close = 1;
            }
        }
    }

    while (!finish) {
        apr_brigade_cleanup(bb);
        rv = ap_get_brigade(rp->input_filters, bb,
                            AP_MODE_READBYTES, mode, conf->io_buffer_size);
        if (mode == APR_NONBLOCK_READ
            && (APR_STATUS_IS_EAGAIN(rv)
                || (rv == APR_SUCCESS && APR_BRIGADE_EMPTY(bb)))) {
            e = apr_bucket_flush_create(c->bucket_alloc);
            APR_BRIGADE_INSERT_TAIL(bb, e);
            if (ap_pass_brigade(r->output_filters, bb) != APR_SUCCESS
                || c->aborted) {
                backend_broke = 1;
                break;
            }
            mode = APR_BLOCK_READ;
            continue;
        }
        if (rv == APR_EOF) {
            break;
        }
        if (rv != APR_SUCCESS || APR_BRIGADE_EMPTY(bb)) {
            int status = HTTP_BAD_GATEWAY;
            if (rv == APR_SUCCESS) {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10294)
                              "Unexpected empty data reading uwscgi response");
                status = HTTP_INTERNAL_SERVER_ERROR;
            }
            else {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO()
                              "error reading response body from uwsgi backend %s:%u",
                              backend->hostname, backend->port);
            }
            apr_brigade_cleanup(bb);
            ap_proxy_fill_error_brigade(r, status, bb, -1);
            ap_pass_brigade(r->output_filters, bb);
            backend_broke = 1;
            break;
        }

        /* found the last brigade? */
        if (APR_BUCKET_IS_EOS(APR_BRIGADE_LAST(bb)))
            finish = 1;

        mode = APR_NONBLOCK_READ;
        if (apr_brigade_length(bb, 0, &readbytes) == APR_SUCCESS
            && readbytes > 0) {
            backend->worker->s->read += readbytes;
        }

        rv = ap_proxy_buckets_lifetime_transform(r, bb, pass_bb);
        if (rv != APR_SUCCESS) {
            /* Half way through a response, our only option is
             * to notice the output filters and then disconnect the
             * client and backend.
             */
            if (!APR_BRIGADE_EMPTY(pass_bb)) {
                /* Pass what we have still */
                ap_pass_brigade(r->output_filters, pass_bb);
                apr_brigade_cleanup(pass_bb);
            }
            ap_proxy_fill_error_brigade(r, HTTP_INTERNAL_SERVER_ERROR,
                                        pass_bb, -1);
            ap_pass_brigade(r->output_filters, pass_bb);
            apr_brigade_cleanup(pass_bb);

            backend_broke = 1;
            break;
        }
        if (ap_pass_brigade(r->output_filters, pass_bb) != APR_SUCCESS
            || c->aborted) {
            backend_broke = 1;
            finish = 1;
        }
        apr_brigade_cleanup(pass_bb);
    }

    apr_brigade_cleanup(bb);

    if (c->aborted || backend_broke) {
        return DONE;
    }

    return OK;
}

static int uwsgi_handler(request_rec *r, proxy_worker * worker,
                         proxy_server_conf * conf, char *url,
                         const char *proxyname, apr_port_t proxyport)
{
    int status;
    proxy_conn_rec *backend = NULL;
    apr_pool_t *p = r->pool;
    char server_portstr[32];
    char *u_path_info;
    apr_uri_t *uri;

    if (ap_cstr_casecmpn(url, UWSGI_SCHEME "://", sizeof(UWSGI_SCHEME) + 2)) {
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, "declining URL %s", url);
        return DECLINED;
    }

    uri = apr_palloc(r->pool, sizeof(*uri));

    /* ADD PATH_INFO (unescaped) */
    u_path_info = ap_strchr(url + sizeof(UWSGI_SCHEME) + 2, '/');
    if (!u_path_info) {
        u_path_info = apr_pstrdup(r->pool, "/");
    }
    else {
        u_path_info = apr_pstrdup(r->pool, u_path_info);
        if (ap_unescape_url(u_path_info) != OK) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10100)
                          "unable to decode uwsgi uri: %s", url);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        /* Remove duplicate slashes at the beginning of PATH_INFO */
        while (u_path_info[1] == '/') {
            u_path_info++;
        }
    }
    apr_table_setn(r->subprocess_env, "PATH_INFO", u_path_info);

    /* Create space for state information */
    status = ap_proxy_acquire_connection(UWSGI_SCHEME, &backend, worker,
                                         r->server);
    if (status != OK) {
        goto cleanup;
    }
    backend->is_ssl = 0;

    /* Step One: Determine Who To Connect To */
    status = ap_proxy_determine_connection(p, r, conf, worker, backend,
                                           uri, &url, proxyname, proxyport,
                                           server_portstr,
                                           sizeof(server_portstr));
    if (status != OK) {
        goto cleanup;
    }


    /* Step Two: Make the Connection */
    if (ap_proxy_connect_backend(UWSGI_SCHEME, backend, worker, r->server)) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10101)
                      "failed to make connection to backend: %s:%u",
                      backend->hostname, backend->port);
        status = HTTP_SERVICE_UNAVAILABLE;
        goto cleanup;
    }

    /* Step Three: Create conn_rec */
    if ((status = ap_proxy_connection_create(UWSGI_SCHEME, backend,
                                             r->connection,
                                             r->server)) != OK)
        goto cleanup;

    /* Step Four: Process the Request */
    if (((status = ap_setup_client_block(r, REQUEST_CHUNKED_ERROR)) != OK)
        || ((status = uwsgi_send_headers(r, backend)) != OK)
        || ((status = uwsgi_send_body(r, backend)) != OK)
        || ((status = uwsgi_response(r, backend, conf)) != OK)) {
        goto cleanup;
    }

  cleanup:
    if (backend) {
        backend->close = 1;     /* always close the socket */
        ap_proxy_release_connection(UWSGI_SCHEME, backend, r->server);
    }
    return status;
}


static void register_hooks(apr_pool_t * p)
{
    proxy_hook_scheme_handler(uwsgi_handler, NULL, NULL, APR_HOOK_FIRST);
    proxy_hook_canon_handler(uwsgi_canon, NULL, NULL, APR_HOOK_FIRST);
}


module AP_MODULE_DECLARE_DATA proxy_uwsgi_module = {
    STANDARD20_MODULE_STUFF,
    NULL,                       /* create per-directory config structure */
    NULL,                       /* merge per-directory config structures */
    NULL,                       /* create per-server config structure */
    NULL,                       /* merge per-server config structures */
    NULL,                       /* command table */
    register_hooks              /* register hooks */
};
