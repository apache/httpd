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

#include <httpd.h>

#include <http_config.h>
#include <http_connection.h>
#include <http_log.h>
#include <http_protocol.h>
#include <http_request.h>
#include <http_vhost.h>
#include <mpm_common.h>

#include <apr_atomic.h>
#include <apr_pools.h>
#include <apr_strings.h>
#include <apr_thread_pool.h>

#include <stdlib.h>

#include <nghttp3/nghttp3.h>

#include "h3.h"
#include "h3_check.h"
#include "h3_filter.h"
#include "h3_io.h"
#include "h3_os.h"
#include "h3_request.h"
#include "h3_session.h"
#include "mod_http3.h"
#include "quic/h3q.h"

static volatile apr_uint32_t h3_conn_id_seq = 0;

static module* h3_logio_module = NULL;

void h3_request_init(void)
{
    h3_logio_module = ap_find_linked_module("mod_logio.c");
}

/**
 * Per-connection byte counters, laid out to match mod_logio's private
 * config struct (modules/loggers/mod_logio.c:52) so that %I/%O log format
 * directives resolve correctly against synthesized H3 connections.
 */
typedef struct
{
    apr_off_t bytes_in;
    apr_off_t bytes_out;
    apr_off_t bytes_last_request;
} h3_logio_config_t;

/* The engine reports raw sockaddrs, so the conversion to APR belongs here.
 * A nonzero @p port replaces the port of the sockaddr. */
static int sockaddr_resolve(const struct sockaddr_storage* sa, socklen_t sa_len, apr_port_t port, apr_pool_t* pool, apr_sockaddr_t** addr, char** ip_str)
{
    char host[NI_MAXHOST] = {0};
    char serv[NI_MAXSERV] = {0};
    if (getnameinfo((const struct sockaddr*)sa, sa_len, host, sizeof(host), serv, sizeof(serv), NI_NUMERICHOST | NI_NUMERICSERV) != 0)
    {
        return 0;
    }
    char* end = NULL;
    unsigned long sa_port = strtoul(serv, &end, 10);
    if (serv[0] == '\0' || !end || end[0] != '\0' || sa_port > 65535)
    {
        return 0;
    }

    /* Fill locals first: apr_sockaddr_info_get NULLs its out-param on failure. */
    apr_sockaddr_t* resolved = NULL;
    char* ip = NULL;
    if (apr_sockaddr_info_get(&resolved, host, APR_UNSPEC, port ? port : (apr_port_t)sa_port, 0, pool) != APR_SUCCESS)
    {
        return 0;
    }
    if (apr_sockaddr_ip_get(&ip, resolved) != APR_SUCCESS)
    {
        return 0;
    }
    *addr = resolved;
    *ip_str = ip;
    return 1;
}

static int peer_addr_resolve(h3q_engine* engine, h3q_conn* qconn, apr_pool_t* pool, apr_sockaddr_t** addr, char** client_ip)
{
    struct sockaddr_storage peer = {0};
    socklen_t peer_len = 0;
    return h3q_engine_peer_addr(engine, qconn, &peer, &peer_len) && sockaddr_resolve(&peer, peer_len, 0, pool, addr, client_ip);
}

/* The address the client sent to, which selects an IP-based virtual host.
 * It keeps the port of the host's TCP listener: an H3Port of its own does
 * not make the request belong to another virtual host. */
static int local_addr_resolve(h3q_engine* engine, h3q_conn* qconn, apr_port_t port, apr_pool_t* pool, apr_sockaddr_t** addr, char** local_ip)
{
    struct sockaddr_storage local = {0};
    socklen_t local_len = 0;
    return h3q_engine_local_addr(engine, qconn, &local, &local_len) && sockaddr_resolve(&local, local_len, port, pool, addr, local_ip);
}

conn_rec* h3_synth_conn(h3_session* session)
{
    CHECK(session);
    server_rec* s = session->s;
    apr_pool_t* cpool = NULL;
    if (apr_pool_create(&cpool, session->pool) != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "h3_synth_conn: apr_pool_create failed");
        return NULL;
    }

    conn_rec* c = apr_pcalloc(cpool, sizeof(conn_rec));
    c->pool = cpool;
    c->base_server = s;
    c->master = c;
    c->conn_config = ap_create_conn_config(cpool);
    c->notes = apr_table_make(cpool, 5);
    c->id = (long)apr_atomic_inc32(&h3_conn_id_seq);
    c->local_ip = apr_pstrdup(cpool, "0.0.0.0");
    c->client_ip = apr_pstrdup(cpool, "0.0.0.0");
    c->remote_host = apr_pstrdup(cpool, "unknown");
    h3_server_conf* conf = ap_get_module_config(s->module_config, &http3_module);
    apr_port_t vhost_port = (conf && conf->host_port) ? conf->host_port : (conf ? conf->h3_port : 0);
    apr_sockaddr_info_get(&c->client_addr, c->client_ip, APR_INET, 0, 0, cpool);
    apr_sockaddr_info_get(&c->local_addr, c->local_ip, APR_INET, vhost_port, 0, cpool);
    if (child_h3_io && peer_addr_resolve(child_h3_io->qengine, session->qconn, cpool, &c->client_addr, &c->client_ip))
    {
        c->remote_host = NULL;
    }
    if (child_h3_io)
    {
        /* Else 0.0.0.0, which no IP-based virtual host matches. Like the
         * client address, it is the path the connection was accepted on and
         * is not updated if the connection migrates. */
        local_addr_resolve(child_h3_io->qengine, session->qconn, vhost_port, cpool, &c->local_addr, &c->local_ip);
    }
    c->bucket_alloc = apr_bucket_alloc_create(cpool);
    c->log = &s->log;
#if H3_DEVEL
    c->slaves = apr_array_make(cpool, 4, sizeof(void*));
    c->requests = apr_array_make(cpool, 4, sizeof(void*));
    c->async_filter = -1;
#endif
    c->clogging_input_filters = 1;
#if APR_HAS_THREADS
    c->current_thread = ap_thread_current();
#endif
    apr_table_setn(c->notes, "IS_mod_http3", "1");
    apr_table_setn(c->notes, "ssl-bypass", "1");
    ap_update_vhost_given_ip(c);

    if (h3_logio_module)
    {
        ap_set_module_config(c->conn_config, h3_logio_module, apr_pcalloc(cpool, sizeof(h3_logio_config_t)));
    }

    /* Stream connections reach the session through c->master; they use their
     * own slot for the EOR brigade. */
    ap_set_module_config(c->conn_config, &http3_module, session);
    session->c = c;
    return c;
}

static int is_connection_specific(const char* k)
{
    return !ap_cstr_casecmp(k, "Connection") || !ap_cstr_casecmp(k, "Keep-Alive") || !ap_cstr_casecmp(k, "Proxy-Connection") || !ap_cstr_casecmp(k, "Transfer-Encoding") || !ap_cstr_casecmp(k, "Upgrade") || !ap_cstr_casecmp(k, "TE");
}

static size_t build_response_nva(nghttp3_nv* nva, size_t nva_cap, request_rec* r, h3_conn_ctx_t* h3ctx, apr_pool_t* dst_pool)
{
    apr_table_t* hdrs = h3ctx->resp_headers ? h3ctx->resp_headers : r->headers_out;
    int status = h3ctx->resp_status ? h3ctx->resp_status : r->status;
    char* status_str = apr_psprintf(dst_pool, "%d", status);
    NV_SET(nva, 0, ":status", status_str);
    size_t nvlen = 1;

    if (hdrs != NULL)
    {
        const char* conn_hdr = apr_table_get(hdrs, "Connection");
        const apr_array_header_t* tarr = apr_table_elts(hdrs);
        const apr_table_entry_t* telts = (const apr_table_entry_t*)tarr->elts;
        for (int i = 0; i < tarr->nelts && nvlen < nva_cap; i++)
        {
            const char* k = telts[i].key;
            const char* v = telts[i].val;
            if (!k || !v || k[0] == ':')
            {
                continue;
            }
            if (is_connection_specific(k) || (conn_hdr && ap_find_token(dst_pool, conn_hdr, k)))
            {
                continue;
            }
            NV_SET(nva, nvlen, apr_pstrdup(dst_pool, k), apr_pstrdup(dst_pool, v));
            nvlen++;
        }
    }
    return nvlen;
}

static apr_status_t submit_response_nva(h3_stream* h3s, nghttp3_nv* nva, size_t nvlen)
{
    h3_session* session = h3s->session;
    apr_thread_mutex_lock(session->lock);
    if (h3s->response_submitted)
    {
        apr_thread_mutex_unlock(session->lock);
        return APR_SUCCESS;
    }
    if (h3s->response_cancelled || session->aborted || session->ngh3_dead || !session->ngh3)
    {
        apr_thread_mutex_unlock(session->lock);
        return APR_ECONNABORTED;
    }
    nghttp3_data_reader dr = {.read_data = h3_session_read_data};
    int rv = nghttp3_conn_submit_response(session->ngh3, h3s->stream_id, nva, nvlen, &dr);
    if (rv == 0)
    {
        h3s->response_submitted = 1;
    }
    else
    {
        h3_stream_response_abort_locked(h3s, NGHTTP3_H3_INTERNAL_ERROR);
    }
    apr_thread_mutex_unlock(session->lock);
    if (rv != 0)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, session->s, "nghttp3_conn_submit_response failed for stream %" APR_INT64_T_FMT ": %d", (apr_int64_t)h3s->stream_id, rv);
        return APR_EGENERAL;
    }
    h3_session_wake(session);
    return APR_SUCCESS;
}

/* Submit an interim (1xx) response: 100 Continue, or 103 Early Hints with its
 * Link headers. nghttp3 allows any number of these before the final response,
 * so this must not mark the stream's response submitted. */
apr_status_t h3_response_info(h3_conn_ctx_t* h3ctx, int status, apr_table_t* headers)
{
    if (!h3ctx || !h3ctx->stream)
    {
        return APR_EINVAL;
    }
    h3_stream* h3s = h3ctx->stream;
    h3_session* session = h3s->session;
    apr_pool_t* pool = h3ctx->c3reqpool;
    char* status_str = apr_psprintf(pool, "%d", status);
    nghttp3_nv nva[64] = {0};
    size_t nva_cap = OSSL_NELEM(nva);
    NV_SET(nva, 0, ":status", status_str);
    size_t nvlen = 1;
    if (headers != NULL)
    {
        const apr_array_header_t* tarr = apr_table_elts(headers);
        const apr_table_entry_t* telts = (const apr_table_entry_t*)tarr->elts;
        for (int i = 0; i < tarr->nelts && nvlen < nva_cap; i++)
        {
            const char* k = telts[i].key;
            const char* v = telts[i].val;
            if (!k || !v || k[0] == ':' || is_connection_specific(k))
            {
                continue;
            }
            NV_SET(nva, nvlen, apr_pstrdup(pool, k), apr_pstrdup(pool, v));
            nvlen++;
        }
    }
    apr_thread_mutex_lock(session->lock);
    if (h3s->response_submitted || h3s->response_cancelled || session->aborted || session->ngh3_dead || !session->ngh3)
    {
        apr_thread_mutex_unlock(session->lock);
        return APR_SUCCESS; /* too late, or the stream is gone: skip the hint */
    }
    int rv = nghttp3_conn_submit_info(session->ngh3, h3s->stream_id, nva, nvlen);
    apr_thread_mutex_unlock(session->lock);
    if (rv != 0)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, session->s, "nghttp3_conn_submit_info failed for stream %" APR_INT64_T_FMT ": %d", (apr_int64_t)h3s->stream_id, rv);
        return APR_EGENERAL;
    }
    h3_session_wake(session);
    return APR_SUCCESS;
}

apr_status_t h3_response_start(request_rec* r, h3_conn_ctx_t* h3ctx)
{
    if (!r || !h3ctx || !h3ctx->stream)
    {
        return APR_EINVAL;
    }
    h3_stream* h3s = h3ctx->stream;
    /* A FLUSH may arrive between an interim (1xx) response and the final one.
     * Do not start the final response until its real status is known, or it
     * would be sent with the interim status. */
    {
        int eff_status = h3ctx->resp_status ? h3ctx->resp_status : r->status;
        if (ap_is_HTTP_INFO(eff_status))
        {
            return APR_SUCCESS;
        }
    }
#if H3_STABLE
    h3_response_finalize(r, h3ctx);
#endif
    nghttp3_nv nva[64] = {0};
    size_t nvlen = build_response_nva(nva, OSSL_NELEM(nva), r, h3ctx, h3s->pool);
    return submit_response_nva(h3s, nva, nvlen);
}

typedef struct h3_stream_task
{
    h3_session* session;
    h3_stream* h3s;
    conn_rec* c;
} h3_stream_task;

static void set_stream_dispatched(h3_session* session, h3_stream* h3s, int dispatched)
{
    apr_thread_mutex_lock(session->lock);
    h3s->dispatched = dispatched;
    apr_thread_mutex_unlock(session->lock);
}

static void* APR_THREAD_FUNC stream_worker(apr_thread_t* thd, void* data)
{
    h3_stream_task* task = data;
    h3_session* session = task->session;
    h3_stream* h3s = task->h3s;
    conn_rec* c = task->c;
    server_rec* s = session->s;

#if APR_HAS_THREADS
    c->current_thread = thd;
#endif

    request_rec* r = ap_create_request(c);
    if (!r)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "stream_worker: ap_create_request returned NULL");
        set_stream_dispatched(session, h3s, 0);
        apr_atomic_dec32(&session->active_tasks);
        apr_pool_destroy(c->pool);
        return NULL;
    }
#if H3_STABLE
    ap_remove_output_filter_byhandle(r->output_filters, "HTTP_HEADER");
#endif
    r->log = c->log ? c->log : &s->log;
    r->request_time = apr_time_now();
    r->connection->keepalive = AP_CONN_KEEPALIVE;
    r->protocol = "HTTP/3.0";
    r->proto_num = HTTP_VERSION(3, 0);
    r->method = apr_pstrdup(r->pool, h3s->method ? h3s->method : "GET");
    r->method_number = ap_method_number_of(r->method);
    r->header_only = (r->method_number == M_GET && r->method[0] == 'H');
    h3s->r = r;

    /* CONNECT has no :path; its target is the authority, as in HTTP/1.1. */
    ap_parse_uri(r, h3s->path ? h3s->path : h3s->authority ? h3s->authority : "");
    r->the_request = apr_pstrcat(r->pool, r->method, " ", r->unparsed_uri, " ", r->protocol, NULL);
    if (s->limit_req_line > 0 && strlen(r->the_request) > (apr_size_t)s->limit_req_line)
    {
        ap_log_rerror(APLOG_MARK, APLOG_INFO, 0, r, APLOGNO(00565)
                      "request failed: client's request-line exceeds LimitRequestLine (longer than %d)",
                      r->server->limit_req_line);
        r->status = HTTP_REQUEST_URI_TOO_LARGE;
    }
    if (h3s->authority)
    {
        apr_table_setn(r->headers_in, "Host", apr_pstrdup(r->pool, h3s->authority));
    }
    if (h3s->scheme)
    {
        apr_table_setn(r->headers_in, "Scheme", apr_pstrdup(r->pool, h3s->scheme));
    }
    if (h3s->headers)
    {
        apr_table_overlap(r->headers_in, h3s->headers, APR_OVERLAP_TABLES_SET);
    }
    if (h3s->request_body_len > 0)
    {
        apr_table_setn(r->headers_in, "Content-Length", apr_psprintf(r->pool, "%" APR_SIZE_T_FMT, h3s->request_body_len));

        const char* method = h3s->method ? h3s->method : "?";
        const char* overflow = h3s->request_body_overflow ? " (overflow)" : "";
        ap_log_error(APLOG_MARK, APLOG_INFO, 0, s, "h3 stream %" APR_INT64_T_FMT " %s body=%" APR_SIZE_T_FMT "%s", (apr_int64_t)h3s->stream_id, method, h3s->request_body_len, overflow);
    }

    apr_pool_t* c3reqpool = NULL;
    if (apr_pool_create(&c3reqpool, r->pool) != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "apr_pool_create for h3ctx failed");
        set_stream_dispatched(session, h3s, 0);
        apr_atomic_dec32(&session->active_tasks);
        apr_pool_destroy(c->pool);
        return NULL;
    }
    h3_conn_ctx_t* h3ctx = apr_pcalloc(c3reqpool, sizeof(h3_conn_ctx_t));
    h3ctx->c3reqpool = c3reqpool;
    h3ctx->s = s;
    h3ctx->stream = h3s;
    h3_server_conf* h3conf = ap_get_module_config(s->module_config, &http3_module);
    h3ctx->streaming = !h3conf || h3conf->h3_max_response_body_size == H3_MAX_RESPONSE_BODY_SIZE_DEFAULT;
    ap_set_module_config(r->request_config, &http3_module, h3ctx);

    ap_add_output_filter_handle(h3_proto_out_filter_handle, h3ctx, r, r->connection);

    /* Validate the request and select the vhost like HTTP/1.1 and HTTP/2 do
     * (StrictHostCheck, a missing Host, Expect); on failure r->status holds
     * the error.
     */
    ap_check_request_header(r);
    r->per_dir_config = r->server->lookup_defaults;

    /* H3_NET_OUT sets the EOR aside here, so r outlives ap_process_request(). */
    apr_bucket_brigade* eor_bb = apr_brigade_create(c->pool, c->bucket_alloc);
    ap_set_module_config(c->conn_config, &http3_module, eor_bb);

    ap_log_error(APLOG_MARK, APLOG_INFO, 0, s, "before ap_process_request");
    int access_status;
    if (r->status != HTTP_OK)
    {
        int err = r->status;
        r->status = HTTP_OK;
        ap_die(err, r);
    }
    else if (h3s->request_body_overflow)
    {
        ap_die(HTTP_REQUEST_ENTITY_TOO_LARGE, r);
    }
    /* Run the post_read_request hooks (mod_setenvif, mod_remoteip,
     * mod_headers "early", mod_proxy forward proxy detection, ...) and the
     * core checks on the complete request, as HTTP/1.1 and HTTP/2 do.
     */
    else if ((access_status = ap_post_read_request(r)) != OK)
    {
        ap_die(access_status, r);
    }
    else
    {
        ap_process_request(r);
    }
    ap_log_error(APLOG_MARK, APLOG_INFO, 0, s, "after ap_process_request");

    int status;
    const uint8_t* buffered_body = NULL;
    size_t buffered_body_len = 0;
    apr_status_t response_rv;
    if (h3ctx->response_too_large)
    {
        /* The partial body and its Content-Length no longer agree; send a clean error. */
        static const char oversized_msg[] = "Response exceeded H3MaxResponseBodySize\n";
        status = HTTP_INTERNAL_SERVER_ERROR;
        char* status_str = apr_psprintf(h3s->pool, "%d", status);
        nghttp3_nv nva[2] = {0};
        NV_SET(nva, 0, ":status", status_str);
        NV_SET(nva, 1, "content-type", "text/plain");
        response_rv = submit_response_nva(h3s, nva, OSSL_NELEM(nva));
        buffered_body = (const uint8_t*)oversized_msg;
        buffered_body_len = sizeof(oversized_msg) - 1;
    }
    else
    {
        status = r->status;
        if (status == 0)
        {
            status = 200;
        }
        response_rv = h3_response_start(r, h3ctx);
        if (!h3ctx->streaming && h3ctx->dataheap && h3ctx->dataheaplen > 0)
        {
            buffered_body = (const uint8_t*)h3ctx->dataheap;
            buffered_body_len = h3ctx->dataheaplen;
        }
    }

    if (response_rv == APR_SUCCESS && buffered_body_len > 0)
    {
        response_rv = h3_stream_response_append(h3s, buffered_body, buffered_body_len);
    }
    h3_stream_response_complete(h3s);

    size_t body_len = h3s->response_len;
    int64_t sid = h3s->stream_id;
    if (response_rv != APR_SUCCESS && response_rv != APR_ECONNABORTED)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, response_rv, s, "failed to queue response for stream %" APR_INT64_T_FMT, (apr_int64_t)sid);
    }
    else if (response_rv == APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_INFO, 0, s, "queued response for stream %" APR_INT64_T_FMT ", status=%d, body=%" APR_SIZE_T_FMT, (apr_int64_t)sid, status, body_len);
    }

    apr_brigade_cleanup(eor_bb); /* logs the request and frees r */
    apr_pool_destroy(c->pool);
    apr_thread_mutex_lock(session->lock);
    h3s->worker_done = 1;
    apr_thread_mutex_unlock(session->lock);
    h3_session_wake(session); /* the event thread reclaims the stream */
    apr_atomic_dec32(&session->active_tasks); /* last: at zero the event thread can free the session */
    return NULL;
}

void h3_process_request(h3_session* session, h3_stream* h3s)
{
    CHECK(session);
    CHECK(h3s);
    server_rec* s = session->s;

    /* Reserve before queuing: the event loop can revisit the session before the worker starts. */
    apr_thread_mutex_lock(session->lock);
    if (h3s->dispatched)
    {
        apr_thread_mutex_unlock(session->lock);
        return;
    }
    h3s->dispatched = 1;
    apr_thread_mutex_unlock(session->lock);

    apr_allocator_t* c_alloc = NULL;
    apr_pool_t* cpool = NULL;
    if (apr_allocator_create(&c_alloc) != APR_SUCCESS || apr_pool_create_ex(&cpool, NULL, NULL, c_alloc) != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "apr_pool_create_ex failed for slave conn");
        if (c_alloc)
        {
            apr_allocator_destroy(c_alloc);
        }
        set_stream_dispatched(session, h3s, 0);
        return;
    }
    apr_allocator_owner_set(c_alloc, cpool);
    apr_allocator_max_free_set(c_alloc, ap_max_mem_free);

    conn_rec* c = apr_pcalloc(cpool, sizeof(*c));
    *c = *session->c;
    c->pool = cpool;
    c->id = (long)apr_atomic_inc32(&h3_conn_id_seq);
    c->master = session->c;
    c->sbh = NULL;
#if H3_DEVEL
    c->requests = apr_array_make(cpool, 4, sizeof(void*));
#endif
    c->notes = apr_table_copy(cpool, session->c->notes);
    c->conn_config = ap_create_conn_config(cpool);
    c->bucket_alloc = apr_bucket_alloc_create(cpool);

    if (h3_logio_module)
    {
        ap_set_module_config(c->conn_config, h3_logio_module, apr_pcalloc(cpool, sizeof(h3_logio_config_t)));
    }

    h3_stream_task* task = apr_pcalloc(cpool, sizeof(*task));
    task->session = session;
    task->h3s = h3s;
    task->c = c;

    apr_atomic_inc32(&session->active_tasks);
    apr_status_t rv = apr_thread_pool_push(child_h3_io->h3_worker_pool, stream_worker, task, 0, NULL);
    if (rv != APR_SUCCESS)
    {
        set_stream_dispatched(session, h3s, 0);
        apr_atomic_dec32(&session->active_tasks);
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "apr_thread_pool_push failed");
        apr_pool_destroy(cpool);
    }
}
