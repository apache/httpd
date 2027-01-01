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
#include <http_log.h>

#include <apr_file_info.h>
#include <apr_file_io.h>
#include <apr_pools.h>
#include <apr_strings.h>
#include <apr_tables.h>

#include <string.h>

#include <nghttp3/nghttp3.h>

#include "h3.h"
#include "h3_callbacks.h"
#include "h3_check.h"
#include "h3_config.h"
#include "h3_os.h"
#include "h3_session.h"
#include "mod_http3.h"
#include "quic/h3q_stream.h"

static int set_pseudo(h3_stream* stream, h3_session* session, int32_t token, nghttp3_vec* value)
{
    CHECK(session);
    CHECK(stream);
    CHECK(value);

    if (value->len == 0 || value->len >= 8192)
    {
        ap_log_error(APLOG_MARK, APLOG_INFO, 0, session->s, "pseudo-header length %zu invalid", value->len);
        stream->malformed = 1;
        return 0;
    }
    char* copy = apr_pstrndup(stream->pool, (const char*)value->base, value->len);
    switch (token)
    {
    case NGHTTP3_QPACK_TOKEN__METHOD:
        stream->method = copy;
        break;
    case NGHTTP3_QPACK_TOKEN__SCHEME:
        stream->scheme = copy;
        break;
    case NGHTTP3_QPACK_TOKEN__PATH:
        stream->path = copy;
        break;
    case NGHTTP3_QPACK_TOKEN__AUTHORITY:
        stream->authority = copy;
        break;
    default:
        stream->malformed = 1;
        break;
    }
    return 0;
}

int on_begin_headers(nghttp3_conn* conn, int64_t stream_id, void* user_data, void* stream_user_data)
{
    h3_session* session = user_data;
    CHECK(session);
    h3_stream* stream = stream_user_data;
    if (!stream && session->pending.sid == stream_id)
    {
        stream = session->pending.h3s;
    }
    if (!stream)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, session->s, "on_begin_headers for untracked sid=%lld", (long long)stream_id);
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    if (stream->is_bidi && !stream->headers)
    {
        stream->headers = apr_table_make(stream->pool, 10);
    }
    nghttp3_conn_set_stream_user_data(conn, stream_id, stream);
    return 0;
}

int on_recv_header(nghttp3_conn* conn H3_UNUSED, int64_t stream_id H3_UNUSED, int32_t token, nghttp3_rcbuf* name, nghttp3_rcbuf* value, uint8_t flags H3_UNUSED, void* user_data, void* stream_user_data)
{
    h3_stream* stream = stream_user_data;
    h3_session* session = user_data;
    CHECK(session);
    if (!stream)
    {
        return 0;
    }
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(value);
    nghttp3_vec nk = nghttp3_rcbuf_get_buf(name);
    const server_rec* s = session->s;
    int oversized = s->limit_req_fieldsize > 0 && nk.len + nv.len + 2 > (size_t)s->limit_req_fieldsize;
    if (IS_PSEUDO_TOKEN(token))
    {
        /* No request can be built to answer 431 with, so RFC 9114 4.2.2 lets us reset the stream. */
        if (oversized)
        {
            ap_log_error(APLOG_MARK, APLOG_INFO, 0, session->s, "HTTP/3 stream %" APR_INT64_T_FMT ": pseudo-header '%.*s' exceeds LimitRequestFieldSize (%d); resetting the stream", (apr_int64_t)stream->stream_id, (int)(nk.len > 32 ? 32 : nk.len), (const char*)nk.base, s->limit_req_fieldsize);
            stream->malformed = 1;
            return 0;
        }
        return set_pseudo(stream, session, token, &nv);
    }
    if (!stream->headers || stream->headers_too_large)
    {
        return 0;
    }

    if (s->limit_req_fields > 0 && ++stream->header_count > s->limit_req_fields)
    {
        ap_log_error(APLOG_MARK, APLOG_INFO, 0, session->s, "HTTP/3 stream %" APR_INT64_T_FMT ": more than LimitRequestFields (%d) header fields; rejecting with 431", (apr_int64_t)stream->stream_id, s->limit_req_fields);
        stream->headers_too_large = 1;
        return 0;
    }
    if (oversized)
    {
        ap_log_error(APLOG_MARK, APLOG_INFO, 0, session->s, "HTTP/3 stream %" APR_INT64_T_FMT ": header field '%.*s' exceeds LimitRequestFieldSize (%d); rejecting with 431", (apr_int64_t)stream->stream_id, (int)(nk.len > 32 ? 32 : nk.len), (const char*)nk.base, s->limit_req_fieldsize);
        stream->headers_too_large = 1;
        return 0;
    }

    apr_table_addn(stream->headers, apr_pstrndup(stream->pool, (const char*)nk.base, nk.len), apr_pstrndup(stream->pool, (const char*)nv.base, nv.len));
    return 0;
}

int on_end_headers(nghttp3_conn* conn H3_UNUSED, int64_t stream_id H3_UNUSED, int fin, void* user_data H3_UNUSED, void* stream_user_data)
{
    h3_stream* stream = stream_user_data;
    if (stream && stream->is_bidi)
    {
        stream->headers_complete = 1;
        if (fin)
        {
            /* Request has no body. */
            stream->body_complete = 1;
        }
    }
    return 0;
}

/* Switch a stream from the in-memory body buffer to a spool file once the body
 * would grow past H3RequestBodySpoolSize, so per-connection memory stays
 * bounded regardless of how large the eventual body turns out to be. The bytes
 * already buffered are written out first, so the file ends up holding the
 * whole body from offset 0. On failure the stream keeps using the in-memory
 * buffer; H3MaxRequestBodySize still caps how large that can grow.
 */
static void spool_request_body(h3_stream* stream)
{
    const char* temp_dir;
    char* template;
    apr_file_t* f = NULL;
    apr_status_t rv = apr_temp_dir_get(&temp_dir, stream->pool);
    if (rv == APR_SUCCESS)
    {
        rv = apr_filepath_merge(&template, temp_dir, "h3body.XXXXXX", APR_FILEPATH_NATIVE, stream->pool);
    }
    if (rv == APR_SUCCESS)
    {
        /* flags 0 asks for APR's default temp-file flags, which include
         * APR_FOPEN_DELONCLOSE: the file is removed as soon as it is closed,
         * which apr_pool_destroy(stream->pool) does on every teardown path. */
        rv = apr_file_mktemp(&f, template, 0, stream->pool);
    }
    if (rv != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, rv, stream->session->s,
                     "HTTP/3 stream %" APR_INT64_T_FMT ": could not create request body spool file; keeping the body in memory",
                     stream->stream_id);
        stream->request_body_spool_disabled = 1;
        return;
    }
    if (stream->request_body_len > 0)
    {
        apr_size_t written = 0;
        rv = apr_file_write_full(f, stream->request_body, stream->request_body_len, &written);
        if (rv != APR_SUCCESS)
        {
            ap_log_error(APLOG_MARK, APLOG_ERR, rv, stream->session->s,
                         "HTTP/3 stream %" APR_INT64_T_FMT ": could not spool the buffered request body to disk",
                         stream->stream_id);
            apr_file_close(f);
            stream->request_body_spool_disabled = 1;
            return;
        }
    }
    stream->request_body_file = f;
}

int on_recv_data(nghttp3_conn* conn H3_UNUSED, int64_t stream_id, const uint8_t* data, size_t datalen, void* user_data H3_UNUSED, void* stream_user_data)
{
    h3_stream* stream = stream_user_data;
    if (!stream || !stream->is_bidi || !data || datalen == 0)
    {
        return 0;
    }
    if (stream->request_body_overflow)
    {
        /* Discard over-budget bytes. */
        return 0;
    }
    h3_server_conf* conf = ap_get_module_config(stream->session->s->module_config, &http3_module);
    if (stream->request_body_len + datalen > conf->h3_max_request_body_size)
    {
        stream->request_body_overflow = 1;
        ap_log_error(APLOG_MARK, APLOG_INFO, 0, stream->session->s,
                     "HTTP/3 request body for stream %" APR_INT64_T_FMT " exceeds H3MaxRequestBodySize "
                     "(%" APR_SIZE_T_FMT " bytes); remaining body bytes will be discarded",
                     (apr_int64_t)stream_id, conf->h3_max_request_body_size);
        return 0;
    }

    if (!stream->request_body_file && !stream->request_body_spool_disabled && stream->request_body_len + datalen > conf->h3_request_body_spool_size)
    {
        spool_request_body(stream);
    }

    if (stream->request_body_file)
    {
        apr_size_t written = 0;
        apr_status_t rv = apr_file_write_full(stream->request_body_file, data, datalen, &written);
        if (rv != APR_SUCCESS)
        {
            ap_log_error(APLOG_MARK, APLOG_ERR, rv, stream->session->s,
                         "HTTP/3 stream %" APR_INT64_T_FMT ": write to request body spool file failed; discarding the request",
                         stream_id);
            stream->request_body_overflow = 1;
            return 0;
        }
        stream->request_body_len += datalen;
        return 0;
    }

    /* Grow the body buffer using a doubling strategy to avoid O(n^2) copies. */
    size_t needed = stream->request_body_len + datalen;
    if (needed > stream->request_body_capacity)
    {
        size_t new_cap = stream->request_body_capacity ? stream->request_body_capacity : H3_BODY_BUF_INIT_CAP;
        while (new_cap < needed)
        {
            new_cap *= 2;
        }
        /* Once spooling is permanently disabled (temp file creation or write
         * failed), this is the only growth path left, so the cap must allow
         * up to H3MaxRequestBodySize, already enforced above; clamping to
         * H3RequestBodySpoolSize here would allocate less than `needed` and
         * the memcpy below would overflow it. */
        if (!stream->request_body_spool_disabled && new_cap > conf->h3_request_body_spool_size)
        {
            new_cap = conf->h3_request_body_spool_size;
        }
        uint8_t* grown = apr_palloc(stream->pool, new_cap);
        if (stream->request_body_len)
        {
            memcpy(grown, stream->request_body, stream->request_body_len);
        }
        stream->request_body = grown;
        stream->request_body_capacity = new_cap;
    }
    memcpy((uint8_t*)stream->request_body + stream->request_body_len, data, datalen);
    stream->request_body_len += datalen;
    return 0;
}

int on_acked_stream_data(nghttp3_conn* conn, int64_t stream_id, uint64_t datalen, void* user_data, void* stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)user_data;
    h3_stream_response_ack_locked((h3_stream*)stream_user_data, datalen);
    return 0;
}

int on_stop_sending(nghttp3_conn* conn H3_UNUSED, int64_t stream_id H3_UNUSED, uint64_t app_error_code H3_UNUSED, void* user_data, void* stream_user_data)
{
    /* Send STOP_SENDING by freeing the stream object. */
    h3_session* session = user_data;
    CHECK(session);
    h3_stream* stream = stream_user_data;
    if (stream)
    {
        h3_stream_response_cancel_locked(stream);
        if (stream->qstream)
        {
            h3_session_queue_free(session, stream->qstream);
            stream->qstream = NULL;
        }
        stream->done = 1;
        stream->body_complete = 1;
        stream->body_truncated = 1;
    }
    return 0;
}

int on_reset_stream(nghttp3_conn* conn H3_UNUSED, int64_t stream_id H3_UNUSED, uint64_t app_error_code, void* user_data H3_UNUSED, void* stream_user_data)
{
    h3_stream* stream = stream_user_data;
    if (stream)
    {
        h3_stream_response_cancel_locked(stream);
        h3q_stream_reset(stream->qstream, app_error_code);
        stream->done = 1;
    }
    return 0;
}

int on_stream_close(nghttp3_conn* conn H3_UNUSED, int64_t stream_id H3_UNUSED, uint64_t app_error_code H3_UNUSED, void* user_data, void* stream_user_data)
{
    h3_session* session = user_data;
    CHECK(session);
    h3_stream* stream = stream_user_data;
    if (stream)
    {
        h3_stream_response_cancel_locked(stream);
        stream->done = 1;
        if (stream->qstream)
        {
            h3_session_queue_free(session, stream->qstream);
            stream->qstream = NULL;
        }
    }
    return 0;
}
