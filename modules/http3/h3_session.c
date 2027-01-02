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

#include <apr_atomic.h>
#include <apr_pools.h>
#include <apr_strings.h>
#include <apr_thread_mutex.h>
#include <apr_time.h>

#include <stdlib.h>
#include <string.h>

#include <nghttp3/nghttp3.h>

#include "h3.h"
#include "h3_callbacks.h"
#include "h3_check.h"
#include "h3_config.h"
#include "h3_io.h"
#include "h3_os.h"
#include "h3_session.h"
#include "h3_stream.h"
#include "mod_http3.h"
#include "quic/h3q_conn.h"
#include "quic/h3q_stream.h"

struct h3_response_chunk
{
    h3_response_chunk* next;
    size_t len;
    size_t acked;
    uint8_t data[];
};

void h3_session_wake(h3_session* session)
{
    /* xchg, not set: APR 1.6's set32 is a plain store, which could pass the
     * signal's read of the wakeup's pending flag. */
    (void)apr_atomic_xchg32(&session->wake, 1);
    if (child_h3_io)
    {
        h3_wakeup_signal(&child_h3_io->wakeup);
    }
}

apr_status_t h3_session_create(h3_session** psession, server_rec* s, h3q_conn* qconn, apr_pool_t* pool)
{
    CHECK(psession);
    CHECK(s);
    CHECK(pool);
    h3_session* session = apr_pcalloc(pool, sizeof(*session));
    session->s = s;
    session->pool = pool;
    session->qconn = qconn;
    h3q_conn_set_user(qconn, session);
    session->streams = apr_hash_make(pool);
    session->pending_free = apr_array_make(pool, 8, sizeof(h3q_stream*));
    session->last_activity = apr_time_now();
    session->response_progress_at = session->last_activity;

    apr_status_t rv = apr_thread_mutex_create(&session->lock, APR_THREAD_MUTEX_DEFAULT, pool);
    if (rv != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "apr_thread_mutex_create failed");
        return rv;
    }

    nghttp3_callbacks cb = {.acked_stream_data = on_acked_stream_data, .recv_header = on_recv_header, .end_headers = on_end_headers, .recv_data = on_recv_data, .stream_close = on_stream_close, .begin_headers = on_begin_headers, .stop_sending = on_stop_sending, .reset_stream = on_reset_stream};
    h3_server_conf* conf = ap_get_module_config(s->module_config, &http3_module);
    nghttp3_settings settings = {0};
    nghttp3_settings_default(&settings);

    CHECK(conf, return APR_EGENERAL;);
    settings.qpack_max_dtable_capacity = conf->h3_qpack_table_capacity;
    settings.qpack_blocked_streams = conf->h3_qpack_blocked_streams;

    if (s->limit_req_fields > 0 && s->limit_req_fieldsize > 0)
    {
        settings.max_field_section_size = (uint64_t)s->limit_req_fields * ((uint64_t)s->limit_req_fieldsize + 32);
    }
    if (nghttp3_conn_server_new(&session->ngh3, &cb, &settings, nghttp3_mem_default(), session) != 0)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "nghttp3_conn_server_new failed");
        return APR_EGENERAL;
    }

    nghttp3_conn_set_max_concurrent_streams(session->ngh3, conf->h3_max_concurrent_streams);
#ifdef H3Q_BACKEND_OSSL
    /* OpenSSL raises the peer's stream limit by itself and does not report it:
     * give nghttp3 a limit that no client reaches. */
    session->max_client_streams_bidi = (uint64_t)1 << 30;
#else
    session->max_client_streams_bidi = conf->h3_max_concurrent_streams;
#endif
    nghttp3_conn_set_max_client_streams_bidi(session->ngh3, session->max_client_streams_bidi);

    h3q_tls_info tls = {0};
    if (h3q_conn_tls_info(qconn, &tls))
    {
        session->tls_env.protocol = tls.protocol ? apr_pstrdup(pool, tls.protocol) : NULL;
        session->tls_env.cipher = tls.cipher ? apr_pstrdup(pool, tls.cipher) : NULL;
        session->tls_env.cipher_usekeysize = apr_psprintf(pool, "%d", tls.cipher_bits);
        session->tls_env.cipher_algkeysize = apr_psprintf(pool, "%d", tls.cipher_alg_bits);
        session->tls_env.cipher_export = "false";
        session->tls_env.session_resumed = tls.resumed ? "Resumed" : "Initial";
    }

    *psession = session;
    return APR_SUCCESS;
}

apr_status_t h3_session_create_control_streams(h3_session* session)
{
    CHECK(session);
    if (session->control_streams_created)
    {
        return APR_SUCCESS;
    }
    server_rec* s = session->s;
    h3q_conn* qconn = session->qconn;

    struct
    {
        const char* name;
        int64_t id;
        h3q_stream* st;
    } cs[] = {
        {"control", 0, NULL},
        {"qpack_enc", 0, NULL},
        {"qpack_dec", 0, NULL},
    };
    for (int i = 0; i < 3; i++)
    {
        cs[i].st = h3q_conn_open_uni_stream(qconn, &cs[i].id);
        if (!cs[i].st)
        {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "opening the %s stream failed", cs[i].name);
        }
    }

    if (!cs[0].st || !cs[1].st || !cs[2].st || nghttp3_conn_bind_control_stream(session->ngh3, cs[0].id) != 0 || nghttp3_conn_bind_qpack_streams(session->ngh3, cs[1].id, cs[2].id) != 0)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "failed to initialize or bind control/qpack streams");
        for (int i = 0; i < 3; i++)
        {
            if (cs[i].st)
            {
                h3q_stream_free(cs[i].st);
            }
        }
        if (session->ngh3)
        {
            nghttp3_conn_del(session->ngh3);
            session->ngh3 = NULL;
        }
        return APR_EGENERAL;
    }

    track_stream(session, cs[0].id, cs[0].st);
    track_stream(session, cs[1].id, cs[1].st);
    track_stream(session, cs[2].id, cs[2].st);
    session->control_streams_created = 1;
    return APR_SUCCESS;
}

void h3_session_destroy(h3_session* session)
{
    if (!session)
    {
        return;
    }
    apr_thread_mutex_lock(session->lock);
    if (session->ngh3)
    {
        nghttp3_conn_del(session->ngh3);
        session->ngh3 = NULL;
    }
    for (apr_hash_index_t* hi = apr_hash_first(NULL, session->streams); hi; hi = apr_hash_next(hi))
    {
        h3_stream* stream = apr_hash_this_val(hi);
        if (stream)
        {
            h3_stream_response_cancel_locked(stream);
            h3_stream_response_cleanup_locked(stream);
            if (stream->qstream)
            {
                h3q_stream_free(stream->qstream);
                stream->qstream = NULL;
            }
        }
    }
    while (session->pending_free->nelts > 0)
    {
        h3q_stream_free(*(h3q_stream**)apr_array_pop(session->pending_free));
    }
    if (session->qconn)
    {
        h3q_conn_free(session->qconn);
        session->qconn = NULL;
    }
    apr_thread_mutex_unlock(session->lock);
    apr_thread_mutex_destroy(session->lock);
    apr_pool_destroy(session->pool);
}

void h3_session_queue_free(h3_session* session, h3q_stream* st)
{
    if (!session || !st)
    {
        return;
    }
    APR_ARRAY_PUSH(session->pending_free, h3q_stream*) = st;
}

apr_status_t h3_stream_response_append(h3_stream* stream, const uint8_t* data, size_t len)
{
    if (!stream || (!data && len != 0))
    {
        return APR_EINVAL;
    }
    h3_session* session = stream->session;
    size_t offset = 0;
    while (offset < len)
    {
        apr_thread_mutex_lock(session->lock);
        while (stream->response_buffered >= stream->response_buffer_limit && !stream->response_cancelled && !session->aborted && !session->ngh3_dead)
        {
            apr_status_t rv = apr_thread_cond_timedwait(stream->response_cond, session->lock, apr_time_from_msec(100));
            if (rv != APR_SUCCESS && !APR_STATUS_IS_TIMEUP(rv))
            {
                apr_thread_mutex_unlock(session->lock);
                return rv;
            }
        }
        if (stream->response_cancelled || session->aborted || session->ngh3_dead || !session->ngh3)
        {
            apr_thread_mutex_unlock(session->lock);
            return APR_ECONNABORTED;
        }

        size_t room = stream->response_buffer_limit - stream->response_buffered;
        size_t chunk_len = len - offset;
        if (chunk_len > room)
        {
            chunk_len = room;
        }
        if (chunk_len > STREAM_CHUNK_BYTES)
        {
            chunk_len = STREAM_CHUNK_BYTES;
        }
        if (chunk_len == 0 || stream->response_len > SIZE_MAX - chunk_len)
        {
            h3_stream_response_abort_locked(stream, NGHTTP3_H3_INTERNAL_ERROR);
            apr_thread_mutex_unlock(session->lock);
            return APR_EGENERAL;
        }

        h3_response_chunk* chunk = malloc(sizeof(*chunk) + chunk_len);
        if (!chunk)
        {
            h3_stream_response_abort_locked(stream, NGHTTP3_H3_INTERNAL_ERROR);
            apr_thread_mutex_unlock(session->lock);
            return APR_ENOMEM;
        }
        chunk->next = NULL;
        chunk->len = chunk_len;
        chunk->acked = 0;
        memcpy(chunk->data, data + offset, chunk_len);
        if (stream->response_tail)
        {
            stream->response_tail->next = chunk;
        }
        else
        {
            stream->response_head = chunk;
        }
        stream->response_tail = chunk;
        if (!stream->response_submit_chunk)
        {
            stream->response_submit_chunk = chunk;
            stream->response_submit_offset = 0;
        }
        stream->response_buffered += chunk_len;
        stream->response_len += chunk_len;
        if (stream->response_submitted)
        {
            (void)nghttp3_conn_resume_stream(session->ngh3, stream->stream_id);
        }
        apr_thread_mutex_unlock(session->lock);

        offset += chunk_len;
        h3_session_wake(session);
    }
    return APR_SUCCESS;
}

void h3_stream_response_complete(h3_stream* stream, apr_table_t* trailers)
{
    if (!stream)
    {
        return;
    }
    h3_session* session = stream->session;
    apr_thread_mutex_lock(session->lock);
    if (trailers && !apr_is_empty_table(trailers))
    {
        stream->response_trailers = apr_table_clone(stream->pool, trailers);
    }
    stream->response_complete = 1;
    if (stream->response_submitted && session->ngh3 && !session->ngh3_dead)
    {
        (void)nghttp3_conn_resume_stream(session->ngh3, stream->stream_id);
    }
    apr_thread_cond_broadcast(stream->response_cond);
    apr_thread_mutex_unlock(session->lock);
    h3_session_wake(session);
}

void h3_stream_response_ack_locked(h3_stream* stream, uint64_t datalen)
{
    if (!stream)
    {
        return;
    }
    int released = 0;
    while (datalen > 0 && stream->response_head)
    {
        h3_response_chunk* chunk = stream->response_head;
        size_t available = chunk->len - chunk->acked;
        size_t consumed = datalen < (uint64_t)available ? (size_t)datalen : available;
        chunk->acked += consumed;
        stream->response_buffered -= consumed;
        stream->response_progress_at = apr_time_now();
        stream->session->response_progress_at = stream->response_progress_at;
        datalen -= (uint64_t)consumed;
        released = 1;
        if (chunk->acked == chunk->len)
        {
            stream->response_head = chunk->next;
            if (!stream->response_head)
            {
                stream->response_tail = NULL;
            }
            free(chunk);
        }
    }
    if (released)
    {
        apr_thread_cond_broadcast(stream->response_cond);
    }
}

void h3_stream_response_cancel_locked(h3_stream* stream)
{
    if (!stream)
    {
        return;
    }
    stream->response_cancelled = 1;
    stream->response_complete = 1;
    if (stream->response_cond)
    {
        apr_thread_cond_broadcast(stream->response_cond);
    }
}

void h3_stream_response_abort_locked(h3_stream* stream, uint64_t err)
{
    if (!stream || stream->response_cancelled)
    {
        return;
    }
    h3_stream_response_cancel_locked(stream);
    if (stream->session->ngh3 && !stream->session->ngh3_dead)
    {
        (void)nghttp3_conn_shutdown_stream_write(stream->session->ngh3, stream->stream_id);
    }
    stream->response_aborted = 1;
    stream->response_reset = err;
}

void h3_stream_response_cleanup_locked(h3_stream* stream)
{
    if (!stream)
    {
        return;
    }
    h3_response_chunk* chunk = stream->response_head;
    while (chunk)
    {
        h3_response_chunk* next = chunk->next;
        free(chunk);
        chunk = next;
    }
    stream->response_head = NULL;
    stream->response_tail = NULL;
    stream->response_submit_chunk = NULL;
    stream->response_submit_offset = 0;
    stream->response_buffered = 0;
}

/* RFC 9114 forbids pseudo-header fields in trailers; everything else in
 * r->trailers_out is a module's own choice and is sent as given. */
static size_t build_trailer_nva(nghttp3_nv* nva, size_t nva_cap, apr_table_t* trailers)
{
    size_t nvlen = 0;
    const apr_array_header_t* tarr = apr_table_elts(trailers);
    const apr_table_entry_t* telts = (const apr_table_entry_t*)tarr->elts;
    for (int i = 0; i < tarr->nelts && nvlen < nva_cap; i++)
    {
        if (telts[i].key && telts[i].val && telts[i].key[0] != ':')
        {
            NV_SET(nva, nvlen, telts[i].key, telts[i].val);
            nvlen++;
        }
    }
    return nvlen;
}

/* Body read as EOF. If trailers are waiting, submit them right here: nghttp3
 * picks the new trailer frame up in this same fill pass, with NO_END_STREAM
 * keeping it from closing the stream on the DATA frame alone. */
static void mark_response_eof(nghttp3_conn* conn, h3_stream* stream, uint32_t* pflags)
{
    *pflags = NGHTTP3_DATA_FLAG_EOF;
    if (stream->response_trailers && !stream->response_trailers_submitted)
    {
        nghttp3_nv nva[64] = {0};
        size_t nvlen = build_trailer_nva(nva, OSSL_NELEM(nva), stream->response_trailers);
        stream->response_trailers_submitted = 1;
        if (nghttp3_conn_submit_trailers(conn, stream->stream_id, nva, nvlen) == 0)
        {
            *pflags |= NGHTTP3_DATA_FLAG_NO_END_STREAM;
        }
        /* On failure, fall through with plain EOF: body already sent, no trailers. */
    }
}

nghttp3_ssize h3_session_read_data(nghttp3_conn* conn, int64_t stream_id H3_UNUSED, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags, void* user_data H3_UNUSED, void* stream_user_data)
{
    h3_stream* stream = (h3_stream*)stream_user_data;
    if (!stream || !vec || veccnt == 0 || !pflags)
    {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    *pflags = NGHTTP3_DATA_FLAG_NONE;
    if (stream->response_aborted)
    {
        /* A resume still reaches here after the write side is shut; an EOF would pass a cut-short body off as complete. */
        return NGHTTP3_ERR_WOULDBLOCK;
    }
    if (stream->response_cancelled)
    {
        *pflags = NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }

    size_t count = 0;
    while (stream->response_submit_chunk && count < veccnt)
    {
        h3_response_chunk* chunk = stream->response_submit_chunk;
        size_t remaining = chunk->len - stream->response_submit_offset;
        vec[count].base = chunk->data + stream->response_submit_offset;
        vec[count].len = remaining;
        count++;
        stream->response_submit_chunk = chunk->next;
        stream->response_submit_offset = 0;
    }
    if (count > 0)
    {
        if (!stream->response_submit_chunk && stream->response_complete)
        {
            mark_response_eof(conn, stream, pflags);
        }
        return (nghttp3_ssize)count;
    }
    if (stream->response_complete)
    {
        mark_response_eof(conn, stream, pflags);
        return 0;
    }
    return NGHTTP3_ERR_WOULDBLOCK;
}
