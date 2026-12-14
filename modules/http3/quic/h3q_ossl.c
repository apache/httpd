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

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/ssl.h>

#include "h3_check.h"
#include "h3_os.h"
#include "quic/detail/h3q_ossl_addr.h"
#include "quic/detail/h3q_tls.h"
#include "quic/h3q.h"
#include "quic/h3q_conn.h"

#define H3Q_PUMP_INNER_BUDGET 64

h3q_engine* h3q_engine_create(const h3q_config* cfg, int udp_fd, char* err, size_t errlen)
{
    CHECK(cfg);
    h3q_engine* engine = calloc(1, sizeof(*engine));
    if (!engine)
    {
        h3q_tls_error(err, errlen, "allocating the engine failed");
        return NULL;
    }
    engine->peer_addr_ex_index = -1;
    engine->local_addr_ex_index = -1;
    engine->udp_fd = udp_fd;

    if (!cfg->pool || apr_pool_create(&engine->pool, cfg->pool) != APR_SUCCESS)
    {
        h3q_tls_error(err, errlen, "allocating the engine pool failed");
        h3q_engine_destroy(engine);
        return NULL;
    }

    if (!cfg->ssl_ctx || !SSL_CTX_up_ref(cfg->ssl_ctx))
    {
        h3q_tls_error(err, errlen, "no TLS context to serve from");
        h3q_engine_destroy(engine);
        return NULL;
    }
    engine->ssl_ctx = cfg->ssl_ctx;
    engine->idle_timeout_secs = cfg->idle_timeout_secs;

    BIO_METHOD* bm = BIO_meth_new(BIO_TYPE_FILTER | BIO_get_new_index(), "h3q_peer_addr");
    if (!bm)
    {
        h3q_tls_error(err, errlen, "BIO_meth_new failed");
        h3q_engine_destroy(engine);
        return NULL;
    }
    engine->peer_addr_bio_method = bm;
    /* An unset handler installs fine and then drops every datagram. */
    if (!BIO_meth_set_ctrl(bm, h3q_peer_addr_bio_ctrl) || !BIO_meth_set_sendmmsg(bm, h3q_peer_addr_bio_sendmmsg) || !BIO_meth_set_recvmmsg(bm, h3q_peer_addr_bio_recvmmsg) || !BIO_meth_set_destroy(bm, h3q_peer_addr_bio_destroy))
    {
        h3q_tls_error(err, errlen, "installing the peer address BIO handlers failed");
        h3q_engine_destroy(engine);
        return NULL;
    }

    engine->current_peer_addr = BIO_ADDR_new();
    engine->current_local_addr = BIO_ADDR_new();
    engine->peer_addr_ex_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, h3q_peer_addr_ex_free);
    engine->local_addr_ex_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, h3q_peer_addr_ex_free);
    if (!engine->current_peer_addr || !engine->current_local_addr || engine->peer_addr_ex_index < 0 || engine->local_addr_ex_index < 0)
    {
        h3q_tls_error(err, errlen, "initializing peer and local address recovery failed");
        h3q_engine_destroy(engine);
        return NULL;
    }

    SSL_CTX_set_new_pending_conn_cb(engine->ssl_ctx, h3q_new_pending_conn_cb, engine);

    uint64_t listener_flags = cfg->address_validation ? 0 : (uint64_t)SSL_LISTENER_FLAG_NO_VALIDATE;
    engine->ssl_listener = SSL_new_listener(engine->ssl_ctx, listener_flags);
    if (!engine->ssl_listener)
    {
        h3q_tls_error(err, errlen, "SSL_new_listener failed");
        h3q_engine_destroy(engine);
        return NULL;
    }

    BIO* bio = BIO_new_dgram(udp_fd, BIO_NOCLOSE);
    if (!bio)
    {
        h3q_tls_error(err, errlen, "BIO_new_dgram failed for fd=%d", udp_fd);
        h3q_engine_destroy(engine);
        return NULL;
    }

    BIO* filter_bio = BIO_new(bm);
    if (!filter_bio)
    {
        h3q_tls_error(err, errlen, "BIO_new(h3q_peer_addr) failed");
        BIO_free(bio);
        h3q_engine_destroy(engine);
        return NULL;
    }

    BIO_set_data(filter_bio, engine);
    bio = BIO_push(filter_bio, bio);
    SSL_set_bio(engine->ssl_listener, bio, bio);

    if (!SSL_listen(engine->ssl_listener) || !SSL_set_blocking_mode(engine->ssl_listener, 0))
    {
        h3q_tls_error(err, errlen, "SSL_listen failed");
        h3q_engine_destroy(engine);
        return NULL;
    }

    return engine;
}

void h3q_engine_destroy(h3q_engine* engine)
{
    if (!engine)
    {
        return;
    }
    h3q_peer_addr_queue_clear(engine);
    h3q_engine_reap_refused(engine, 1);
    if (engine->ssl_listener)
    {
        SSL_free(engine->ssl_listener);
    }
    if (engine->current_peer_addr)
    {
        BIO_ADDR_free(engine->current_peer_addr);
    }
    if (engine->current_local_addr)
    {
        BIO_ADDR_free(engine->current_local_addr);
    }
    if (engine->peer_addr_bio_method)
    {
        BIO_meth_free(engine->peer_addr_bio_method);
    }
    if (engine->ssl_ctx)
    {
        SSL_CTX_free(engine->ssl_ctx);
    }
    if (engine->pool)
    {
        apr_pool_destroy(engine->pool);
    }
    free(engine);
}

int h3q_engine_pump(h3q_engine* engine)
{
    int rounds = 0;
    int had_queued;

    if (!engine || !engine->ssl_listener)
    {
        return 0;
    }
    had_queued = (engine->peer_rx_head != NULL);
    if (SSL_handle_events(engine->ssl_listener) != 1)
    {
        return -1;
    }
    while (engine->peer_rx_head && ++rounds < H3Q_PUMP_INNER_BUDGET)
    {
        if (SSL_handle_events(engine->ssl_listener) != 1)
        {
            return -1;
        }
    }
    h3q_engine_reap_refused(engine, 0);
    if (engine->peer_rx_head)
    {
        return 1;
    }
    return (had_queued || rounds > 0) ? 1 : 0;
}

void h3q_engine_want(h3q_engine* engine, int* want_read, int* want_write, int* timeout_ms)
{
    if (!engine || !engine->ssl_listener)
    {
        *want_read = 0;
        *want_write = 0;
        *timeout_ms = 1000;
        return;
    }
    *want_read = SSL_net_read_desired(engine->ssl_listener);
    *want_write = SSL_net_write_desired(engine->ssl_listener);

    struct timeval tv = {0};
    int is_infinite = 0;
    if (SSL_get_event_timeout(engine->ssl_listener, &tv, &is_infinite) && !is_infinite)
    {
        /* long is 32-bit on Windows, so tv_sec * 1000 overflows it. */
        int64_t ms = (int64_t)tv.tv_sec * 1000 + (int64_t)tv.tv_usec / 1000;
        if (ms >= 0 && ms < (int64_t)*timeout_ms)
        {
            *timeout_ms = (int)ms;
        }
    }
    /* A zero would spin the caller's wait when a timer reports as due. */
    if (*timeout_ms < 1)
    {
        *timeout_ms = 1;
    }
}

h3q_conn* h3q_engine_accept_conn(h3q_engine* engine)
{
    if (!engine || !engine->ssl_listener)
    {
        return NULL;
    }
    SSL* conn;
    while ((conn = SSL_accept_connection(engine->ssl_listener, SSL_ACCEPT_CONNECTION_NO_BLOCK)) != NULL)
    {
        if (h3q_conn_prepare((h3q_conn*)conn, engine->idle_timeout_secs))
        {
            return (h3q_conn*)conn;
        }
        SSL_free(conn);
    }
    return NULL;
}

/* OpenSSL does not hand out the sockaddr inside a BIO_ADDR. */
static int h3q_addr_to_sockaddr(const BIO_ADDR* bio_addr, struct sockaddr_storage* addr, socklen_t* addr_len)
{
    size_t rawlen = 0;
    int family = BIO_ADDR_family(bio_addr);

    memset(addr, 0, sizeof(*addr));
    if (family == AF_INET)
    {
        struct sockaddr_in* sin = (struct sockaddr_in*)addr;
        if (!BIO_ADDR_rawaddress(bio_addr, &sin->sin_addr, &rawlen) || rawlen != sizeof(sin->sin_addr))
        {
            return 0;
        }
        sin->sin_family = AF_INET;
        sin->sin_port = BIO_ADDR_rawport(bio_addr);
        *addr_len = sizeof(*sin);
        return 1;
    }
    if (family == AF_INET6)
    {
        struct sockaddr_in6* sin6 = (struct sockaddr_in6*)addr;
        if (!BIO_ADDR_rawaddress(bio_addr, &sin6->sin6_addr, &rawlen) || rawlen != sizeof(sin6->sin6_addr))
        {
            return 0;
        }
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = BIO_ADDR_rawport(bio_addr);
        *addr_len = sizeof(*sin6);
        return 1;
    }
    return 0;
}

int h3q_engine_peer_addr(h3q_engine* engine, h3q_conn* conn, struct sockaddr_storage* addr, socklen_t* addr_len)
{
    /* Report it: losing a client address is not worth aborting the child. */
    if (!engine || !conn || !addr || !addr_len)
    {
        return 0;
    }
    if (engine->peer_addr_ex_index < 0)
    {
        return 0;
    }

    /* Recorded by h3q_new_pending_conn_cb when the connection first appeared. */
    const BIO_ADDR* peer = SSL_get_ex_data((SSL*)conn, engine->peer_addr_ex_index);
    if (!peer)
    {
        return 0;
    }
    return h3q_addr_to_sockaddr(peer, addr, addr_len);
}

int h3q_engine_local_addr(h3q_engine* engine, h3q_conn* conn, struct sockaddr_storage* addr, socklen_t* addr_len)
{
    socklen_t bound_len;

    if (!engine || !conn || !addr || !addr_len)
    {
        return 0;
    }

    /* Recorded with the peer address where OpenSSL asked the socket for it. */
    if (engine->local_addr_ex_index >= 0)
    {
        const BIO_ADDR* local = SSL_get_ex_data((SSL*)conn, engine->local_addr_ex_index);
        if (local && h3q_addr_to_sockaddr(local, addr, addr_len))
        {
            return 1;
        }
    }

    /* Else the bound address: the wildcard, unless Listen names an address. */
    bound_len = (socklen_t)sizeof(*addr);
    memset(addr, 0, sizeof(*addr));
    if (getsockname(engine->udp_fd, (struct sockaddr*)addr, &bound_len) != 0)
    {
        return 0;
    }
    *addr_len = bound_len;
    return 1;
}
