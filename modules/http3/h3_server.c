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

#include <ap_listen.h>
#include <ap_mpm.h>
#include <http_config.h>
#include <http_log.h>
#include <util_cfgtree.h>

#include <apr_atomic.h>
#include <apr_general.h>
#include <apr_pools.h>
#include <apr_thread_proc.h>
#include <apr_time.h>

#include "h3.h"
#include "h3_check.h"
#include "h3_config.h"
#include "h3_io.h"
#include "h3_os.h"
#include "h3_server.h"
#include "h3_socket.h"
#include "h3_status.h"
#include "h3_threads.h"
#include "mod_http3.h"

#ifdef __linux__
    #include <stddef.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <sys/un.h>
    #include <unistd.h>
#endif

static volatile int child_stopping = 0;

static volatile apr_uint32_t port_acquire_running = 0;

struct port_acquire_args
{
    apr_pool_t* pool;
    server_rec* vhost;
    h3_server_conf* conf;
};

/* The QUIC socket serves the addresses httpd listens on for the TCP port of
 * the HTTP/3 host: Alt-Svc names no host, so a client comes back over UDP to
 * the address it reached over TCP. A host with no port (the main server, or
 * a <VirtualHost> without one) is served by every listener. A wildcard Listen
 * keeps the dual-stack wildcard, as does a port no Listen names. One QUIC
 * socket cannot serve several addresses alone, which gives APR_EINVAL. */
static apr_status_t choose_quic_addr(apr_pool_t* p, apr_port_t tcp_port, apr_port_t h3_port, apr_sockaddr_t** out)
{
    apr_sockaddr_t* one = NULL;
    int wild4 = 0;
    int wild6 = 0;
    int several = 0;
    for (ap_listen_rec* lr = ap_listeners; lr; lr = lr->next)
    {
        apr_sockaddr_t* sa = lr->bind_addr;
        if (!sa || (tcp_port && sa->port != tcp_port))
        {
            continue;
        }
        if (apr_sockaddr_is_wildcard(sa))
        {
            wild4 |= sa->family == APR_INET;
            wild6 |= sa->family == APR_INET6;
        }
        else if (!one)
        {
            one = sa;
        }
        else if (one->family != sa->family || !apr_sockaddr_equal(one, sa))
        {
            several = 1;
        }
    }
    if (several || (one && (wild4 || wild6)))
    {
        return APR_EINVAL;
    }
    if (one)
    {
        /* By its text, which keeps the zone of a link-local address. */
        char ip[64];
        apr_status_t rv = apr_sockaddr_ip_getbuf(ip, sizeof(ip), one);
        return rv == APR_SUCCESS ? apr_sockaddr_info_get(out, ip, one->family, h3_port, 0, p) : rv;
    }
    return apr_sockaddr_info_get(out, NULL, wild4 && !wild6 ? APR_INET : APR_INET6, h3_port, 0, p);
}

#ifdef __linux__
/* The parent binds the QUIC sockets while still privileged and keeps them across restarts.
 * One SO_REUSEPORT socket per httpd listener bucket (ListenCoresBucketsRatio), so the kernel hash stays stable when children come and go. */
typedef struct
{
    apr_pool_t* pool;
    int* fds;
    int n;
    apr_port_t port;
    apr_sockaddr_t* addr; /* the bound address, from pool */
    int routed; /* an eBPF program routes the packets by connection ID */
} h3_parent_socket;

static int same_addr(const apr_sockaddr_t* a, const apr_sockaddr_t* b)
{
    return a && b && a->family == b->family && apr_sockaddr_equal(a, b);
}

/* The same count as httpd for ListenCoresBucketsRatio: online cores / ratio. Some MPMs count their buckets after post_config.
 * ponytail: top-level directive only, not one inside <IfModule>. */
static int listen_buckets(void)
{
#ifdef H3Q_BACKEND_OSSL
    /* Routing by connection ID needs ngtcp2 to put the bucket in the connection IDs. */
    return 1;
#endif
    for (ap_directive_t* d = ap_conftree; d; d = d->next)
    {
        if (ap_have_so_reuseport > 0 && !ap_cstr_casecmp(d->directive, "ListenCoresBucketsRatio"))
        {
            long ratio = atol(d->args);
            long n = ratio > 0 ? sysconf(_SC_NPROCESSORS_ONLN) / ratio : 1;
            int limit = 1;
            ap_mpm_query(AP_MPMQ_HARD_LIMIT_DAEMONS, &limit); /* A bucket with no child loses its peers. */
            return n < 1 ? 1 : n > limit ? limit : (int)n;
        }
    }
    return 1;
}

static h3_parent_socket* parent_socket(server_rec* s)
{
    void* ps = NULL;
    apr_pool_userdata_get(&ps, "mod_http3.parent_socket", s->process->pool);
    return ps;
}

/* The children inherit them; the child that binds the abstract name of a bucket owns its socket, and exit releases it. */
static int owner_lock = -1;
static int child_bucket = -1;

static int own_port(apr_port_t port, int bucket)
{
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    int n = snprintf(a.sun_path + 1, sizeof(a.sun_path) - 1, "mod_http3.%d.%d", (int)port, bucket);
    if (owner_lock < 0)
    {
        owner_lock = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    }
    return owner_lock >= 0 && bind(owner_lock, (struct sockaddr*)&a, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n)) == 0;
}
#endif

/* Get this child the QUIC socket, or APR_EAGAIN while another child has it. */
static apr_status_t acquire_port(apr_pool_t* pool, server_rec* s, h3_server_conf* conf, int* fd)
{
#ifdef __linux__
    h3_parent_socket* ps = parent_socket(s);
    if (ps && ps->n && ps->port == conf->h3_port)
    {
        for (int i = 0; i < ps->n; i++)
        {
            if (own_port(ps->port, i))
            {
                child_bucket = i;
                *fd = ps->fds[i];
                return APR_SUCCESS;
            }
        }
        return APR_EAGAIN;
    }
#endif
    return h3_socket_open(conf->quic_addr, conf->h3_socket_buffer_size, pool, 0, fd);
}

/* Give the port back when this child cannot serve it after all. */
static void release_port(int fd)
{
    h3_socket_close(fd);
#ifdef __linux__
    if (owner_lock >= 0)
    {
        close(owner_lock);
        owner_lock = -1;
    }
#endif
}

static void* APR_THREAD_FUNC port_acquire_thread_fn(apr_thread_t* thread H3_UNUSED, void* data)
{
    struct port_acquire_args* args = data;
    /* Each attempt allocates; clear them, or retrying leaks for the life
     * of the child. A successful attempt's socket stays in ptry. */
    apr_pool_t* ptry = NULL;
    if (apr_pool_create(&ptry, args->pool) != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, args->vhost, "port acquirer: could not create a pool");
        apr_atomic_set32(&port_acquire_running, 0);
        return NULL;
    }
    while (!child_stopping)
    {
        int udp_fd = -1;
        apr_status_t rv = acquire_port(ptry, args->vhost, args->conf, &udp_fd);
        if (rv == APR_EAGAIN)
        {
            apr_pool_clear(ptry);
            apr_sleep(apr_time_from_msec(H3_PORT_ACQUIRE_RETRY_MS));
            continue;
        }
        if (rv != APR_SUCCESS)
        {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, args->vhost, "port acquirer: h3_socket_open failed, giving up");
            break;
        }
        if (child_stopping)
        {
            release_port(udp_fd);
            break;
        }
        if (h3_io_listen_start(args->pool, args->vhost, args->conf, udp_fd) != APR_SUCCESS)
        {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, args->vhost, "port acquirer: h3_io_listen_start failed");
            release_port(udp_fd);
            break;
        }
        ap_log_error(APLOG_MARK, APLOG_INFO, 0, args->vhost, "port acquirer: pid=%d acquired QUIC port after retrying", h3_getpid());
        break;
    }
    apr_atomic_set32(&port_acquire_running, 0);
    return NULL;
}

static h3_server_conf* find_h3_server(server_rec* s, server_rec** out_server)
{
    h3_server_conf* conf = NULL;
    server_rec* current = s;
    while (current)
    {
        h3_server_conf* tmp = ap_get_module_config(current->module_config, &http3_module);
        /* httpd prepends virtual hosts: the last match is the first one defined, mod_ssl's default. */
        if (tmp && tmp->ssl_ctx)
        {
            conf = tmp;
            *out_server = current;
        }
        current = current->next;
    }
    if (conf)
    {
        conf->host_port = get_server_port(*out_server);
    }
    return conf;
}

/* The threads must be gone before the child pool they run from is
 * destroyed, and before exit() runs OpenSSL's cleanup under them. Most
 * MPMs stop them through the child_stopping hook, but prefork skips that
 * hook when a child exits from a signal handler. */
static apr_status_t child_pool_cleanup(void* data H3_UNUSED)
{
    h3_c1_child_stopping(NULL, 0);
    return APR_SUCCESS;
}

void h3_child_init(apr_pool_t* pchild, server_rec* s)
{
    server_rec* vhost = NULL;
    h3_server_conf* conf = find_h3_server(s, &vhost);
    apr_pool_t* pool = NULL;
    int udp_fd = -1;
    apr_status_t rv;
    if (!conf)
    {
        ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, s, "h3_child_init: no H3 cert/key configured, skipping");
        return;
    }
    if (!conf->quic_addr)
    {
        return; /* refused in post_config, which logged why */
    }
    apr_pool_pre_cleanup_register(pchild, NULL, child_pool_cleanup);
    if (h3_thread_safe_pool_create(pchild, "h3_child", &pool) != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, vhost, "h3_child_init: could not create the HTTP/3 pool");
        return;
    }

    rv = acquire_port(pool, vhost, conf, &udp_fd);
    if (rv == APR_EAGAIN)
    {
        struct port_acquire_args* args = apr_palloc(pool, sizeof(*args));
        apr_threadattr_t* attr = NULL;
        ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, vhost, "h3_child_init: pid=%d port already owned, will keep retrying in background", h3_getpid());
        args->pool = pool;
        args->vhost = vhost;
        args->conf = conf;
        if (apr_threadattr_create(&attr, pool) != APR_SUCCESS || apr_threadattr_detach_set(attr, 1) != APR_SUCCESS)
        {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, vhost, "h3_child_init: failed to create thread attributes");
        }
        else
        {
            apr_thread_t* thd = NULL;
            apr_atomic_set32(&port_acquire_running, 1);
            if (apr_thread_create(&thd, attr, port_acquire_thread_fn, args, pool) != APR_SUCCESS)
            {
                ap_log_error(APLOG_MARK, APLOG_ERR, 0, vhost, "h3_child_init: failed to start port acquirer thread");
                apr_atomic_set32(&port_acquire_running, 0);
            }
        }
        return;
    }
    if (rv != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, vhost, "h3_child_init: h3_socket_open failed");
        return;
    }
    if (h3_io_listen_start(pool, vhost, conf, udp_fd) != APR_SUCCESS)
    {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, vhost, "h3_child_init: h3_io_listen_start failed");
        release_port(udp_fd);
    }
}

#define H3_SECRET_KEY "mod_http3.secret"
#define H3_SECRET_LEN 32

const unsigned char* h3_server_secret(server_rec* s)
{
    void* secret = NULL;
    apr_pool_userdata_get(&secret, H3_SECRET_KEY, s->process->pool);
    return secret;
}

int h3_server_buckets(server_rec* s)
{
#ifdef __linux__
    h3_parent_socket* ps = parent_socket(s);
    return ps && ps->n > 1 ? ps->n : 1;
#else
    (void)s;
    return 1;
#endif
}

int h3_server_route_bucket(server_rec* s)
{
#ifdef __linux__
    h3_parent_socket* ps = parent_socket(s);
    return ps && ps->routed ? child_bucket : -1;
#else
    (void)s;
    return -1;
#endif
}

void h3_server_post_config(apr_pool_t* p, server_rec* s)
{
    if (!h3_server_secret(s))
    {
        unsigned char* secret = apr_palloc(s->process->pool, H3_SECRET_LEN);
        if (apr_generate_random_bytes(secret, H3_SECRET_LEN) == APR_SUCCESS)
        {
            apr_pool_userdata_set(secret, H3_SECRET_KEY, apr_pool_cleanup_null, s->process->pool);
        }
    }
    server_rec* vhost = NULL;
    h3_server_conf* conf = find_h3_server(s, &vhost);
    apr_sockaddr_t* quic_addr = NULL;
    if (conf)
    {
        h3_status_post_config(s, conf);
        apr_status_t rv = choose_quic_addr(p, conf->host_port, conf->h3_port, &quic_addr);
        if (rv != APR_SUCCESS)
        {
            /* Binding the wildcard instead would serve addresses httpd was told not to. */
            if (rv == APR_EINVAL)
            {
                ap_log_error(APLOG_MARK, APLOG_ERR, 0, vhost, "mod_http3: Listen gives the HTTP/3 host several addresses, which one QUIC socket cannot serve alone; HTTP/3 is not started");
            }
            else
            {
                ap_log_error(APLOG_MARK, APLOG_ERR, rv, vhost, "mod_http3: no address for the QUIC socket on port %d; HTTP/3 is not started", (int)conf->h3_port);
            }
            quic_addr = NULL;
            conf = NULL;
        }
        /* Every HTTP/3 host is served by the one QUIC socket; a NULL address
         * keeps Alt-Svc off for all of them. */
        for (server_rec* cur = s; cur; cur = cur->next)
        {
            h3_server_conf* hc = ap_get_module_config(cur->module_config, &http3_module);
            if (hc && hc->ssl_ctx)
            {
                hc->quic_addr = quic_addr;
            }
        }
    }
#ifdef __linux__
    h3_parent_socket* ps = parent_socket(s);
    if (!ps)
    {
        ps = apr_pcalloc(s->process->pool, sizeof(*ps));
        apr_pool_userdata_set(ps, "mod_http3.parent_socket", apr_pool_cleanup_null, s->process->pool);
    }
    int n = listen_buckets();
    /* ponytail: a new address, port or bucket count binds again. An old single socket without SO_REUSEPORT blocks this until its children stop. */
    if (ps->n && (!conf || conf->h3_port != ps->port || n != ps->n || !same_addr(ps->addr, quic_addr)))
    {
        apr_pool_destroy(ps->pool); /* closes the old sockets */
        ps->pool = NULL;
        ps->addr = NULL;
        ps->n = 0;
        ps->routed = 0;
    }
    if (!conf || ps->n)
    {
        return;
    }
    int ok = apr_pool_create(&ps->pool, s->process->pool) == APR_SUCCESS;
    if (ok)
    {
        ps->fds = apr_palloc(ps->pool, sizeof(int) * (size_t)n);
        /* The sockets outlive this configuration, so bind them with a copy
         * that lives in their pool. */
        ok = apr_sockaddr_info_copy(&ps->addr, quic_addr, ps->pool) == APR_SUCCESS;
    }
    for (int i = 0; ok && i < n; i++)
    {
        ok = h3_socket_open(ps->addr, conf->h3_socket_buffer_size, ps->pool, n > 1, &ps->fds[i]) == APR_SUCCESS;
    }
    if (!ok)
    {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, vhost, "mod_http3: binding UDP port %d before the privilege drop failed; the children bind it themselves", (int)conf->h3_port);
        if (ps->pool)
        {
            apr_pool_destroy(ps->pool);
        }
        ps->pool = NULL;
        ps->addr = NULL;
        return;
    }
    ps->n = n;
    ps->port = conf->h3_port;
    if (n > 1)
    {
        char err[128];
        ps->routed = h3_socket_route_by_cid(ps->fds, n, err, sizeof(err));
        if (ps->routed)
        {
            ap_log_error(APLOG_MARK, APLOG_INFO, 0, vhost, "mod_http3: %d QUIC sockets, packets routed by connection ID", n);
        }
        else
        {
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, vhost, "mod_http3: QUIC routing by connection ID is off (%s); clients get disable_active_migration", err);
        }
    }
#else
    (void)s;
#endif
}

void h3_c1_child_stopping(apr_pool_t* p H3_UNUSED, int graceful)
{
    ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, NULL, "mod_http3: child stopping (graceful=%d)", graceful);
    child_stopping = 1;
    while (apr_atomic_read32(&port_acquire_running))
    {
        apr_sleep(apr_time_from_msec(5));
    }
    if (graceful)
    {
        h3_io_listen_drain(child_h3_io);
        return;
    }
    h3_io_listen_stop(child_h3_io);
}

#if H3_DEVEL

void h3_c1_child_stopped(apr_pool_t* p H3_UNUSED, int graceful)
{
    ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, NULL, "mod_http3: child stopped (graceful=%d)", graceful);
    h3_io_listen_stop(child_h3_io);
}

#endif
