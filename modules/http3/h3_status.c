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

#include <ap_mpm.h>
#include <http_log.h>
#include <http_protocol.h>
#include <scoreboard.h>
#include <util_script.h>

#include <mod_status.h>

#include <apr_shm.h>
#include <apr_strings.h>

#include "h3.h"
#include "h3_config.h"
#include "h3_os.h"
#include "h3_status.h"

#ifndef _WIN32
    #include <errno.h>
    #include <signal.h>
#endif

#define H3_STATUS_KEY "mod_http3.status"

typedef struct
{
    apr_size_t size;
    apr_uint32_t nchildren;
    apr_uint32_t nrequests; /* per child */
    apr_time_t since;
    /* Of children that are gone. */
    volatile apr_uint64_t total_connections;
    volatile apr_uint64_t total_streams;
    volatile apr_uint64_t total_requests;
    volatile apr_uint64_t bytes_read;
    volatile apr_uint64_t bytes_written;
} h3_status_shared;

typedef struct
{
    apr_uint32_t active_connections;
    apr_uint32_t active_requests;
    apr_uint64_t total_connections;
    apr_uint64_t total_streams;
    apr_uint64_t total_requests;
    apr_uint64_t bytes_read;
    apr_uint64_t bytes_written;
} h3_status_sum;

/* Set in the parent, inherited by the children. */
static h3_status_shared* shared = NULL;

/* APR_ALIGN_DEFAULT() for sizes, without its signed mask. */
static apr_size_t aligned(apr_size_t size)
{
    return (size + 7) & ~(apr_size_t)7;
}

static apr_size_t child_size(apr_uint32_t nrequests)
{
    return aligned(offsetof(h3_status_child, requests) + nrequests * sizeof(h3_status_request));
}

static h3_status_child* child_at(h3_status_shared* sh, apr_uint32_t i)
{
    return (h3_status_child*)((char*)sh + aligned(sizeof(*sh)) + i * child_size(sh->nrequests));
}

/* A child that crashed leaves its place behind. */
static int is_running(apr_uint32_t pid)
{
#ifdef _WIN32
    (void)pid;
    return 1;
#else
    return kill((pid_t)pid, 0) == 0 || errno != ESRCH;
#endif
}

/* Move the totals of a child that is gone to those of the server. */
static void retire(h3_status_shared* sh, h3_status_child* child)
{
    apr_atomic_add64(&sh->total_connections, apr_atomic_xchg64(&child->total_connections, 0));
    apr_atomic_add64(&sh->total_streams, apr_atomic_xchg64(&child->total_streams, 0));
    apr_atomic_add64(&sh->total_requests, apr_atomic_xchg64(&child->total_requests, 0));
    apr_atomic_add64(&sh->bytes_read, apr_atomic_xchg64(&child->bytes_read, 0));
    apr_atomic_add64(&sh->bytes_written, apr_atomic_xchg64(&child->bytes_written, 0));
    apr_atomic_set32(&child->active_connections, 0);
    apr_atomic_set32(&child->active_requests, 0);
    for (apr_uint32_t i = 0; i < sh->nrequests; i++)
    {
        apr_atomic_set32(&child->requests[i].state, 0);
    }
}

static void sum_up(h3_status_shared* sh, h3_status_sum* sum)
{
    memset(sum, 0, sizeof(*sum));
    if (!sh)
    {
        return;
    }
    sum->total_connections = apr_atomic_read64(&sh->total_connections);
    sum->total_streams = apr_atomic_read64(&sh->total_streams);
    sum->total_requests = apr_atomic_read64(&sh->total_requests);
    sum->bytes_read = apr_atomic_read64(&sh->bytes_read);
    sum->bytes_written = apr_atomic_read64(&sh->bytes_written);
    for (apr_uint32_t i = 0; i < sh->nchildren; i++)
    {
        h3_status_child* child = child_at(sh, i);
        apr_uint32_t pid = apr_atomic_read32(&child->pid);
        if (!pid)
        {
            continue;
        }
        sum->total_connections += apr_atomic_read64(&child->total_connections);
        sum->total_streams += apr_atomic_read64(&child->total_streams);
        sum->total_requests += apr_atomic_read64(&child->total_requests);
        sum->bytes_read += apr_atomic_read64(&child->bytes_read);
        sum->bytes_written += apr_atomic_read64(&child->bytes_written);
        if (is_running(pid))
        {
            sum->active_connections += apr_atomic_read32(&child->active_connections);
            sum->active_requests += apr_atomic_read32(&child->active_requests);
        }
    }
}

void h3_status_post_config(server_rec* s, const h3_server_conf* conf)
{
    void* old = NULL;
    int limit = 1;
    ap_mpm_query(AP_MPMQ_HARD_LIMIT_DAEMONS, &limit);
    apr_uint32_t nchildren = limit < 1 ? 1 : (apr_uint32_t)limit;
    apr_uint32_t nrequests = conf->h3_max_workers < 1 ? 1 : (apr_uint32_t)conf->h3_max_workers;

    apr_pool_userdata_get(&old, H3_STATUS_KEY, s->process->pool);
    shared = old;
    if (shared && shared->nchildren >= nchildren && shared->nrequests >= nrequests)
    {
        return;
    }

    apr_shm_t* shm = NULL;
    apr_size_t size = aligned(sizeof(h3_status_shared)) + nchildren * child_size(nrequests);
    apr_status_t rv = apr_shm_create(&shm, size, NULL, s->process->pool);
    if (rv != APR_SUCCESS)
    {
        /* Where this is not supported the one child shows what it serves itself. */
        ap_log_error(APLOG_MARK, APLOG_INFO, rv, s, APLOGNO() "mod_http3: no shared memory for the status of HTTP/3");
        return;
    }
    h3_status_shared* sh = apr_shm_baseaddr_get(shm);
    memset(sh, 0, size);
    sh->size = size;
    sh->nchildren = nchildren;
    sh->nrequests = nrequests;
    sh->since = apr_time_now();
    if (shared)
    {
        /* Children still using the old one finish unseen. */
        h3_status_sum sum;
        sum_up(shared, &sum);
        sh->since = shared->since;
        sh->total_connections = sum.total_connections;
        sh->total_streams = sum.total_streams;
        sh->total_requests = sum.total_requests;
        sh->bytes_read = sum.bytes_read;
        sh->bytes_written = sum.bytes_written;
    }
    shared = sh;
    apr_pool_userdata_setn(sh, H3_STATUS_KEY, apr_pool_cleanup_null, s->process->pool);
}

h3_status_child* h3_status_child_acquire(apr_pool_t* p)
{
    apr_uint32_t me = (apr_uint32_t)h3_getpid();
    for (apr_uint32_t i = 0; shared && i < shared->nchildren; i++)
    {
        h3_status_child* child = child_at(shared, i);
        apr_uint32_t pid = apr_atomic_read32(&child->pid);
        if ((!pid || pid == me || !is_running(pid)) && apr_atomic_cas32(&child->pid, me, pid) == pid)
        {
            retire(shared, child);
            return child;
        }
    }
    if (!shared)
    {
        h3_status_shared* sh = apr_pcalloc(p, aligned(sizeof(*sh)) + child_size(H3_MAX_WORKERS_DEFAULT));
        sh->nchildren = 1;
        sh->nrequests = H3_MAX_WORKERS_DEFAULT;
        sh->since = apr_time_now();
        shared = sh;
        child_at(sh, 0)->pid = me;
        return child_at(sh, 0);
    }
    return apr_pcalloc(p, child_size(shared->nrequests));
}

void h3_status_child_release(h3_status_child* child)
{
    if (shared && (char*)child >= (char*)shared && (char*)child < (char*)shared + shared->size)
    {
        retire(shared, child);
        apr_atomic_set32(&child->pid, 0);
    }
}

/* As in the scoreboard: a password in a proxied URL is not for everyone. */
static void copy_request(char* buf, apr_size_t len, request_rec* r)
{
    const char* line = r->the_request ? r->the_request : "";
    if (r->parsed_uri.password)
    {
        line = apr_pstrcat(r->pool, r->method, " ", apr_uri_unparse(r->pool, &r->parsed_uri, APR_URI_UNP_OMITPASSWORD), " ", r->protocol, NULL);
    }
    apr_cpystrn(buf, line, len);
}

int h3_status_request_begin(h3_status_child* child, request_rec* r)
{
    if (!ap_extended_status)
    {
        return -1;
    }
    for (apr_uint32_t i = 0; i < shared->nrequests; i++)
    {
        h3_status_request* req = &child->requests[i];
        if (apr_atomic_cas32(&req->state, 1, 0) == 0)
        {
            req->started = r->request_time;
            apr_cpystrn(req->client, r->useragent_ip ? r->useragent_ip : "", sizeof(req->client));
            apr_snprintf(req->vhost, sizeof(req->vhost), "%s:%d", r->server->server_hostname ? r->server->server_hostname : "", (int)r->connection->local_addr->port);
            copy_request(req->request, sizeof(req->request), r);
            apr_atomic_set32(&req->state, 2);
            return (int)i;
        }
    }
    return -1;
}

void h3_status_request_end(h3_status_child* child, int slot)
{
    if (slot >= 0)
    {
        apr_atomic_set32(&child->requests[slot].state, 0);
    }
}

/* Copy a listed request, which its child may finish at any time. */
static int read_request(const h3_status_request* from, h3_status_request* to)
{
    if (apr_atomic_read32((volatile apr_uint32_t*)&from->state) != 2)
    {
        return 0;
    }
    memcpy(to, (const void*)from, sizeof(*to));
    to->client[sizeof(to->client) - 1] = '\0';
    to->vhost[sizeof(to->vhost) - 1] = '\0';
    to->request[sizeof(to->request) - 1] = '\0';
    return apr_atomic_read32((volatile apr_uint32_t*)&from->state) == 2;
}

static void list_requests(request_rec* r)
{
    apr_time_t now = apr_time_now();
    ap_rputs("\n<table border=\"0\"><tr><th>PID</th><th>SS</th><th>Client</th><th>VHost</th><th>Request</th></tr>\n", r);
    for (apr_uint32_t i = 0; i < shared->nchildren; i++)
    {
        h3_status_child* child = child_at(shared, i);
        apr_uint32_t pid = apr_atomic_read32(&child->pid);
        if (!pid || !is_running(pid))
        {
            continue;
        }
        for (apr_uint32_t j = 0; j < shared->nrequests; j++)
        {
            h3_status_request req;
            if (!read_request(&child->requests[j], &req))
            {
                continue;
            }
            apr_time_t age = now > req.started ? now - req.started : 0;
            ap_rprintf(r, "<tr><td>%u</td><td>%" APR_TIME_T_FMT "</td><td>%s</td><td nowrap>%s</td><td nowrap>%s</td></tr>\n",
                       pid, apr_time_sec(age), ap_escape_html(r->pool, req.client), ap_escape_html(r->pool, req.vhost),
                       ap_escape_html(r->pool, ap_escape_logitem(r->pool, req.request)));
        }
    }
    ap_rputs("</table>\n", r);
}

int h3_status_hook(request_rec* r, int flags)
{
    if (!shared)
    {
        return DECLINED;
    }
    h3_status_sum sum;
    sum_up(shared, &sum);
    if (flags & AP_STATUS_SHORT)
    {
        ap_rprintf(r,
                   "H3ActiveConnections: %u\n"
                   "H3ActiveRequests: %u\n"
                   "H3TotalConnections: %" APR_UINT64_T_FMT "\n"
                   "H3TotalRequests: %" APR_UINT64_T_FMT "\n"
                   "H3BytesReceived: %" APR_UINT64_T_FMT "\n"
                   "H3BytesSent: %" APR_UINT64_T_FMT "\n",
                   sum.active_connections, sum.active_requests, sum.total_connections, sum.total_requests, sum.bytes_read, sum.bytes_written);
        return OK;
    }
    char in[5];
    char out[5];
    ap_rputs("<hr />\n<h2>HTTP/3</h2>\n<dl>", r);
    ap_rprintf(r, "<dt>%u connections, %u requests currently being processed</dt>\n", sum.active_connections, sum.active_requests);
    ap_rprintf(r, "<dt>Total: %" APR_UINT64_T_FMT " connections, %" APR_UINT64_T_FMT " requests, %sB received, %sB sent since %s</dt>\n",
               sum.total_connections, sum.total_requests, apr_strfsize((apr_off_t)sum.bytes_read, in), apr_strfsize((apr_off_t)sum.bytes_written, out),
               ap_ht_time(r->pool, shared->since, "%A, %d-%b-%Y %H:%M:%S %Z", 0));
    ap_rputs("</dl>\n", r);
    if ((flags & AP_STATUS_EXTENDED) && !(flags & AP_STATUS_NOTABLE) && sum.active_requests)
    {
        list_requests(r);
    }
    return OK;
}

int h3_status_handler(request_rec* r)
{
    if (strcmp(r->handler, "http3-status"))
    {
        return DECLINED;
    }
    if (r->method_number != M_GET)
    {
        return DECLINED;
    }

    ap_set_content_type(r, "application/json");

    if (!shared)
    {
        ap_rputs("{\"error\": \"HTTP/3 not enabled or initialized\"}\n", r);
        return OK;
    }

    h3_status_sum sum;
    sum_up(shared, &sum);
    /* live_workers counts connections; the name is kept for those who read it. */
    ap_rprintf(r,
               "{\n"
               "  \"live_workers\": %u,\n"
               "  \"active_requests\": %u,\n"
               "  \"total_connections\": %" APR_UINT64_T_FMT ",\n"
               "  \"total_streams\": %" APR_UINT64_T_FMT ",\n"
               "  \"total_requests\": %" APR_UINT64_T_FMT ",\n"
               "  \"total_bytes_read\": %" APR_UINT64_T_FMT ",\n"
               "  \"total_bytes_written\": %" APR_UINT64_T_FMT "\n"
               "}\n",
               sum.active_connections, sum.active_requests, sum.total_connections, sum.total_streams, sum.total_requests, sum.bytes_read, sum.bytes_written);
    return OK;
}
