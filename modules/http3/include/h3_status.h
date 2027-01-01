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

#ifndef H3_STATUS_H
#define H3_STATUS_H

#include <httpd.h>

#include <apr_atomic.h>
#include <apr_pools.h>
#include <apr_time.h>

#include "h3_config.h"

/* What the children report to server-status and http3-status. It lives in
 * shared memory, as the child that answers is rarely the one that serves HTTP/3. */

/** A request that a worker is processing. */
typedef struct
{
    volatile apr_uint32_t state; /* 0 free, 1 being filled in, 2 valid */
    apr_time_t started;
    char client[64];
    char vhost[64];
    char request[128];
} h3_status_request;

/** The counters of one child. */
typedef struct
{
    volatile apr_uint32_t pid; /* 0: free */
    volatile apr_uint32_t active_connections;
    volatile apr_uint32_t active_requests;
    volatile apr_uint64_t total_connections;
    volatile apr_uint64_t total_streams;
    volatile apr_uint64_t total_requests;
    volatile apr_uint64_t bytes_read; /* stream data, without what QUIC adds */
    volatile apr_uint64_t bytes_written;
    h3_status_request requests[1]; /* H3MaxWorkers of them */
} h3_status_child;

/**
 * Create the shared memory, or keep that of the last configuration if it is
 * large enough: the counters survive a restart of the children.
 */
void h3_status_post_config(server_rec* s, const h3_server_conf* conf);

/**
 * The counters for this child.
 * @return Never NULL: memory of the child alone if no shared memory is left.
 */
h3_status_child* h3_status_child_acquire(apr_pool_t* p);

/** Add the counters of this child to the totals and give its place back. */
void h3_status_child_release(h3_status_child* child);

/**
 * List a request as being processed, with ExtendedStatus.
 * @return What h3_status_request_end() needs.
 */
int h3_status_request_begin(h3_status_child* child, request_rec* r);

/** Take a request off the list. @p r may be gone by now. */
void h3_status_request_end(h3_status_child* child, int slot);

/** The HTTP/3 part of server-status (the status_hook of mod_status). */
int h3_status_hook(request_rec* r, int flags);

/** The http3-status handler: the counters as JSON. */
int h3_status_handler(request_rec* r);

#endif /* H3_STATUS_H */
