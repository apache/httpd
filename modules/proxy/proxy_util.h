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

#ifndef PROXY_UTIL_H_
#define PROXY_UTIL_H_

/**
 * @file  proxy_util.h
 * @brief Internal interfaces private to mod_proxy.
 *
 * @defgroup MOD_PROXY_PRIVATE Private
 * @ingroup MOD_PROXY
 * @{
 */

PROXY_DECLARE(int) ap_proxy_is_ipaddr(struct dirconn_entry *This, apr_pool_t *p);
PROXY_DECLARE(int) ap_proxy_is_domainname(struct dirconn_entry *This, apr_pool_t *p);
PROXY_DECLARE(int) ap_proxy_is_hostname(struct dirconn_entry *This, apr_pool_t *p);
PROXY_DECLARE(int) ap_proxy_is_word(struct dirconn_entry *This, apr_pool_t *p);

/*
 * The workers array of a balancer that can grow changes at run time, under the
 * balancer's thread lock (balancer_add_worker(), ap_proxy_sync_balancer()):
 * walk it holding that lock. The array of an ungrowable balancer never
 * changes, and is walked without it.
 */
#if APR_HAS_THREADS
#define PROXY_WORKERS_LOCK(b)   ((b)->ungrowable ? APR_SUCCESS : \
                                 PROXY_THREAD_LOCK(b))
#define PROXY_WORKERS_UNLOCK(b) ((b)->ungrowable ? APR_SUCCESS : \
                                 PROXY_THREAD_UNLOCK(b))
#else
#define PROXY_WORKERS_LOCK(b)   PROXY_THREAD_LOCK(b)
#define PROXY_WORKERS_UNLOCK(b) PROXY_THREAD_UNLOCK(b)
#endif

/**
 * The workers of a balancer to walk, for a walk that does not hold the
 * balancer's lock throughout (e.g. one that writes the response).
 * @param balancer the balancer
 * @param p        pool to allocate the copy from
 * @return         the balancer's workers array itself when no worker can be
 *                 added to it, else a copy taken under the balancer's thread
 *                 lock, not held across I/O; to be read only. The workers
 *                 live as long as the configuration.
 */
PROXY_DECLARE(const apr_array_header_t *) ap_proxy_balancer_snap_workers(proxy_balancer *balancer,
                                                                         apr_pool_t *p);

/**
 * Add to a table every value of another one: apr_table_add() of each, so that
 * repeated headers (e.g. Set-Cookie or WWW-Authenticate) are all kept.
 * @param dst the table to add to
 * @param src the table to take the values from
 * @param key only the values of this key, or all of them when NULL
 * @return    the number of values added
 */
PROXY_DECLARE(int) ap_proxy_table_add_all(apr_table_t *dst, const apr_table_t *src, const char *key);

/**
 * Restore r->err_headers_out to the entries of a copy taken earlier, in place:
 * the original table is cleared and filled again, since it can be shared with
 * another request (an ErrorDocument's, after an internal redirect).
 * @param r     the request
 * @param orig  the table r->err_headers_out was before the copy was taken
 * @param saved the copy, whose entries become those of orig
 */
PROXY_DECLARE(void) ap_proxy_restore_err_headers(request_rec *r, apr_table_t *orig, const apr_table_t *saved);

/**
 * Keep the challenges of a 401 that ProxyErrorOverride handles: the response
 * headers of the backend are not sent with the error response, but the
 * error headers are. Copy every WWW-Authenticate header of r->headers_out to
 * r->err_headers_out (replacing the ones it holds), for the callers to use
 * once they know the status is overridden and is a 401.
 * @param r the request
 * @return  the number of headers copied; when none, the origin server sent
 *          the 401 without a challenge (logged at debug level)
 */
PROXY_DECLARE(int) ap_proxy_keep_challenges(request_rec *r);

/**
 * Strip RFC 9110 sections 7.6.1 and 11.7 hop-by-hop and proxy-only headers
 * from a backend response: Proxy-Connection, Connection and every header
 * field named in Connection, plus Keep-Alive, Proxy-Authenticate,
 * Proxy-Authentication-Info, Proxy-Authorization, TE, Trailer, and Upgrade.
 * Both headers and (when non-NULL) err_headers are scanned for Connection
 * options and stripped.
 * @param r           the request
 * @param headers     primary response headers table (usually r->headers_out)
 * @param err_headers secondary response headers table (e.g. backend headers
 *                    captured for r->err_headers_out), or NULL
 * @return            -1 on a malformed Connection header, 1 if "close" was
 *                    present in Connection, 0 otherwise
 */
PROXY_DECLARE(int) ap_proxy_clear_response_hop_by_hop(request_rec *r,
                                                      apr_table_t *headers,
                                                      apr_table_t *err_headers);

extern PROXY_DECLARE_DATA int proxy_lb_workers;
extern PROXY_DECLARE_DATA const apr_strmatch_pattern *ap_proxy_strmatch_path;
extern PROXY_DECLARE_DATA const apr_strmatch_pattern *ap_proxy_strmatch_domain;

/**
 * Register optional functions declared within proxy_util.c.
 */
void proxy_util_register_hooks(apr_pool_t *p);

/**
 * Post-config initialization of what proxy_util.c owns (e.g. the mutex
 * serializing the definition, initialization and sync of the run-time
 * workers in each process), called from mod_proxy's post_config hook with
 * the same arguments.
 */
int proxy_util_post_config(apr_pool_t *pconf, apr_pool_t *plog,
                           apr_pool_t *ptemp, server_rec *main_s);

/*
 * Get the busy counter from the shared worker memory
 *
 * @param worker Pointer to the worker structure.
 * @return      apr_size_t value atomically read for the worker.
 */
PROXY_DECLARE(apr_size_t) ap_proxy_get_busy_count(proxy_worker *worker);

/*
 * Set the busy counter from the shared worker memory
 *
 * @param worker Pointer to the worker structure.
 * @param to value to set the busy counter.
 * @return      void
 */
PROXY_DECLARE(void) ap_proxy_set_busy_count(proxy_worker *worker, apr_size_t to);

/*
 * Needed by the lb modules.
 */
APR_DECLARE_OPTIONAL_FN(apr_size_t, proxy_get_busy_count,
                        (proxy_worker *worker));
APR_DECLARE_OPTIONAL_FN(void, proxy_set_busy_count,
                        (proxy_worker *worker, apr_size_t to));

/*
 * decrement the busy counter from the shared worker memory
 * note it is called by apr_pool_cleanup_register()
 * therfore the void * and apr_status_t.
 *
 * @param worker_ Pointer to the worker structure.
 * @return      apr_status_t returns APR_SUCCESS.
 */
PROXY_DECLARE(apr_status_t) ap_proxy_decrement_busy_count(void *worker_);

/*
 * increment the busy counter from the shared worker memory
 *
 * @param worker Pointer to the worker structure.
 * @return      void
 */
PROXY_DECLARE(void) ap_proxy_increment_busy_count(proxy_worker *worker);

/*
 * Timeout for a backend socket, worker overriding ProxyTimeout overriding
 * the server-wide Timeout.
 *
 * @param worker Worker the socket belongs to.
 * @param conf   The proxy's server config.
 * @param server The virtual host proxying the request.
 * @return      the timeout to use.
 */
PROXY_DECLARE(apr_interval_time_t) ap_proxy_worker_timeout(const proxy_worker *worker,
                                                           const proxy_server_conf *conf,
                                                           const server_rec *server);

/*
 * interpolate an env str in a configuration string
 *
 * @param r    current request
 * @param str  the string to interpolcate
 * @return     the interpolated string
 */
PROXY_DECLARE(const char *) ap_proxy_interpolate(request_rec *r,
                                                 const char *str);

/*
 * Canonicalize the URL in r->filename
 * @param r           current request
 * @return            OK or an HTTP_XXX error
 */
PROXY_DECLARE(int) ap_proxy_canon_url(request_rec *r);

/** @} */

#endif /* PROXY_UTIL_H_ */
