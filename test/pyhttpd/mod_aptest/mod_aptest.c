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

#include <apr_optional.h>
#include <apr_optional_hooks.h>
#include <apr_strings.h>
#include <apr_want.h>

#include <httpd.h>
#include <http_core.h>
#include <http_protocol.h>
#include <http_request.h>
#include <http_log.h>

static void aptest_hooks(apr_pool_t *pool);

AP_DECLARE_MODULE(aptest) = {
    STANDARD20_MODULE_STUFF,
    NULL, /* func to create per dir config */
    NULL,  /* func to merge per dir config */
    NULL, /* func to create per server config */
    NULL,  /* func to merge per server config */
    NULL,              /* command handlers */
    aptest_hooks,
#if defined(AP_MODULE_FLAG_NONE)
    AP_MODULE_FLAG_ALWAYS_MERGE
#endif
};


static int aptest_post_read_request(request_rec *r)
{
    const char *test_name = apr_table_get(r->headers_in, "AP-Test-Name");
    if (test_name) {
        ap_log_rerror(APLOG_MARK, APLOG_INFO, 0, r, "test[%s]: %s",
                      test_name, r->the_request);
    }
    return DECLINED;
}

/*
 * Register the methods named in an "AP-Test-Allow-Methods" request header
 * via ap_allow_methods(), so a test can check how they are reflected in the
 * Allow response header.
 */
static int aptest_allow_methods(request_rec *r)
{
    const char *methods = apr_table_get(r->headers_in, "AP-Test-Allow-Methods");
    char *list, *name, *last;

    if (methods == NULL) {
        return DECLINED;
    }

    list = apr_pstrdup(r->pool, methods);
    for (name = apr_strtok(list, ", ", &last); name != NULL;
         name = apr_strtok(NULL, ", ", &last)) {
        ap_allow_methods(r, MERGE_ALLOW, name, NULL);
    }

    return DECLINED;
}

#if AP_MODULE_MAGIC_AT_LEAST(20211221, 40)
/*
 * Hook get_htaccess_config. Depending on the value of the "AP-Test-Htaccess"
 * header, return:
 *
 *   (not set): AP_DECLINED
 *     "empty": APR_SUCCESS + an empty conf
 *     "valid": APR_SUCCESS + a conf with `Header set X-Via-Hook on`
 *   "invalid": APR_EGENERAL + errmsg set
 *      (else): APR_EACCES
 */
static apr_status_t aptest_get_htaccess_config(request_rec *r,
                                               cmd_parms *parms,
                                               const char *access_name,
                                               ap_conf_vector_t **conf,
                                               const char **full_name,
                                               const char **errmsg)
{
    const char *result = apr_table_get(r->headers_in, "AP-Test-Htaccess");
    ap_directive_t *directive;

    if (result == NULL) {
        return AP_DECLINED;
    }

    *full_name = "aptest-htaccess";
    if (!strcmp(result, "empty")) {
        *conf = ap_create_per_dir_config(r->pool);
        return APR_SUCCESS;
    }
    if (!strcmp(result, "valid")) {
        directive = apr_pcalloc(r->pool, sizeof(*directive));
        directive->directive = "Header";
        directive->args = "set X-Via-Hook on";
        directive->filename = *full_name;
        *conf = ap_create_per_dir_config(r->pool);
        *errmsg = ap_walk_config(directive, parms, *conf);
        return *errmsg ? APR_EGENERAL : APR_SUCCESS;
    }
    if (!strcmp(result, "invalid")) {
        *errmsg = "aptest error";
        return APR_EGENERAL;
    }
    return APR_EACCES;
}
#endif

/*
 * Handler "aptest-getline-echo": echo the request body back, reading it
 * with AP_MODE_GETLINE rather than AP_MODE_READBYTES.  The Content-Length
 * request header left once the body has been read, if any, is returned in
 * an "AP-Test-Content-Length" response header.
 */
static int aptest_getline_echo(request_rec *r)
{
    apr_bucket_brigade *bb, *body;
    const char *clen;
    char *data;
    apr_size_t len;
    apr_status_t rv;
    int seen_eos = 0;

    if (strcmp(r->handler, "aptest-getline-echo")) {
        return DECLINED;
    }

    bb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
    body = apr_brigade_create(r->pool, r->connection->bucket_alloc);
    while (!seen_eos) {
        rv = ap_get_brigade(r->input_filters, bb, AP_MODE_GETLINE,
                            APR_BLOCK_READ, HUGE_STRING_LEN);
        if (rv != APR_SUCCESS) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r,
                          "aptest-getline-echo: reading body failed");
            return ap_map_http_request_error(rv, HTTP_BAD_REQUEST);
        }
        if (!APR_BRIGADE_EMPTY(bb)
            && APR_BUCKET_IS_EOS(APR_BRIGADE_LAST(bb))) {
            seen_eos = 1;
        }
        rv = apr_brigade_pflatten(bb, &data, &len, r->pool);
        if (rv == APR_SUCCESS) {
            rv = apr_brigade_write(body, NULL, NULL, data, len);
        }
        if (rv != APR_SUCCESS) {
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        apr_brigade_cleanup(bb);
    }

    clen = apr_table_get(r->headers_in, "Content-Length");
    if (clen) {
        apr_table_setn(r->headers_out, "AP-Test-Content-Length", clen);
    }
    ap_set_content_type(r, "text/plain");
    if (apr_brigade_pflatten(body, &data, &len, r->pool) != APR_SUCCESS) {
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    ap_rwrite(data, len, r);

    return OK;
}

/*
 * Handler "aptest-pool-probe": return how many bytes something else took
 * from the process pool since mod_watchdog started its threads in this
 * child, and from pconf since the end of child_init (other modules' own
 * child_init legitimately use it), or since the last probe.  A pool moving
 * to another block shows as a negative or very large value.  The probe
 * uses both pools without a lock, so it must not run where others use them:
 * it is only set up when the config has "Define APTEST_POOL_PROBE".
 *
 * A mark is a zero-size allocation, which takes nothing (but under valgrind):
 * a real one moves the pool on to another block when its block is full.
 *
 * With mod_proxy_hcheck loaded, it also tells how many bytes were taken from
 * the main server's own pool of mod_proxy_hcheck (where its watchdog creates
 * the health check workers) since mod_watchdog started its threads, or since
 * the last probe.
 */
#if !APR_POOL_DEBUG
static char *pconf_mark, *process_mark, *hcheck_mark;
static apr_pool_t *hcheck_pool;

static void aptest_child_init_process(apr_pool_t *pchild, server_rec *s)
{
    if (ap_exists_config_define("APTEST_POOL_PROBE")) {
        module *m = ap_find_linked_module("mod_proxy_hcheck.c");

        process_mark = apr_palloc(s->process->pool, 0);
        if (m) {
            /* The pool is the first member of mod_proxy_hcheck's server
             * config.
             */
            void *ctx = ap_get_module_config(s->module_config, m);

            hcheck_pool = *(apr_pool_t **)ctx;
            hcheck_mark = apr_palloc(hcheck_pool, 0);
        }
    }
}

static void aptest_child_init_pconf(apr_pool_t *pchild, server_rec *s)
{
    if (ap_exists_config_define("APTEST_POOL_PROBE")) {
        pconf_mark = apr_palloc(s->process->pconf, 0);
    }
}

static apr_int64_t aptest_pool_delta(apr_pool_t *p, char **last)
{
    char *mark = apr_palloc(p, 0);
    apr_int64_t delta = (apr_int64_t)(apr_uintptr_t)mark
                        - (apr_int64_t)(apr_uintptr_t)*last;

    *last = mark;
    return delta;
}
#endif

static int aptest_pool_probe(request_rec *r)
{
#if !APR_POOL_DEBUG
    apr_int64_t pconf, process;
    char hcheck[32] = "";
#endif

    if (strcmp(r->handler, "aptest-pool-probe")) {
        return DECLINED;
    }
#if APR_POOL_DEBUG
    /* Every allocation is a separate block: nothing to measure. */
    return HTTP_NOT_IMPLEMENTED;
#else
    if (!pconf_mark || !process_mark) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "aptest-pool-probe: no Define APTEST_POOL_PROBE");
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    pconf = aptest_pool_delta(r->server->process->pconf, &pconf_mark);
    process = aptest_pool_delta(r->server->process->pool, &process_mark);
    if (hcheck_pool) {
        apr_snprintf(hcheck, sizeof hcheck, " hcheck=%" APR_INT64_T_FMT,
                     aptest_pool_delta(hcheck_pool, &hcheck_mark));
    }
    ap_log_rerror(APLOG_MARK, APLOG_NOTICE, 0, r,
                  "aptest-pool-probe: pconf=%" APR_INT64_T_FMT
                  " process=%" APR_INT64_T_FMT "%s", pconf, process, hcheck);
    ap_set_content_type(r, "text/plain");
    ap_rprintf(r, "pconf=%" APR_INT64_T_FMT " process=%" APR_INT64_T_FMT
               "%s\n", pconf, process, hcheck);
    return OK;
#endif
}

/* Install this module into the apache2 infrastructure.
 */
static void aptest_hooks(apr_pool_t *pool)
{
#if !APR_POOL_DEBUG
    /* The watchdog threads start in mod_watchdog's child_init. */
    static const char * const before_watchdog[] = { "mod_watchdog.c", NULL };
#endif

    ap_log_perror(APLOG_MARK, APLOG_TRACE1, 0, pool,
                  "installing hooks and handlers");

    /* test case monitoring */
    ap_hook_post_read_request(aptest_post_read_request, NULL,
                              NULL, APR_HOOK_MIDDLE);
    ap_hook_fixups(aptest_allow_methods, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_handler(aptest_getline_echo, NULL, NULL, APR_HOOK_MIDDLE);
#if AP_MODULE_MAGIC_AT_LEAST(20211221, 40)
    ap_hook_get_htaccess_config(aptest_get_htaccess_config, NULL, NULL,
                                APR_HOOK_MIDDLE);
#endif
#if !APR_POOL_DEBUG
    ap_hook_child_init(aptest_child_init_process, NULL, before_watchdog,
                       APR_HOOK_REALLY_LAST);
    ap_hook_child_init(aptest_child_init_pconf, NULL, NULL,
                       APR_HOOK_REALLY_LAST);
#endif
    ap_hook_handler(aptest_pool_probe, NULL, NULL, APR_HOOK_MIDDLE);

}

