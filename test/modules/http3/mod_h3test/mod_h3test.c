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

#include <apr_strings.h>
#include <apr_time.h>

#include <httpd.h>
#include <http_config.h>
#include <http_protocol.h>
#include <http_request.h>

static void h3test_hooks(apr_pool_t *pool);

AP_DECLARE_MODULE(h3test) = {
    STANDARD20_MODULE_STUFF,
    NULL, NULL, NULL, NULL, NULL,
    h3test_hooks,
#if defined(AP_MODULE_FLAG_NONE)
    AP_MODULE_FLAG_ALWAYS_MERGE
#endif
};

/* h3test-trailer: a response body of ?<n> bytes, followed by a trailer
 * field whose value is that same length, to check that mod_http3 delivers
 * trailers (see BZ/PR for the HTTP/3 trailers feature). An optional
 * "&delay=<ms>" flushes the body and sleeps before the EOS, so the trailer
 * submission lands in its own pass instead of the same one as the body. */
static int h3test_trailer_handler(request_rec *r)
{
    conn_rec *c = r->connection;
    apr_bucket_brigade *bb;
    char buffer[8192];
    int body_len = 0;
    int delay_ms = 0;
    apr_status_t rv;

    if (strcmp(r->handler, "h3test-trailer")) {
        return DECLINED;
    }
    if (r->method_number != M_GET) {
        return DECLINED;
    }
    if (r->args) {
        char *last;
        char *args = apr_pstrdup(r->pool, r->args);
        char *tok = apr_strtok(args, "&", &last);
        if (tok) {
            body_len = (int)apr_atoi64(tok);
            if (body_len < 0) {
                body_len = 0;
            }
        }
        for (tok = apr_strtok(NULL, "&", &last); tok; tok = apr_strtok(NULL, "&", &last)) {
            if (!strncmp(tok, "delay=", 6)) {
                delay_ms = (int)apr_atoi64(tok + 6);
            }
        }
    }

    r->status = HTTP_OK;
    ap_set_content_length(r, body_len);
    ap_set_content_type(r, "application/octet-stream");
    apr_table_mergen(r->headers_out, "Trailer", "trailer-content-length");
    apr_table_set(r->trailers_out, "trailer-content-length",
                  apr_psprintf(r->pool, "%d", body_len));

    bb = apr_brigade_create(r->pool, c->bucket_alloc);
    memset(buffer, 0, sizeof(buffer));
    while (body_len > 0) {
        apr_size_t l = (apr_size_t)(sizeof(buffer) > (size_t)body_len ? body_len : sizeof(buffer));
        body_len -= (int)l;
        rv = apr_brigade_write(bb, NULL, NULL, buffer, l);
        if (rv != APR_SUCCESS) {
            return AP_FILTER_ERROR;
        }
        rv = ap_pass_brigade(r->output_filters, bb);
        if (rv != APR_SUCCESS) {
            return AP_FILTER_ERROR;
        }
    }
    if (delay_ms > 0) {
        bb = apr_brigade_create(r->pool, c->bucket_alloc);
        APR_BRIGADE_INSERT_TAIL(bb, apr_bucket_flush_create(c->bucket_alloc));
        rv = ap_pass_brigade(r->output_filters, bb);
        if (rv != APR_SUCCESS) {
            return AP_FILTER_ERROR;
        }
        apr_sleep(apr_time_from_msec(delay_ms));
        bb = apr_brigade_create(r->pool, c->bucket_alloc);
    }
    APR_BRIGADE_INSERT_TAIL(bb, apr_bucket_eos_create(c->bucket_alloc));
    rv = ap_pass_brigade(r->output_filters, bb);
    return (rv == APR_SUCCESS) ? OK : AP_FILTER_ERROR;
}

static void h3test_hooks(apr_pool_t *pool)
{
    ap_hook_handler(h3test_trailer_handler, NULL, NULL, APR_HOOK_MIDDLE);
}
