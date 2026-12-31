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

#include "../httpdunit.h"

#include "httpd.h"
#include "http_protocol.h"
#include "util_filter.h"
#include "apr_buckets.h"
#include "apr_strings.h"

#include <stdlib.h>
#include <string.h>

/*
 * Test Fixture -- runs once per test
 */

static apr_pool_t *g_pool;
static apr_bucket_alloc_t *g_list;

static void util_filter_setup(void)
{
    if (apr_pool_create(&g_pool, NULL) != APR_SUCCESS) {
        exit(1);
    }
    g_list = apr_bucket_alloc_create(g_pool);
}

static void util_filter_teardown(void)
{
    apr_pool_destroy(g_pool);
}

/*
 * ap_save_brigade()
 */

/* A data bucket which doesn't morph when read. */
static apr_status_t unmorphed_read(apr_bucket *b, const char **str,
                                   apr_size_t *len, apr_read_type_e block)
{
    *str = b->data;
    *len = b->length;
    return APR_SUCCESS;
}

static apr_status_t setaside_error(apr_bucket *b, apr_pool_t *p)
{
    return APR_EGENERAL;
}

/* ->setaside() is not implemented */
static const apr_bucket_type_t bucket_type_notimpl = {
    "NOTIMPL", 5, APR_BUCKET_DATA,
    apr_bucket_destroy_noop,
    unmorphed_read,
    apr_bucket_setaside_notimpl,
    apr_bucket_split_notimpl,
    apr_bucket_copy_notimpl
};

/* ->setaside() fails */
static const apr_bucket_type_t bucket_type_failing = {
    "FAILING", 5, APR_BUCKET_DATA,
    apr_bucket_destroy_noop,
    unmorphed_read,
    setaside_error,
    apr_bucket_split_notimpl,
    apr_bucket_copy_notimpl
};

static apr_bucket *data_bucket_create(const apr_bucket_type_t *type)
{
    apr_bucket *b = apr_bucket_immortal_create("data", 4, g_list);
    b->type = type;
    return b;
}

/* The metadata buckets which have some contents in a pool */
static const char *const metadata_buckets[] = {
    "ERROR", "REQUEST", "RESPONSE", "HEADERS"
};
static const size_t metadata_buckets_len = sizeof(metadata_buckets) /
                                           sizeof(metadata_buckets[0]);

static apr_bucket *metadata_bucket_create(int i, apr_pool_t *p)
{
    apr_table_t *table = apr_table_make(p, 1);

    apr_table_setn(table, "name", apr_pstrdup(p, "value"));
    switch (i) {
    case 0:
        return ap_bucket_error_create(HTTP_BAD_GATEWAY, "text", p, g_list);
    case 1:
        return ap_bucket_request_create("GET", "/", apr_pstrdup(p, "HTTP/1.1"),
                                        table, p, g_list);
    case 2:
        return ap_bucket_response_create(HTTP_OK, "reason", table, table, p,
                                         g_list);
    default:
        return ap_bucket_headers_create(table, p, g_list);
    }
}

static void check_table(const apr_table_t *table)
{
    ck_assert_int_eq(apr_table_elts(table)->nelts, 1);
    ck_assert_str_eq(apr_table_get(table, "name"), "value");
}

static void check_metadata_bucket(apr_bucket *b, int i)
{
    ck_assert_str_eq(b->type->name, metadata_buckets[i]);
    switch (i) {
    case 0: {
        ap_bucket_error *h = b->data;
        ck_assert_int_eq(h->status, HTTP_BAD_GATEWAY);
        ck_assert_str_eq(h->data, "text");
        break;
    }
    case 1: {
        ap_bucket_request *h = b->data;
        ck_assert_str_eq(h->method, "GET");
        ck_assert_str_eq(h->uri, "/");
        ck_assert_str_eq(h->protocol, "HTTP/1.1");
        check_table(h->headers);
        break;
    }
    case 2: {
        ap_bucket_response *h = b->data;
        ck_assert_int_eq(h->status, HTTP_OK);
        ck_assert_str_eq(h->reason, "reason");
        check_table(h->headers);
        check_table(h->notes);
        break;
    }
    default: {
        ap_bucket_headers *h = b->data;
        check_table(h->headers);
        break;
    }
    }
}

/* Some of the contents, to know whether they were copied */
static const void *metadata_contents(apr_bucket *b, int i)
{
    switch (i) {
    case 0:
        return ((ap_bucket_error *)b->data)->data;
    case 1:
        return ((ap_bucket_request *)b->data)->headers;
    case 2:
        return ((ap_bucket_response *)b->data)->headers;
    default:
        return ((ap_bucket_headers *)b->data)->headers;
    }
}

/* Save a brigade made of a transient bucket, the given one and EOS. */
static apr_status_t save_brigade_with(apr_bucket *b,
                                      apr_bucket_brigade **saved,
                                      apr_bucket_brigade **bb)
{
    *saved = apr_brigade_create(g_pool, g_list);
    *bb = apr_brigade_create(g_pool, g_list);
    APR_BRIGADE_INSERT_TAIL(*bb, apr_bucket_transient_create("transient", 9,
                                                             g_list));
    APR_BRIGADE_INSERT_TAIL(*bb, b);
    APR_BRIGADE_INSERT_TAIL(*bb, apr_bucket_eos_create(g_list));

    return ap_save_brigade(NULL, saved, bb, g_pool);
}

static void check_saved(apr_bucket *b, apr_bucket_brigade *saved,
                        apr_bucket_brigade *bb)
{
    ck_assert(APR_BRIGADE_EMPTY(bb));
    ck_assert(APR_BUCKET_IS_HEAP(APR_BRIGADE_FIRST(saved)));
    ck_assert(APR_BUCKET_NEXT(APR_BRIGADE_FIRST(saved)) == b);
    ck_assert(APR_BUCKET_NEXT(b) == APR_BRIGADE_LAST(saved));
    ck_assert(APR_BUCKET_IS_EOS(APR_BRIGADE_LAST(saved)));
}

/* The contents of the buckets are copied if they may not live long enough */
HTTPD_START_LOOP_TEST(save_brigade_copies_metadata, metadata_buckets_len)
{
    apr_bucket_brigade *saved, *bb;
    apr_bucket *b, *copy;
    apr_pool_t *pool;

    ck_assert_int_eq(apr_pool_create(&pool, g_pool), APR_SUCCESS);
    b = metadata_bucket_create(_i, pool);
    ck_assert_int_eq(apr_bucket_copy(b, &copy), APR_SUCCESS);

    ck_assert_int_eq(save_brigade_with(b, &saved, &bb), APR_SUCCESS);
    check_saved(b, saved, bb);

    /* The other bucket sharing the contents still has the original ones */
    ck_assert(copy->data != b->data);
    ck_assert(metadata_contents(copy, _i) != metadata_contents(b, _i));
    check_metadata_bucket(copy, _i);
    apr_bucket_destroy(copy);

    /* Reuse the memory of the original pool to overwrite it */
    apr_pool_clear(pool);
    memset(apr_palloc(pool, 4096), 'x', 4096);
    check_metadata_bucket(b, _i);

    apr_pool_destroy(pool);
    check_metadata_bucket(b, _i);
}
END_TEST

/* They are not copied if they already live long enough */
HTTPD_START_LOOP_TEST(save_brigade_keeps_metadata, metadata_buckets_len)
{
    apr_bucket_brigade *saved, *bb;
    apr_bucket *b = metadata_bucket_create(_i, g_pool);
    const void *contents = metadata_contents(b, _i);

    ck_assert_int_eq(save_brigade_with(b, &saved, &bb), APR_SUCCESS);
    check_saved(b, saved, bb);
    check_metadata_bucket(b, _i);
    ck_assert(metadata_contents(b, _i) == contents);
}
END_TEST

/* The clones don't depend on the pool of their source */
START_TEST(cloned_metadata_have_their_pool)
{
    apr_bucket *request, *response, *headers;
    apr_pool_t *pool;

    ck_assert_int_eq(apr_pool_create(&pool, g_pool), APR_SUCCESS);

    request = ap_bucket_request_clone(metadata_bucket_create(1, pool),
                                      g_pool, g_list);
    ck_assert(((ap_bucket_request *)request->data)->pool == g_pool);
    response = ap_bucket_response_clone(metadata_bucket_create(2, pool),
                                        g_pool, g_list);
    ck_assert(((ap_bucket_response *)response->data)->pool == g_pool);
    headers = ap_bucket_headers_clone(metadata_bucket_create(3, pool),
                                      g_pool, g_list);
    ck_assert(((ap_bucket_headers *)headers->data)->pool == g_pool);

    /* Reuse the memory of the original pool to overwrite it */
    apr_pool_clear(pool);
    memset(apr_palloc(pool, 4096), 'x', 4096);
    check_metadata_bucket(request, 1);
    check_metadata_bucket(response, 2);
    check_metadata_bucket(headers, 3);
}
END_TEST

START_TEST(save_brigade_reports_missing_setaside)
{
    apr_bucket_brigade *saved, *bb;
    apr_bucket *b = data_bucket_create(&bucket_type_notimpl);

    ck_assert_int_eq(save_brigade_with(b, &saved, &bb), APR_ENOTIMPL);
    check_saved(b, saved, bb);
}
END_TEST

START_TEST(save_brigade_leaves_the_buckets_on_error)
{
    apr_bucket_brigade *saved, *bb;
    apr_bucket *b = data_bucket_create(&bucket_type_failing);

    ck_assert_int_eq(save_brigade_with(b, &saved, &bb), APR_EGENERAL);
    ck_assert(APR_BRIGADE_EMPTY(saved));
    ck_assert(APR_BUCKET_NEXT(APR_BRIGADE_FIRST(bb)) == b);
}
END_TEST

/*
 * Test Case Boilerplate
 */
HTTPD_BEGIN_TEST_CASE_WITH_FIXTURE(util_filter, util_filter_setup, util_filter_teardown)
#include "test/unit/util_filter.tests"
HTTPD_END_TEST_CASE
