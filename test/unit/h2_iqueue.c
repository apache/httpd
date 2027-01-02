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
#include "../../modules/http2/h2_iq_util.h"

#include <stdlib.h>

static apr_pool_t *g_pool;

static void h2_iqueue_setup(void)
{
    if (apr_pool_create(&g_pool, NULL) != APR_SUCCESS) {
        exit(1);
    }
}

static void h2_iqueue_teardown(void)
{
    apr_pool_destroy(g_pool);
}

START_TEST(h2_iq_grow_preserves_wrapped_full_queue_order)
{
    /* Physical ring [50, 20, 30, 40] with head=1, nelts=4, nalloc=4
     * represents logical FIFO order [20, 30, 40, 50]. */
    int initial[4] = { 50, 20, 30, 40 };
    int *elts = initial;
    int head = 1;
    int nelts = 4;
    int nalloc = 4;

    ck_assert_int_eq(h2_iq_grow_buf(g_pool, &elts, &head, nelts, &nalloc, 8), 1);
    ck_assert_int_eq(head, 0);
    ck_assert_int_eq(nalloc, 8);
    ck_assert_int_eq(elts[0], 20);
    ck_assert_int_eq(elts[1], 30);
    ck_assert_int_eq(elts[2], 40);
    ck_assert_int_eq(elts[3], 50);
}
END_TEST

START_TEST(h2_iq_grow_preserves_wrapped_partial_queue_order)
{
    /* Physical ring [40, 50, 0, 30] with head=3, nelts=3, nalloc=4
     * represents logical FIFO order [30, 40, 50]. Previously
     * ((head + nelts) % nalloc) - head evaluated to -1 here. */
    int initial[4] = { 40, 50, 0, 30 };
    int *elts = initial;
    int head = 3;
    int nelts = 3;
    int nalloc = 4;

    ck_assert_int_eq(h2_iq_grow_buf(g_pool, &elts, &head, nelts, &nalloc, 8), 1);
    ck_assert_int_eq(head, 0);
    ck_assert_int_eq(nalloc, 8);
    ck_assert_int_eq(elts[0], 30);
    ck_assert_int_eq(elts[1], 40);
    ck_assert_int_eq(elts[2], 50);
}
END_TEST

START_TEST(h2_iq_grow_handles_unwrapped_and_empty_queues)
{
    int initial[4] = { 0, 10, 20, 0 };
    int *elts = initial;
    int head = 1;
    int nelts = 2;
    int nalloc = 4;

    ck_assert_int_eq(h2_iq_grow_buf(g_pool, &elts, &head, nelts, &nalloc, 8), 1);
    ck_assert_int_eq(head, 0);
    ck_assert_int_eq(nalloc, 8);
    ck_assert_int_eq(elts[0], 10);
    ck_assert_int_eq(elts[1], 20);

    /* Growing to <= current nalloc is a no-op returning 1. */
    ck_assert_int_eq(h2_iq_grow_buf(g_pool, &elts, &head, nelts, &nalloc, 8), 1);
    ck_assert_int_eq(nalloc, 8);

    /* Growing an empty queue from nalloc=0 allocates fresh storage. */
    elts = NULL;
    head = 0;
    nelts = 0;
    nalloc = 0;
    ck_assert_int_eq(h2_iq_grow_buf(g_pool, &elts, &head, nelts, &nalloc, 8), 1);
    ck_assert(elts != NULL);
    ck_assert_int_eq(nalloc, 8);
}
END_TEST

START_TEST(h2_iq_next_cap_handles_zero_negative_and_overflow)
{
    ck_assert_int_eq(h2_iq_next_cap(0), H2_IQ_DEFAULT_CAP);
    ck_assert_int_eq(h2_iq_next_cap(-5), H2_IQ_DEFAULT_CAP);
    ck_assert_int_eq(h2_iq_next_cap(4), 8);
    ck_assert_int_eq(h2_iq_next_cap(INT_MAX / 2 + 1), 0);
    ck_assert_int_eq(h2_iq_next_cap(INT_MAX), 0);
}
END_TEST

START_TEST(h2_iq_grow_and_fifo_alloc_reject_invalid_sizes)
{
    int *elts = NULL;
    int head = 0;
    int nalloc = 0;
    apr_size_t bytes = 0;

    ck_assert_int_eq(h2_iq_grow_buf(g_pool, &elts, &head, 0, &nalloc, 0), 0);
    ck_assert_int_eq(h2_iq_grow_buf(g_pool, &elts, &head, 0, &nalloc, -1), 0);

    ck_assert_int_eq(h2_fifo_alloc_bytes(0, sizeof(void *), &bytes), 0);
    ck_assert_int_eq(h2_fifo_alloc_bytes(-1, sizeof(void *), &bytes), 0);
    ck_assert_int_eq(h2_fifo_alloc_bytes(16, 0, &bytes), 0);
    ck_assert_int_eq(h2_fifo_alloc_bytes(16, APR_SIZE_MAX / 8, &bytes), 0);

    ck_assert_int_eq(h2_fifo_alloc_bytes(16, sizeof(void *), &bytes), 1);
    ck_assert(bytes == 16 * sizeof(void *));
}
END_TEST

/*
 * Test Case Boilerplate
 */
HTTPD_BEGIN_TEST_CASE_WITH_FIXTURE(h2_iqueue, h2_iqueue_setup, h2_iqueue_teardown)
#include "test/unit/h2_iqueue.tests"
HTTPD_END_TEST_CASE
