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
#include "../../modules/http3/include/h3_buf.h"

START_TEST(h3_buf_next_cap_doubles_and_clamps_to_limit)
{
    /* Initial allocation uses init_cap when below limit. */
    ck_assert(h3_buf_next_cap(0, 100, 8192, 65536) == 8192);

    /* Initial allocation clamps to limit when init_cap exceeds limit. */
    ck_assert(h3_buf_next_cap(0, 100, 8192, 1024) == 1024);

    /* Doubling clamps to limit rather than over-allocating up to 2x limit. */
    ck_assert(h3_buf_next_cap(8192, 9000, 8192, 10000) == 10000);
    ck_assert(h3_buf_next_cap(0, 8193, 8192, 10000) == 10000);

    /* Normal multi-step doubling below limit. */
    ck_assert(h3_buf_next_cap(8192, 20000, 8192, 65536) == 32768);
    ck_assert(h3_buf_next_cap(8192, 50000, 8192, 50000) == 50000);

    /* Already sufficient capacity stays unchanged. */
    ck_assert(h3_buf_next_cap(8192, 8192, 8192, 65536) == 8192);
    ck_assert(h3_buf_next_cap(0, 0, 8192, 65536) == 0);

    /* Out-of-bounds requests and zero init_cap are rejected. */
    ck_assert(h3_buf_next_cap(8192, 10001, 8192, 10000) == 0);
    ck_assert(h3_buf_next_cap(0, 100, 0, 10000) == 0);
}
END_TEST

START_TEST(h3_buf_next_cap_avoids_size_t_wraparound)
{
    size_t half = APR_SIZE_MAX / 2;
    size_t half_plus_one = half + 1;

    /* Growth past SIZE_MAX / 2 must clamp to limit instead of wrapping to 0. */
    ck_assert(h3_buf_next_cap(0, APR_SIZE_MAX, 8192, APR_SIZE_MAX) == APR_SIZE_MAX);
    ck_assert(h3_buf_next_cap(half, half_plus_one, 8192, APR_SIZE_MAX) == half * 2);
    ck_assert(h3_buf_next_cap(half, APR_SIZE_MAX, 8192, APR_SIZE_MAX) == APR_SIZE_MAX);
    ck_assert(h3_buf_next_cap(half_plus_one, half_plus_one + 1, 8192, APR_SIZE_MAX) == APR_SIZE_MAX);
    ck_assert(h3_buf_next_cap(APR_SIZE_MAX - 1, APR_SIZE_MAX, 4096, APR_SIZE_MAX) == APR_SIZE_MAX);

    /* Clamping also works for a custom limit above SIZE_MAX / 2. */
    ck_assert(h3_buf_next_cap(half, half_plus_one, 8192, half_plus_one + 100) == half_plus_one + 100);
}
END_TEST

START_TEST(h3_buf_checked_add_rejects_overflow_and_overlimit)
{
    size_t total = 0;

    ck_assert_int_eq(h3_buf_checked_add(100, 50, 150, &total), 1);
    ck_assert(total == 150);

    ck_assert_int_eq(h3_buf_checked_add(100, 51, 150, &total), 0);
    ck_assert_int_eq(h3_buf_checked_add(200, 0, 150, &total), 0);

    /* Wrap-around past APR_SIZE_MAX must be rejected. */
    ck_assert_int_eq(h3_buf_checked_add(APR_SIZE_MAX - 10, 11, APR_SIZE_MAX, &total), 0);
    ck_assert_int_eq(h3_buf_checked_add(APR_SIZE_MAX, 1, APR_SIZE_MAX, NULL), 0);
    ck_assert_int_eq(h3_buf_checked_add(APR_SIZE_MAX - 10, 10, APR_SIZE_MAX, &total), 1);
    ck_assert(total == APR_SIZE_MAX);
}
END_TEST

START_TEST(h3_header_exceeds_limit_rejects_overflow)
{
    ck_assert_int_eq(h3_header_exceeds_limit(4, 4, 10), 0);
    ck_assert_int_eq(h3_header_exceeds_limit(4, 5, 10), 1);
    ck_assert_int_eq(h3_header_exceeds_limit(0, 0, 1), 1);
    ck_assert_int_eq(h3_header_exceeds_limit(0, 0, 2), 0);

    /* Unchecked name_len + val_len + 2 would wrap to 0 and bypass the limit. */
    ck_assert_int_eq(h3_header_exceeds_limit(APR_SIZE_MAX - 1, 1, 8190), 1);
    ck_assert_int_eq(h3_header_exceeds_limit(1, APR_SIZE_MAX - 1, 8190), 1);
    ck_assert_int_eq(h3_header_exceeds_limit(APR_SIZE_MAX, APR_SIZE_MAX, APR_SIZE_MAX), 1);
}
END_TEST

/*
 * Test Case Boilerplate
 */
HTTPD_BEGIN_TEST_CASE(http3_buf)
#include "test/unit/http3_buf.tests"
HTTPD_END_TEST_CASE
