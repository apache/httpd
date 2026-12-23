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
#include "util_fcgi.h"
#include "apr_strings.h"

#include <stdlib.h>
#include <string.h>

static apr_pool_t *g_pool;

static void fcgi_setup(void)
{
    if (apr_pool_create(&g_pool, NULL) != APR_SUCCESS) {
        exit(1);
    }
}

static void fcgi_teardown(void)
{
    apr_pool_destroy(g_pool);
}

/*
 * Bounded header & begin-request-body encode/decode on exact-size heap buffers.
 */
START_TEST(fcgi_header_encode_decode_exact_heap)
{
    ap_fcgi_header in_hdr, out_hdr;
    unsigned char *wire;
    unsigned char ver = 0, type = 0, plen = 0;
    apr_uint16_t rid = 0, clen = 0;
    apr_size_t sz;

    ap_fcgi_fill_in_header(&in_hdr, AP_FCGI_STDOUT, 0x1234, 0xabcd, 7);

    /* Exact-size 8-byte heap buffer */
    wire = malloc(AP_FCGI_HEADER_LEN);
    ck_assert_ptr_ne(wire, NULL);

    ck_assert_int_eq(ap_fcgi_header_encode(&in_hdr, wire, AP_FCGI_HEADER_LEN),
                     APR_SUCCESS);
    ck_assert_int_eq(ap_fcgi_header_decode(&out_hdr, wire, AP_FCGI_HEADER_LEN),
                     APR_SUCCESS);
    ck_assert_int_eq(out_hdr.version, AP_FCGI_VERSION_1);
    ck_assert_int_eq(out_hdr.type, AP_FCGI_STDOUT);
    ck_assert_int_eq(out_hdr.requestIdB1, 0x12);
    ck_assert_int_eq(out_hdr.requestIdB0, 0x34);
    ck_assert_int_eq(out_hdr.contentLengthB1, 0xab);
    ck_assert_int_eq(out_hdr.contentLengthB0, 0xcd);
    ck_assert_int_eq(out_hdr.paddingLength, 7);
    ck_assert_int_eq(out_hdr.reserved, 0);

    ck_assert_int_eq(ap_fcgi_header_fields_decode(&ver, &type, &rid, &clen,
                                                  &plen, wire,
                                                  AP_FCGI_HEADER_LEN),
                     APR_SUCCESS);
    ck_assert_int_eq(ver, AP_FCGI_VERSION_1);
    ck_assert_int_eq(type, AP_FCGI_STDOUT);
    ck_assert_uint_eq(rid, 0x1234);
    ck_assert_uint_eq(clen, 0xabcd);
    ck_assert_int_eq(plen, 7);
    free(wire);

    /* Adversarial exact-size truncated heap buffers: 0..7 bytes */
    for (sz = 0; sz < AP_FCGI_HEADER_LEN; ++sz) {
        unsigned char *short_buf = malloc(sz ? sz : 1);
        ck_assert_ptr_ne(short_buf, NULL);
        if (sz > 0) {
            memset(short_buf, 0x5a, sz);
        }

        ck_assert_int_eq(ap_fcgi_header_encode(&in_hdr, short_buf, sz),
                         APR_ENOSPC);
        ck_assert_int_eq(ap_fcgi_header_decode(&out_hdr, short_buf, sz),
                         APR_INCOMPLETE);
        ck_assert_int_eq(ap_fcgi_header_fields_decode(&ver, &type, &rid, &clen,
                                                      &plen, short_buf, sz),
                         APR_INCOMPLETE);

        /* Canary check: truncated encode must not write a single byte */
        if (sz > 0) {
            apr_size_t k;
            for (k = 0; k < sz; ++k) {
                ck_assert_uint_eq(short_buf[k], 0x5a);
            }
        }
        free(short_buf);
    }

    /* NULL argument guards */
    {
        unsigned char dummy[AP_FCGI_HEADER_LEN];
        memset(dummy, 0, sizeof(dummy));
        ck_assert_int_eq(ap_fcgi_header_encode(NULL, dummy, sizeof(dummy)),
                         APR_EINVAL);
        ck_assert_int_eq(ap_fcgi_header_decode(NULL, dummy, sizeof(dummy)),
                         APR_EINVAL);
        ck_assert_int_eq(ap_fcgi_header_fields_decode(NULL, &type, &rid, &clen,
                                                      &plen, dummy,
                                                      sizeof(dummy)),
                         APR_EINVAL);
    }
}
END_TEST

START_TEST(fcgi_begin_request_body_encode_exact_heap)
{
    ap_fcgi_begin_request_body brb;
    unsigned char *wire;
    apr_size_t sz;

    ap_fcgi_fill_in_request_body(&brb, AP_FCGI_RESPONDER, AP_FCGI_KEEP_CONN);

    wire = malloc(AP_FCGI_BEGIN_REQUEST_BODY_LEN);
    ck_assert_ptr_ne(wire, NULL);
    ck_assert_int_eq(ap_fcgi_begin_request_body_encode(&brb, wire,
                                                       AP_FCGI_BEGIN_REQUEST_BODY_LEN),
                     APR_SUCCESS);
    ck_assert_uint_eq(wire[0], 0);
    ck_assert_uint_eq(wire[1], AP_FCGI_RESPONDER);
    ck_assert_uint_eq(wire[2], AP_FCGI_KEEP_CONN);
    ck_assert_uint_eq(wire[3], 0);
    ck_assert_uint_eq(wire[7], 0);
    free(wire);

    for (sz = 0; sz < AP_FCGI_HEADER_LEN; ++sz) {
        unsigned char *short_buf = malloc(sz ? sz : 1);
        ck_assert_ptr_ne(short_buf, NULL);
        ck_assert_int_eq(ap_fcgi_begin_request_body_encode(&brb, short_buf, sz),
                         APR_ENOSPC);
        free(short_buf);
    }

    ck_assert_int_eq(ap_fcgi_begin_request_body_encode(NULL, NULL,
                                                       AP_FCGI_HEADER_LEN),
                     APR_EINVAL);
}
END_TEST

/*
 * FastCGI name-value pair length calculation & overflow protection.
 */
START_TEST(fcgi_nvpair_len_boundaries_and_overflow)
{
    apr_size_t len = 0;
    const apr_size_t size_max = (apr_size_t)-1;

    /* 1-byte + 1-byte headers */
    ck_assert_int_eq(ap_fcgi_nvpair_len(0, 0, &len), APR_SUCCESS);
    ck_assert_uint_eq(len, 2);

    ck_assert_int_eq(ap_fcgi_nvpair_len(127, 127, &len), APR_SUCCESS);
    ck_assert_uint_eq(len, 1 + 1 + 127 + 127);

    /* 4-byte boundary transitions */
    ck_assert_int_eq(ap_fcgi_nvpair_len(128, 127, &len), APR_SUCCESS);
    ck_assert_uint_eq(len, 4 + 1 + 128 + 127);

    ck_assert_int_eq(ap_fcgi_nvpair_len(127, 128, &len), APR_SUCCESS);
    ck_assert_uint_eq(len, 1 + 4 + 127 + 128);

    ck_assert_int_eq(ap_fcgi_nvpair_len(128, 128, &len), APR_SUCCESS);
    ck_assert_uint_eq(len, 4 + 4 + 128 + 128);

    /* 31-bit maximum (FastCGI spec section 3.4) */
    if (size_max / 2 > AP_FCGI_MAX_NVPAIR_LEN + 4) {
        ck_assert_int_eq(ap_fcgi_nvpair_len(AP_FCGI_MAX_NVPAIR_LEN,
                                            AP_FCGI_MAX_NVPAIR_LEN, &len),
                         APR_SUCCESS);
        ck_assert_uint_eq(len, 8 + AP_FCGI_MAX_NVPAIR_LEN
                                 + AP_FCGI_MAX_NVPAIR_LEN);
    }
    else {
        ck_assert_int_eq(ap_fcgi_nvpair_len(AP_FCGI_MAX_NVPAIR_LEN,
                                            AP_FCGI_MAX_NVPAIR_LEN, &len),
                         APR_ENOSPC);
    }

    /* Exceeding 31-bit limit must fail closed without truncation */
    ck_assert_int_eq(ap_fcgi_nvpair_len(AP_FCGI_MAX_NVPAIR_LEN + 1, 0, &len),
                     APR_EINVAL);
    ck_assert_int_eq(ap_fcgi_nvpair_len(0, AP_FCGI_MAX_NVPAIR_LEN + 1, &len),
                     APR_EINVAL);
    ck_assert_int_eq(ap_fcgi_nvpair_len(size_max, size_max, &len), APR_EINVAL);
    ck_assert_int_eq(ap_fcgi_nvpair_len(1, 1, NULL), APR_EINVAL);
}
END_TEST

/*
 * Atomic ap_fcgi_encode_env(): APR_ENOSPC must never leave partial bytes,
 * and exact-size heap encoding must match ap_fcgi_encoded_env_len().
 */
START_TEST(fcgi_encode_env_atomic_and_exact_heap)
{
    apr_table_t *env = apr_table_make(g_pool, 4);
    char long_val[200];
    int next_elem, start_elem;
    apr_size_t req_len, sz;
    unsigned char *buf;
    apr_status_t rv;

    memset(long_val, 'V', sizeof(long_val) - 1);
    long_val[sizeof(long_val) - 1] = '\0';

    apr_table_setn(env, "SCRIPT_NAME", "/app");
    apr_table_setn(env, "LONG_VAR", long_val);

    /* Measure total encoded length */
    next_elem = 0;
    req_len = ap_fcgi_encoded_env_len(env, AP_FCGI_MAX_CONTENT_LEN, &next_elem);
    /* ("SCRIPT_NAME", "/app"): 1 + 1 + 11 + 4 = 17
     * ("LONG_VAR", 199*'V'):   1 + 4 + 8 + 199 = 212
     * Total = 229 */
    ck_assert_uint_eq(req_len, 229);
    ck_assert_int_eq(next_elem, 2);

    /* Exact-size heap encode */
    buf = malloc(req_len);
    ck_assert_ptr_ne(buf, NULL);
    start_elem = 0;
    rv = ap_fcgi_encode_env(NULL, env, buf, req_len, &start_elem);
    ck_assert_int_eq(rv, APR_SUCCESS);
    ck_assert_int_eq(start_elem, 2);

    /* Verify first record header bytes: keylen=11, vallen=4 */
    ck_assert_uint_eq(buf[0], 11);
    ck_assert_uint_eq(buf[1], 4);
    ck_assert(memcmp(buf + 2, "SCRIPT_NAME", 11) == 0);
    ck_assert(memcmp(buf + 13, "/app", 4) == 0);

    /* Verify second record 4-byte vallen encoding: keylen=8, vallen=199 */
    ck_assert_uint_eq(buf[17], 8);
    ck_assert_uint_eq(buf[18], 0x80);
    ck_assert_uint_eq(buf[19], 0x00);
    ck_assert_uint_eq(buf[20], 0x00);
    ck_assert_uint_eq(buf[21], 199);
    ck_assert(memcmp(buf + 22, "LONG_VAR", 8) == 0);
    ck_assert(memcmp(buf + 30, long_val, 199) == 0);
    free(buf);

    /* Adversarial truncation: for every size 0..16 (< first record of 17 bytes),
     * ap_fcgi_encode_env() must return APR_ENOSPC and leave canary bytes untouched. */
    for (sz = 0; sz < 17; ++sz) {
        unsigned char *trunc = malloc(sz ? sz : 1);
        apr_size_t k;
        ck_assert_ptr_ne(trunc, NULL);
        if (sz > 0) {
            memset(trunc, 0xaa, sz);
        }

        start_elem = 0;
        rv = ap_fcgi_encode_env(NULL, env, trunc, sz, &start_elem);
        ck_assert_int_eq(rv, APR_ENOSPC);
        ck_assert_int_eq(start_elem, 0);
        for (k = 0; k < sz; ++k) {
            ck_assert_uint_eq(trunc[k], 0xaa);
        }
        free(trunc);
    }

    /* Second-record truncation: buffer fits first record (17 bytes) plus partial
     * second record (e.g. +10 bytes) -> first record written, second untouched. */
    {
        apr_size_t partial_sz = 17 + 10;
        unsigned char *partial = malloc(partial_sz);
        apr_size_t k;
        ck_assert_ptr_ne(partial, NULL);
        memset(partial, 0xcc, partial_sz);

        start_elem = 0;
        rv = ap_fcgi_encode_env(NULL, env, partial, partial_sz, &start_elem);
        ck_assert_int_eq(rv, APR_ENOSPC);
        ck_assert_int_eq(start_elem, 1);
        for (k = 17; k < partial_sz; ++k) {
            ck_assert_uint_eq(partial[k], 0xcc);
        }
        free(partial);
    }

    /* Negative starting_elem and NULL guards must fail closed without OOB */
    {
        unsigned char dummy[32];
        start_elem = -1;
        ck_assert_uint_eq(ap_fcgi_encoded_env_len(env, 1024, &start_elem), 0);
        ck_assert_int_eq(ap_fcgi_encode_env(NULL, env, dummy, sizeof(dummy),
                                            &start_elem),
                         APR_EINVAL);
        ck_assert_uint_eq(ap_fcgi_encoded_env_len(NULL, 1024, &start_elem), 0);
        ck_assert_int_eq(ap_fcgi_encode_env(NULL, NULL, dummy, sizeof(dummy),
                                            &start_elem),
                         APR_EINVAL);
    }
}
END_TEST

HTTPD_BEGIN_TEST_CASE_WITH_FIXTURE(fcgi, fcgi_setup, fcgi_teardown)
#include "test/unit/fcgi.tests"
HTTPD_END_TEST_CASE
