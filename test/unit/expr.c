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
#include "ap_expr.h"

#include <stdlib.h>
#include <string.h>

static apr_pool_t *g_pool;

static void expr_setup(void)
{
    if (apr_pool_create(&g_pool, NULL) != APR_SUCCESS) {
        exit(1);
    }
}

static void expr_teardown(void)
{
    apr_pool_destroy(g_pool);
}

struct expr_escape_case {
    const char *expr;
    const char *expected;
};

static const struct expr_escape_case expr_escape_cases[] = {
    /* Hex escapes: regression tests for util_expr_scan.l \xNN parsing */
    { "\\x41",             "A" },
    { "\\x61\\x62\\x63", "abc" },
    { "\\x4f\\x6b",      "Ok" },
    { "\\x9",              "\t" },
    { "pre\\x2dpost",      "pre-post" },

    /* Octal escapes */
    { "\\101",             "A" },
    { "\\141\\142",      "ab" },
    { "\\7",               "\a" },
    { "\\176",             "~" },
};

HTTPD_START_LOOP_TEST(expr_string_escapes, 9)
{
    const struct expr_escape_case *tc = &expr_escape_cases[_i];
    ap_expr_info_t info;
    ap_expr_eval_ctx_t ctx;
    const char *parse_err;
    const char *eval_err = NULL;
    const char *result = NULL;
    char *heap_expr;
    size_t elen = strlen(tc->expr);
    int rv;

    /* Exact-size heap allocation to catch any OOB reads under ASan. */
    heap_expr = malloc(elen + 1);
    ck_assert_ptr_nonnull(heap_expr);
    memcpy(heap_expr, tc->expr, elen + 1);

    memset(&info, 0, sizeof(info));
    info.flags = AP_EXPR_FLAG_STRING_RESULT;
    info.filename = "expr_unit_test";
    info.line_number = 1;

    parse_err = ap_expr_parse(g_pool, g_pool, &info, heap_expr, NULL);
    free(heap_expr);
    ck_assert_msg(parse_err == NULL, "parse failed for %s: %s",
                  tc->expr, parse_err ? parse_err : "");

    memset(&ctx, 0, sizeof(ctx));
    ctx.p = g_pool;
    ctx.info = &info;
    ctx.err = &eval_err;
    ctx.result_string = &result;

    rv = ap_expr_exec_ctx(&ctx);
    ck_assert_int_ge(rv, 0);
    ck_assert_ptr_null(eval_err);
    ck_assert_ptr_nonnull(result);
    ck_assert_str_eq(result, tc->expected);
}
END_TEST

static const char * const expr_bad_octal_cases[] = {
    "\\400",
    "\\777",
    "\\8",
    "\\9",
};

HTTPD_START_LOOP_TEST(expr_rejects_invalid_octal_escapes, 4)
{
    ap_expr_info_t info;
    const char *parse_err;

    memset(&info, 0, sizeof(info));
    info.flags = AP_EXPR_FLAG_STRING_RESULT;
    info.filename = "expr_unit_test";
    info.line_number = 1;

    parse_err = ap_expr_parse(g_pool, g_pool, &info, expr_bad_octal_cases[_i], NULL);
    ck_assert_ptr_nonnull(parse_err);
    ck_assert_ptr_nonnull(strstr(parse_err, "Bad character escape sequence"));
}
END_TEST

HTTPD_BEGIN_TEST_CASE_WITH_FIXTURE(expr, expr_setup, expr_teardown)
#include "test/unit/expr.tests"
HTTPD_END_TEST_CASE
