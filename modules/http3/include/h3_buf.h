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

#ifndef H3_BUF_H
#define H3_BUF_H

#include <stddef.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L
#define H3_BUF_INLINE static inline
#elif defined(__GNUC__) || defined(__clang__)
#define H3_BUF_INLINE static __inline__ __attribute__((unused))
#elif defined(_MSC_VER)
#define H3_BUF_INLINE static __inline
#else
#define H3_BUF_INLINE static
#endif

/*
 * Check whether current + add fits within limit without overflowing size_t.
 * Stores current + add in *out_total when non-NULL and returns 1 on success,
 * or 0 if the sum would overflow or exceed limit.
 */
H3_BUF_INLINE int h3_buf_checked_add(size_t current, size_t add, size_t limit,
                                     size_t *out_total)
{
    if (current > limit || add > limit - current) {
        return 0;
    }
    if (out_total) {
        *out_total = current + add;
    }
    return 1;
}

/*
 * Compute the next capacity for a doubling-growth buffer without unsigned
 * wrap-around and clamped to limit.
 *
 * Returns 0 if needed exceeds limit or init_cap is 0; otherwise returns a
 * capacity in [needed, limit] (or current_cap when needed <= current_cap).
 */
H3_BUF_INLINE size_t h3_buf_next_cap(size_t current_cap, size_t needed,
                                     size_t init_cap, size_t limit)
{
    size_t cap;

    if (needed > limit || init_cap == 0) {
        return 0;
    }
    if (needed <= current_cap) {
        return current_cap;
    }

    if (current_cap == 0) {
        cap = init_cap;
    }
    else if (current_cap > limit / 2) {
        cap = limit;
    }
    else {
        cap = current_cap * 2;
    }

    while (cap < needed) {
        if (cap > limit / 2) {
            cap = limit;
            break;
        }
        cap *= 2;
    }

    if (cap > limit) {
        cap = limit;
    }
    return cap;
}

/*
 * Return non-zero if a header field of name_len + val_len + 2 bytes exceeds
 * limit, without overflowing size_t.
 */
H3_BUF_INLINE int h3_header_exceeds_limit(size_t name_len, size_t val_len,
                                          size_t limit)
{
    if (limit < 2 || name_len > limit - 2) {
        return 1;
    }
    return val_len > limit - 2 - name_len;
}

#endif /* H3_BUF_H */
