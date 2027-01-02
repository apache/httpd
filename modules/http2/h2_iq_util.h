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

#ifndef __mod_h2__h2_iq_util__
#define __mod_h2__h2_iq_util__

#include <apr.h>
#include <apr_pools.h>

#include <limits.h>
#include <string.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L
#define H2_IQ_INLINE static inline
#elif defined(__GNUC__) || defined(__clang__)
#define H2_IQ_INLINE static __inline__ __attribute__((unused))
#elif defined(_MSC_VER)
#define H2_IQ_INLINE static __inline
#else
#define H2_IQ_INLINE static
#endif

#define H2_IQ_DEFAULT_CAP 8

/*
 * Return the next doubled capacity for an int circular queue, or 0 if
 * doubling would overflow int or apr_size_t allocation sizing.
 */
H2_IQ_INLINE int h2_iq_next_cap(int cur_alloc)
{
    if (cur_alloc <= 0) {
        return H2_IQ_DEFAULT_CAP;
    }
    if (cur_alloc > INT_MAX / 2
        || (apr_size_t)cur_alloc > (APR_SIZE_MAX / sizeof(int)) / 2) {
        return 0;
    }
    return cur_alloc * 2;
}

/*
 * Grow a circular int queue buffer to nlen elements, preserving logical
 * FIFO order from *phead across wrap-around. Returns 1 on success, 0 if
 * nlen is invalid/overflowing or allocation fails.
 */
H2_IQ_INLINE int h2_iq_grow_buf(apr_pool_t *pool, int **pelts, int *phead,
                                int nelts, int *pnalloc, int nlen)
{
    if (nlen <= 0 || (apr_size_t)nlen > APR_SIZE_MAX / sizeof(int)) {
        return 0;
    }
    if (nlen > *pnalloc) {
        int *nq = apr_pcalloc(pool, sizeof(int) * (apr_size_t)nlen);
        if (!nq) {
            return 0;
        }
        if (nelts > 0) {
            int head = *phead;
            int tail = *pnalloc - head;
            int first = (nelts < tail) ? nelts : tail;

            memmove(nq, *pelts + head, sizeof(int) * (apr_size_t)first);
            if (first < nelts) {
                int remain = nelts - first;
                memmove(nq + first, *pelts, sizeof(int) * (apr_size_t)remain);
            }
        }
        *pelts = nq;
        *pnalloc = nlen;
        *phead = 0;
    }
    return 1;
}

/*
 * Compute capacity * elt_size for FIFO ring-buffer creation, rejecting
 * non-positive capacities and apr_size_t multiplication overflow.
 */
H2_IQ_INLINE int h2_fifo_alloc_bytes(int capacity, apr_size_t elt_size,
                                     apr_size_t *out_bytes)
{
    if (capacity <= 0 || elt_size == 0
        || (apr_size_t)capacity > APR_SIZE_MAX / elt_size) {
        return 0;
    }
    if (out_bytes) {
        *out_bytes = (apr_size_t)capacity * elt_size;
    }
    return 1;
}

#endif /* __mod_h2__h2_iq_util__ */
