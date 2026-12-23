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

#include "httpd.h"
#include "http_core.h"
#include "http_log.h"
#include "util_fcgi.h"

/* we know core's module_index is 0 */
#undef APLOG_MODULE_INDEX
#define APLOG_MODULE_INDEX AP_CORE_MODULE_INDEX

AP_DECLARE(apr_status_t) ap_fcgi_header_encode(const ap_fcgi_header *h,
                                               unsigned char *buf,
                                               apr_size_t buflen)
{
    if (!h || !buf) {
        return APR_EINVAL;
    }
    if (buflen < AP_FCGI_HEADER_LEN) {
        return APR_ENOSPC;
    }

    buf[AP_FCGI_HDR_VERSION_OFFSET]        = h->version;
    buf[AP_FCGI_HDR_TYPE_OFFSET]           = h->type;
    buf[AP_FCGI_HDR_REQUEST_ID_B1_OFFSET]  = h->requestIdB1;
    buf[AP_FCGI_HDR_REQUEST_ID_B0_OFFSET]  = h->requestIdB0;
    buf[AP_FCGI_HDR_CONTENT_LEN_B1_OFFSET] = h->contentLengthB1;
    buf[AP_FCGI_HDR_CONTENT_LEN_B0_OFFSET] = h->contentLengthB0;
    buf[AP_FCGI_HDR_PADDING_LEN_OFFSET]    = h->paddingLength;
    buf[AP_FCGI_HDR_RESERVED_OFFSET]       = h->reserved;
    return APR_SUCCESS;
}

AP_DECLARE(apr_status_t) ap_fcgi_header_decode(ap_fcgi_header *h,
                                               const unsigned char *buf,
                                               apr_size_t buflen)
{
    if (!h || !buf) {
        return APR_EINVAL;
    }
    if (buflen < AP_FCGI_HEADER_LEN) {
        return APR_INCOMPLETE;
    }

    h->version         = buf[AP_FCGI_HDR_VERSION_OFFSET];
    h->type            = buf[AP_FCGI_HDR_TYPE_OFFSET];
    h->requestIdB1     = buf[AP_FCGI_HDR_REQUEST_ID_B1_OFFSET];
    h->requestIdB0     = buf[AP_FCGI_HDR_REQUEST_ID_B0_OFFSET];
    h->contentLengthB1 = buf[AP_FCGI_HDR_CONTENT_LEN_B1_OFFSET];
    h->contentLengthB0 = buf[AP_FCGI_HDR_CONTENT_LEN_B0_OFFSET];
    h->paddingLength   = buf[AP_FCGI_HDR_PADDING_LEN_OFFSET];
    h->reserved        = buf[AP_FCGI_HDR_RESERVED_OFFSET];
    return APR_SUCCESS;
}

AP_DECLARE(apr_status_t) ap_fcgi_header_fields_decode(unsigned char *version,
                                                      unsigned char *type,
                                                      apr_uint16_t *request_id,
                                                      apr_uint16_t *content_len,
                                                      unsigned char *padding_len,
                                                      const unsigned char *buf,
                                                      apr_size_t buflen)
{
    if (!version || !type || !request_id || !content_len || !padding_len
        || !buf) {
        return APR_EINVAL;
    }
    if (buflen < AP_FCGI_HEADER_LEN) {
        return APR_INCOMPLETE;
    }

    *version     = buf[AP_FCGI_HDR_VERSION_OFFSET];
    *type        = buf[AP_FCGI_HDR_TYPE_OFFSET];
    *request_id  = (apr_uint16_t)(((apr_uint16_t)buf[AP_FCGI_HDR_REQUEST_ID_B1_OFFSET] << 8)
                 |  (apr_uint16_t)buf[AP_FCGI_HDR_REQUEST_ID_B0_OFFSET]);
    *content_len = (apr_uint16_t)(((apr_uint16_t)buf[AP_FCGI_HDR_CONTENT_LEN_B1_OFFSET] << 8)
                 |  (apr_uint16_t)buf[AP_FCGI_HDR_CONTENT_LEN_B0_OFFSET]);
    *padding_len = buf[AP_FCGI_HDR_PADDING_LEN_OFFSET];
    return APR_SUCCESS;
}

AP_DECLARE(apr_status_t) ap_fcgi_begin_request_body_encode(
                                            const ap_fcgi_begin_request_body *h,
                                            unsigned char *buf,
                                            apr_size_t buflen)
{
    if (!h || !buf) {
        return APR_EINVAL;
    }
    if (buflen < AP_FCGI_BEGIN_REQUEST_BODY_LEN) {
        return APR_ENOSPC;
    }

    buf[AP_FCGI_BRB_ROLEB1_OFFSET]    = h->roleB1;
    buf[AP_FCGI_BRB_ROLEB0_OFFSET]    = h->roleB0;
    buf[AP_FCGI_BRB_FLAGS_OFFSET]     = h->flags;
    buf[AP_FCGI_BRB_RESERVED0_OFFSET] = h->reserved[0];
    buf[AP_FCGI_BRB_RESERVED1_OFFSET] = h->reserved[1];
    buf[AP_FCGI_BRB_RESERVED2_OFFSET] = h->reserved[2];
    buf[AP_FCGI_BRB_RESERVED3_OFFSET] = h->reserved[3];
    buf[AP_FCGI_BRB_RESERVED4_OFFSET] = h->reserved[4];
    return APR_SUCCESS;
}

AP_DECLARE(apr_status_t) ap_fcgi_nvpair_len(apr_size_t keylen,
                                            apr_size_t vallen,
                                            apr_size_t *out_len)
{
    const apr_size_t size_max = (apr_size_t)-1;
    apr_size_t hdr_len, total;

    if (!out_len || keylen > AP_FCGI_MAX_NVPAIR_LEN
        || vallen > AP_FCGI_MAX_NVPAIR_LEN) {
        return APR_EINVAL;
    }

    hdr_len = ((keylen >> 7) == 0 ? 1 : 4)
            + ((vallen >> 7) == 0 ? 1 : 4);

    if (keylen > size_max - hdr_len) {
        return APR_ENOSPC;
    }
    total = hdr_len + keylen;

    if (vallen > size_max - total) {
        return APR_ENOSPC;
    }
    *out_len = total + vallen;
    return APR_SUCCESS;
}

AP_DECLARE(void) ap_fcgi_header_to_array(ap_fcgi_header *h,
                                         unsigned char a[])
{
    (void)ap_fcgi_header_encode(h, a, AP_FCGI_HEADER_LEN);
}

AP_DECLARE(void) ap_fcgi_header_from_array(ap_fcgi_header *h,
                                           unsigned char a[])
{
    (void)ap_fcgi_header_decode(h, a, AP_FCGI_HEADER_LEN);
}

AP_DECLARE(void) ap_fcgi_header_fields_from_array(unsigned char *version,
                                                  unsigned char *type,
                                                  apr_uint16_t *request_id,
                                                  apr_uint16_t *content_len,
                                                  unsigned char *padding_len,
                                                  unsigned char a[])
{
    (void)ap_fcgi_header_fields_decode(version, type, request_id,
                                       content_len, padding_len,
                                       a, AP_FCGI_HEADER_LEN);
}

AP_DECLARE(void) ap_fcgi_begin_request_body_to_array(ap_fcgi_begin_request_body *h,
                                                     unsigned char a[])
{
    (void)ap_fcgi_begin_request_body_encode(h, a, AP_FCGI_BEGIN_REQUEST_BODY_LEN);
}

AP_DECLARE(void) ap_fcgi_fill_in_header(ap_fcgi_header *header,
                                        unsigned char type,
                                        apr_uint16_t request_id,
                                        apr_uint16_t content_len,
                                        unsigned char padding_len)
{
    header->version = AP_FCGI_VERSION_1;

    header->type = type;

    header->requestIdB1 = (unsigned char)((request_id >> 8) & 0xff);
    header->requestIdB0 = (unsigned char)(request_id & 0xff);

    header->contentLengthB1 = (unsigned char)((content_len >> 8) & 0xff);
    header->contentLengthB0 = (unsigned char)(content_len & 0xff);

    header->paddingLength = padding_len;

    header->reserved = 0;
}

AP_DECLARE(void) ap_fcgi_fill_in_request_body(ap_fcgi_begin_request_body *brb,
                                              int role,
                                              unsigned char flags)
{
    brb->roleB1 = (unsigned char)((role >> 8) & 0xff);
    brb->roleB0 = (unsigned char)(role & 0xff);
    brb->flags = flags;
    brb->reserved[0] = 0;
    brb->reserved[1] = 0;
    brb->reserved[2] = 0;
    brb->reserved[3] = 0;
    brb->reserved[4] = 0;
}

AP_DECLARE(apr_size_t) ap_fcgi_encoded_env_len(apr_table_t *env,
                                               apr_size_t maxlen,
                                               int *starting_elem)
{
    const apr_array_header_t *envarr;
    const apr_table_entry_t *elts;
    apr_size_t actualenvlen;
    int i;

    if (!env || !starting_elem || *starting_elem < 0) {
        return 0;
    }

    if (maxlen > AP_FCGI_MAX_CONTENT_LEN) {
        maxlen = AP_FCGI_MAX_CONTENT_LEN;
    }

    envarr = apr_table_elts(env);
    elts = (const apr_table_entry_t *) envarr->elts;

    actualenvlen = 0;
    for (i = *starting_elem; i < envarr->nelts; ) {
        apr_size_t keylen, vallen, pair_len;

        if (!elts[i].key) {
            (*starting_elem)++;
            i++;
            continue;
        }

        keylen = strlen(elts[i].key);
        vallen = elts[i].val ? strlen(elts[i].val) : 0;

        if (ap_fcgi_nvpair_len(keylen, vallen, &pair_len) != APR_SUCCESS
            || pair_len > maxlen - actualenvlen) {
            break;
        }

        actualenvlen += pair_len;
        (*starting_elem)++;
        i++;

        if (actualenvlen == maxlen) {
            break;
        }
    }

    return actualenvlen;
}

AP_DECLARE(apr_status_t) ap_fcgi_encode_env(request_rec *r,
                                            apr_table_t *env,
                                            void *buffer,
                                            apr_size_t buflen,
                                            int *starting_elem)
{
    apr_status_t rv = APR_SUCCESS;
    const apr_array_header_t *envarr;
    const apr_table_entry_t *elts;
    unsigned char *itr;
    int i;

    if (!env || !starting_elem || *starting_elem < 0
        || (!buffer && buflen > 0)) {
        return APR_EINVAL;
    }

    envarr = apr_table_elts(env);
    elts = (const apr_table_entry_t *) envarr->elts;

    itr = (unsigned char *)buffer;

    for (i = *starting_elem; i < envarr->nelts; ) {
        apr_size_t keylen, vallen, pair_len;

        if (!elts[i].key) {
            (*starting_elem)++;
            i++;
            continue;
        }

        keylen = strlen(elts[i].key);
        vallen = elts[i].val ? strlen(elts[i].val) : 0;

        /* Validate total record size atomically before writing any bytes
         * so APR_ENOSPC never leaves a partial name-value pair in buffer. */
        if (ap_fcgi_nvpair_len(keylen, vallen, &pair_len) != APR_SUCCESS
            || pair_len > buflen) {
            rv = APR_ENOSPC; /* overflow */
            break;
        }

        if ((keylen >> 7) == 0) {
            itr[0] = (unsigned char)(keylen & 0xff);
            itr += 1;
        }
        else {
            itr[0] = (unsigned char)(((keylen >> 24) & 0x7f) | 0x80);
            itr[1] = (unsigned char)((keylen >> 16) & 0xff);
            itr[2] = (unsigned char)((keylen >> 8) & 0xff);
            itr[3] = (unsigned char)(keylen & 0xff);
            itr += 4;
        }

        if ((vallen >> 7) == 0) {
            itr[0] = (unsigned char)(vallen & 0xff);
            itr += 1;
        }
        else {
            itr[0] = (unsigned char)(((vallen >> 24) & 0x7f) | 0x80);
            itr[1] = (unsigned char)((vallen >> 16) & 0xff);
            itr[2] = (unsigned char)((vallen >> 8) & 0xff);
            itr[3] = (unsigned char)(vallen & 0xff);
            itr += 4;
        }

        if (keylen > 0) {
            memcpy(itr, elts[i].key, keylen);
            itr += keylen;
        }

        if (vallen > 0) {
            memcpy(itr, elts[i].val, vallen);
            itr += vallen;
        }

        buflen -= pair_len;
        (*starting_elem)++;
        i++;

        if (buflen == 0) {
            break; /* filled up predicted space, as expected */
        }
    }

    if (rv != APR_SUCCESS && r != NULL) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(02492)
                      "ap_fcgi_encode_env: out of space "
                      "encoding environment");
    }

    return rv;
}
