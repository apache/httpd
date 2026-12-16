/*      Copyright (c) 2003-11, WebThing Ltd
 *      Copyright (c) 2011-, The Apache Software Foundation
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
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

/*      GO_FASTER
        You can #define GO_FASTER to disable trace logging.
*/

#ifdef GO_FASTER
#define VERBOSE(x)
#define VERBOSEB(x)
#else
#define VERBOSE(x) if (verbose) x
#define VERBOSEB(x) if (verbose) {x}
#endif

/* libxml2 includes unicode/[...].h files which uses C++ comments */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic warning "-Wcomment"
#elif defined(__GNUC__)
#if __GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6)
#pragma GCC diagnostic push
#pragma GCC diagnostic warning "-Wcomment"
#endif
#endif

/* libxml2 */
#include <libxml/HTMLparser.h>

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#if __GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6)
#pragma GCC diagnostic pop
#endif
#endif

#include "http_protocol.h"
#include "http_config.h"
#include "http_log.h"
#include "apr_strings.h"
#include "apr_hash.h"
#include "apr_strmatch.h"
#include "apr_lib.h"

#include "apr_optional.h"
#include "mod_xml2enc.h"
#include "http_request.h"
#include "ap_expr.h"
#include "util_varbuf.h"

/* globals set once at startup */
static ap_rxplus_t *old_expr;
static ap_regex_t *seek_meta;
static const apr_strmatch_pattern* seek_content;
static apr_status_t (*xml2enc_charset)(request_rec*, xmlCharEncoding*, const char**) = NULL;
static apr_status_t (*xml2enc_filter)(request_rec*, const char*, unsigned int) = NULL;

module AP_MODULE_DECLARE_DATA proxy_html_module;

#define M_HTML                  0x01
#define M_EVENTS                0x02
#define M_CDATA                 0x04
#define M_REGEX                 0x08
#define M_ATSTART               0x10
#define M_ATEND                 0x20
#define M_LAST                  0x40
#define M_NOTLAST               0x80
#define M_INTERPOLATE_TO        0x100
#define M_INTERPOLATE_FROM      0x200

typedef struct {
    const char *val;
} tattr;
typedef struct {
    unsigned int start;
    unsigned int end;
} meta;
typedef struct urlmap {
    struct urlmap *next;
    unsigned int flags;
    unsigned int regflags;
    union {
        const char *c;
        ap_regex_t *r;
    } from;
    const char *to;
    ap_expr_info_t *cond;
} urlmap;
typedef struct {
    urlmap *map;
    const char *doctype;
    const char *etag;
    unsigned int flags;
    int bufsz;
    apr_size_t maxbufsz;
    int maxbufsz_set;
    apr_hash_t *links;
    apr_array_header_t *events;
    const char *charset_out;
    int extfix;
    int metafix;
    int strip_comments;
    int interp;
    int enabled;
} proxy_html_conf;
typedef struct {
    ap_filter_t *f;
    proxy_html_conf *cfg;
    htmlParserCtxtPtr parser;
    apr_bucket_brigade *bb;
    struct ap_varbuf vb;
    const char *encoding;
    urlmap *map;
    const char *etag;
    char rbuf[4];
    apr_size_t rlen;
    apr_size_t rmin;
    int overflow;       /* buffered text went over the limit */
} saxctxt;

#define DEFAULT_BUFSZ (8192)

/* Cleaning up documents to HTML 4.01 or XHTML 1.0 relies on the element
 * and attribute tables which libxml2 2.14 no longer has.
 */
#if LIBXML_VERSION < 21400
#define PROXY_HTML_ENFORCE 1
#endif

#ifndef PROXY_HTML_ENFORCE
/* Elements which have no content and no end tag. */
static const char *const empty_elts[] = {
    "area", "base", "basefont", "bgsound", "br", "col", "embed", "frame",
    "hr", "img", "input", "isindex", "keygen", "link", "meta", "param",
    "source", "track", "wbr", NULL
};

static int is_empty_elt(const char *name)
{
    const char *const *e;

    for (e = empty_elts; *e; e++) {
        if (!ap_cstr_casecmp(name, *e))
            return 1;
    }
    return 0;
}
#endif
#define DEFAULT_MAXBUFSZ (1024 * 1024)

#define NORM_LC 0x1
#define NORM_MSSLASH 0x2
#define NORM_RESET 0x4
static htmlSAXHandler sax;

typedef enum { ATTR_IGNORE, ATTR_URI, ATTR_EVENT } rewrite_t;

#ifdef PROXY_HTML_ENFORCE
static const char *const fpi_html =
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01//EN\">\n";
static const char *const fpi_html_legacy =
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n";
static const char *const fpi_xhtml =
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n";
static const char *const fpi_xhtml_legacy =
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n";
#endif
static const char *const fpi_html5 = "<!DOCTYPE html>\n";
static const char *const html_etag = ">";
static const char *const xhtml_etag = " />";
/*#define DEFAULT_DOCTYPE fpi_html */
static const char *const DEFAULT_DOCTYPE = "";
#define DEFAULT_ETAG html_etag

static void normalise(unsigned int flags, struct ap_varbuf *vb)
{
    apr_size_t n;
    if (flags & NORM_LC)
        for (n = 0; n < vb->strlen; ++n)
            vb->buf[n] = apr_tolower(vb->buf[n]);

    if (flags & NORM_MSSLASH)
        for (n = 0; n < vb->strlen; ++n)
            if (vb->buf[n] == '\\')
                vb->buf[n] = '/';

}
#define consume_buffer(ctx,inbuf,bytes,flag) \
        htmlParseChunk(ctx->parser, inbuf, bytes, flag)

#define AP_fwrite(ctx,inbuf,bytes,flush) \
        ap_fwrite(ctx->f->next, ctx->bb, inbuf, bytes);

/* This is always utf-8 on entry.  We can convert charset within FLUSH */
#define FLUSH AP_fwrite(ctx, (chars+begin), (i-begin), 0); begin = i+1
static void pcharacters(void *ctxt, const xmlChar *uchars, int length)
{
    const char *chars = (const char*) uchars;
    saxctxt *ctx = (saxctxt*) ctxt;
    int i;
    int begin;
    for (begin=i=0; i<length; i++) {
        switch (chars[i]) {
        case '&' : FLUSH; ap_fputs(ctx->f->next, ctx->bb, "&amp;"); break;
        case '<' : FLUSH; ap_fputs(ctx->f->next, ctx->bb, "&lt;"); break;
        case '>' : FLUSH; ap_fputs(ctx->f->next, ctx->bb, "&gt;"); break;
        case '"' : FLUSH; ap_fputs(ctx->f->next, ctx->bb, "&quot;"); break;
        default : break;
        }
    }
    FLUSH;
}

/* Whether a successful match's offsets are within [start, len] and in
 * order.  Some PCRE versions accept \K in a lookaround, which can report
 * a match starting after its end or before the start offset; such a match
 * is treated as no match.
 */
static int match_in_range(const ap_regmatch_t *m, apr_size_t start,
                          apr_size_t len)
{
    int ok = (m->rm_so >= 0
              && (apr_size_t)m->rm_so >= start
              && m->rm_so <= m->rm_eo
              && (apr_size_t)m->rm_eo <= len);
    AP_DEBUG_ASSERT(ok);
    return ok;
}

static void dump_content(saxctxt *ctx)
{
    urlmap *m;
    char *found;
    size_t s_from, s_to;
    size_t match;
    int nmatch, eflags, i;
    ap_regmatch_t pmatch[10];
    size_t len, offs;
    urlmap *themap = ctx->map;
    struct ap_varbuf temp;
#ifndef GO_FASTER
    int verbose = APLOGrtrace1(ctx->f->r);
#endif

    /* Ensure buffer is null-terminated and strlen is set */
    if (ctx->vb.strlen == AP_VARBUF_UNKNOWN) {
        ctx->vb.strlen = strlen(ctx->vb.buf);
    }

    ap_varbuf_init(ctx->f->r->pool, &temp, 0);

    /* parse the text for URLs */
    for (m = themap; m; m = m->next) {
        if (!(m->flags & M_CDATA))
            continue;
        if (m->flags & M_REGEX) {
            temp.strlen = 0;
            nmatch = 10;
            offs = 0;
            eflags = 0;
            len = strlen(ctx->vb.buf);
            do {
                /* Match from the current offset in the whole buffer (so that
                 * ^, \b, lookbehinds... keep their meaning), the offsets are
                 * then made relative to offs below.
                 */
                if (ap_regexec_ex(m->from.r, ctx->vb.buf, len, offs,
                                  nmatch, pmatch, eflags)
                    || !match_in_range(&pmatch[0], offs, len)) {
                    if (!eflags) {
                        break;
                    }
                    /* No non-empty match right after an empty one, consume
                     * the next char and retry a "normal" match from there.
                     */
                    ap_varbuf_strmemcat(&temp, ctx->vb.buf+offs, 1);
                    ++offs;
                    eflags = 0;
                    continue;
                }
                for (i = 0; i < nmatch; ++i) {
                    if (pmatch[i].rm_so >= 0) {
                        pmatch[i].rm_so -= offs;
                        pmatch[i].rm_eo -= offs;
                    }
                }
                match = pmatch[0].rm_so;
                s_from = pmatch[0].rm_eo - match;
                VERBOSEB(
                    const char *f = apr_pstrndup(ctx->f->r->pool,
                    ctx->vb.buf + offs + match, s_from);
                    ap_log_rerror(APLOG_MARK, APLOG_TRACE3, 0, ctx->f->r,
                                  "C/RX: match at %s, substituting with pattern %s",
                                  f, m->to);
                )
                /* Copy text before the match */
                ap_varbuf_strmemcat(&temp, ctx->vb.buf+offs, match);
                /* Append the substitution */
                ap_varbuf_regsub(&temp, m->to, ctx->vb.buf+offs, nmatch, pmatch, 0);
                /* Continue past the match */
                offs += pmatch[0].rm_eo;
                /* After an empty match, the same (empty) match at the same
                 * position would loop forever: like pcre2_substitute() or
                 * Perl's /g, ask for a non-empty match at this position
                 * first, otherwise skip a char (above).
                 */
                eflags = (s_from == 0) ? AP_REG_NOTEMPTY_ATSTART | AP_REG_ANCHORED
                                       : 0;
            } while (ctx->vb.buf[offs]);
            /* Copy any remaining text */
            ap_varbuf_strcat(&temp, ctx->vb.buf+offs);
            /* Replace the original buffer with the result */
            ctx->vb.strlen = 0;
            ap_varbuf_strmemcat(&ctx->vb, temp.buf, temp.strlen);
        }
        else {
            s_from = strlen(m->from.c);
            s_to = strlen(m->to);
            for (found = strstr(ctx->vb.buf, m->from.c); found;
                 found = strstr(ctx->vb.buf+match+s_to, m->from.c)) {
                match = found - ctx->vb.buf;
                if ((m->flags & M_ATSTART) && (match != 0))
                    break;
                len = ctx->vb.strlen;
                if ((m->flags & M_ATEND) && (match < (len - s_from)))
                    continue;
                VERBOSE(ap_log_rerror(APLOG_MARK, APLOG_TRACE3, 0, ctx->f->r,
                                      "C: matched %s, substituting %s",
                                      m->from.c, m->to));
                if (s_to > s_from) {
                    ap_varbuf_grow(&ctx->vb, len + s_to - s_from);
                    memmove(ctx->vb.buf+match+s_to, ctx->vb.buf+match+s_from,
                            len + 1 - s_from - match);
                    memcpy(ctx->vb.buf+match, m->to, s_to);
                }
                else {
                    memcpy(ctx->vb.buf+match, m->to, s_to);
                    memmove(ctx->vb.buf+match+s_to, ctx->vb.buf+match+s_from,
                            len + 1 - s_from - match);
                }
                ctx->vb.strlen = len - s_from + s_to;
            }
        }
    }
    AP_fwrite(ctx, ctx->vb.buf, ctx->vb.strlen, 1);
    ap_varbuf_free(&temp);
}
static void pinternalSubset(void* ctxt, const xmlChar *name,
                            const xmlChar *externalID, const xmlChar *sysID)
{
    saxctxt* ctx = (saxctxt*) ctxt;
    if (!ctxt || !name) {
        /* sanity check */
        return;
    }
    if (ctx->cfg->doctype != DEFAULT_DOCTYPE) {
        /* do nothing if overridden in config */
        return;
    }
    ap_fputstrs(ctx->f->next, ctx->bb, "<!DOCTYPE ", (const char *)name, NULL);
    if (externalID) {
        if (!ap_cstr_casecmp((const char*)name, "html") &&
            !ap_cstr_casecmpn((const char *)externalID, "-//W3C//DTD XHTML ", 18)) {
            ctx->etag = xhtml_etag;
        }
        else {
            ctx->etag = html_etag;
        }
        ap_fputstrs(ctx->f->next, ctx->bb, " PUBLIC \"", (const char *)externalID, "\"", NULL);
    if (sysID)
        ap_fputstrs(ctx->f->next, ctx->bb, " \"", (const char *)sysID, "\"", NULL);
    }
    ap_fputs(ctx->f->next, ctx->bb, ">\n");
}

/* Buffer text which is rewritten when the element ends.  If the buffer
 * would grow beyond ProxyHTMLMaxBufSize, write out what it holds and
 * pass through the rest of the text up to the end of the element,
 * none of it rewritten.
 */
static void buffer_text(saxctxt *ctx, const char *chars, apr_size_t length)
{
    apr_size_t max = ctx->cfg->maxbufsz;

    if (!ctx->overflow && max
        && (ctx->vb.strlen > max || length > max - ctx->vb.strlen)) {
        ap_log_rerror(APLOG_MARK, APLOG_WARNING, 0, ctx->f->r, APLOGNO(10706)
                      "Inline script, stylesheet or comment larger than "
                      "ProxyHTMLMaxBufSize (%" APR_SIZE_T_FMT
                      " bytes), not rewritten", max);
        AP_fwrite(ctx, ctx->vb.buf, ctx->vb.strlen, 0);
        ctx->vb.strlen = 0;
        ctx->overflow = 1;
    }
    if (ctx->overflow) {
        AP_fwrite(ctx, chars, length, 0);
    }
    else {
        ap_varbuf_strmemcat(&ctx->vb, chars, length);
    }
}

static void pcdata(void *ctxt, const xmlChar *uchars, int length)
{
    const char *chars = (const char*) uchars;
    saxctxt *ctx = (saxctxt*) ctxt;
    if (ctx->cfg->extfix > 0) {
        buffer_text(ctx, chars, length);
    }
    else {
        /* not sure if this should force-flush
         * (i.e. can one cdata section come in multiple calls?)
         */
        AP_fwrite(ctx, chars, length, 0);
    }
}
static void pcomment(void *ctxt, const xmlChar *uchars)
{
    const char *chars = (const char*) uchars;
    saxctxt *ctx = (saxctxt*) ctxt;
    if (ctx->cfg->strip_comments > 0)
        return;

    if (ctx->cfg->extfix > 0) {
        buffer_text(ctx, "<!--", 4);
        buffer_text(ctx, chars, strlen(chars));
        buffer_text(ctx, "-->", 3);
    }
    else {
        ap_fputs(ctx->f->next, ctx->bb, "<!--");
        AP_fwrite(ctx, chars, strlen(chars), 1);
        ap_fputs(ctx->f->next, ctx->bb, "-->");
    }
}

static void pendElement(void *ctxt, const xmlChar *uname)
{
    saxctxt *ctx = (saxctxt*) ctxt;
    const char *name = (const char*) uname;
#ifdef PROXY_HTML_ENFORCE
    const htmlElemDesc* desc = htmlTagLookup(uname);
    int empty = desc && desc->empty;

    if ((ctx->cfg->doctype == fpi_html) || (ctx->cfg->doctype == fpi_xhtml)) {
        /* enforce html */
        if (!desc || desc->depr)
            return;
    
    }
    else if ((ctx->cfg->doctype == fpi_html_legacy)
             || (ctx->cfg->doctype == fpi_xhtml_legacy)) {
        /* enforce html legacy */
        if (!desc)
            return;
    }
#else
    int empty = is_empty_elt(name);
#endif
    /* TODO - implement HTML "allowed here" using the stack */
    /* nah.  Keeping the stack is too much overhead */

    if (ctx->vb.strlen > 0) {
        dump_content(ctx);
        ctx->vb.strlen = 0;     /* having dumped it, we can re-use the memory */
    }
    ctx->overflow = 0;
    if (!empty) {
        ap_fprintf(ctx->f->next, ctx->bb, "</%s>", name);
    }
}

static void pstartElement(void *ctxt, const xmlChar *uname,
                          const xmlChar** uattrs)
{
#ifdef PROXY_HTML_ENFORCE
    int required_attrs;
    int enforce = 0;
#endif
    int num_match;
    size_t offs, len;
    rewrite_t is_uri;
    const char** a;
    urlmap *m;
    size_t s_to, s_from, match;
    char *found;
    saxctxt *ctx = (saxctxt*) ctxt;
    size_t nmatch;
    int eflags;
    ap_regmatch_t pmatch[10];
#ifndef GO_FASTER
    int verbose = APLOGrtrace1(ctx->f->r);
#endif
    apr_array_header_t *linkattrs;
    int i;
    const char *name = (const char*) uname;
    const char** attrs = (const char**) uattrs;
#ifdef PROXY_HTML_ENFORCE
    const htmlElemDesc* desc = htmlTagLookup(uname);
    int empty = desc && desc->empty;
#else
    int empty = is_empty_elt(name);
#endif
    urlmap *themap = ctx->map;
    const char *accept_charset = NULL;
    struct ap_varbuf temp;


#ifdef HAVE_STACK
    const void** descp;
#endif
#ifdef PROXY_HTML_ENFORCE
    if ((ctx->cfg->doctype == fpi_html) || (ctx->cfg->doctype == fpi_xhtml)) {
        /* enforce html */
        if (!desc || desc->depr) {
            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, ctx->f->r, APLOGNO(01416)
                          "Bogus HTML element %s dropped", name);
            return;
        }
        enforce = 2;
    }
    else if ((ctx->cfg->doctype == fpi_html_legacy)
             || (ctx->cfg->doctype == fpi_xhtml_legacy)) {
        /* enforce html legacy */
        if (!desc) {
            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, ctx->f->r, APLOGNO(01417)
                          "Deprecated HTML element %s dropped", name);
            return;
        }
        enforce = 1;
    }
#endif
#ifdef HAVE_STACK
    descp = apr_array_push(ctx->stack);
    *descp = desc;
    /* TODO - implement HTML "allowed here" */
#endif

    /* PR#64443: for <FORM>, insert accept-charset attribute if necessary
     * It's necessary if we've changed the charset (i.e. input not UTF-8)
     *  UNLESS someone has taken charge.
     * If there's already an accept-charset, then the backend is in charge.
     * If ProxyHTMLCharsetOut is set, the sysop has taken charge.
     */
    if ((xml2enc_charset != NULL) && (ctx->cfg->charset_out == NULL)
        && !strcasecmp(name, "FORM")) {
        xmlCharEncoding enc;
        if ((xml2enc_charset(ctx->f->r, &enc, &accept_charset) != APR_SUCCESS)
            || (enc == XML_CHAR_ENCODING_UTF8)) {
            accept_charset = NULL;  /* Now pay attention if not NULL */
        }
    }

    ap_varbuf_init(ctx->f->r->pool, &temp, 0);

    ap_fputc(ctx->f->next, ctx->bb, '<');
    ap_fputs(ctx->f->next, ctx->bb, name);

#ifdef PROXY_HTML_ENFORCE
    required_attrs = 0;
    if ((enforce > 0) && (desc != NULL) && (desc->attrs_req != NULL))
        for (a = desc->attrs_req; *a; a++)
            ++required_attrs;
#endif

    if (attrs) {
        linkattrs = apr_hash_get(ctx->cfg->links, name, APR_HASH_KEY_STRING);
        for (a = attrs; *a; a += 2) {
#ifdef PROXY_HTML_ENFORCE
            if (desc && enforce > 0) {
                switch (htmlAttrAllowed(desc, (xmlChar*)*a, 2-enforce)) {
                case HTML_INVALID:
                    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, ctx->f->r, APLOGNO(01418)
                                  "Bogus HTML attribute %s of %s dropped",
                                  *a, name);
                    continue;
                case HTML_DEPRECATED:
                    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, ctx->f->r, APLOGNO(01419)
                                  "Deprecated HTML attribute %s of %s dropped",
                                  *a, name);
                    continue;
                case HTML_REQUIRED:
                    required_attrs--;   /* cross off the number still needed */
                /* fallthrough - required implies valid */
                default:
                    break;
                }
            }
#endif
            ctx->vb.strlen = 0;
            ctx->vb.buf[0] = '\0';
            if (a[1]) {
                ap_varbuf_strcat(&ctx->vb, a[1]);
                is_uri = ATTR_IGNORE;
                if (linkattrs) {
                    tattr *attrs = (tattr*) linkattrs->elts;
                    for (i=0; i < linkattrs->nelts; ++i) {
                        if (!strcmp(*a, attrs[i].val)) {
                            is_uri = ATTR_URI;
                            break;
                        }
                    }
                }
                if ((is_uri == ATTR_IGNORE) && ctx->cfg->extfix > 0
                    && (ctx->cfg->events != NULL)) {
                    for (i=0; i < ctx->cfg->events->nelts; ++i) {
                        tattr *attrs = (tattr*) ctx->cfg->events->elts;
                        if (!strcmp(*a, attrs[i].val)) {
                            is_uri = ATTR_EVENT;
                            break;
                        }
                    }
                }
                switch (is_uri) {
                case ATTR_URI:
                    num_match = 0;
                    for (m = themap; m; m = m->next) {
                        if (!(m->flags & M_HTML))
                            continue;
                        if (m->flags & M_REGEX) {
                            nmatch = 10;
                            if (!ap_regexec(m->from.r, ctx->vb.buf, nmatch,
                                            pmatch, 0)
                                && match_in_range(&pmatch[0], 0,
                                                  strlen(ctx->vb.buf))) {
                                ++num_match;
                                match = pmatch[0].rm_so;
                                s_from = pmatch[0].rm_eo - match;
                                VERBOSE({
                                    const char *f;
                                    f = apr_pstrndup(ctx->f->r->pool,
                                                     ctx->vb.buf + match, s_from);
                                    ap_log_rerror(APLOG_MARK, APLOG_TRACE3, 0,
                                                  ctx->f->r,
                                         "H/RX: match at %s, substituting with pattern %s",
                                                  f, m->to);
                                })
                                temp.strlen = 0;
                                /* Copy text before match */
                                ap_varbuf_strmemcat(&temp, ctx->vb.buf, match);
                                /* Append substitution */
                                ap_varbuf_regsub(&temp, m->to, ctx->vb.buf, nmatch, pmatch, 0);
                                /* Copy text after match */
                                ap_varbuf_strcat(&temp, ctx->vb.buf + pmatch[0].rm_eo);
                                /* Replace buffer */
                                ctx->vb.strlen = 0;
                                ap_varbuf_strmemcat(&ctx->vb, temp.buf, temp.strlen);
                            }
                        } else {
                            s_from = strlen(m->from.c);
                            if (!strncasecmp(ctx->vb.buf, m->from.c, s_from)) {
                                ++num_match;
                                s_to = strlen(m->to);
                                len = ctx->vb.strlen;
                                VERBOSE(ap_log_rerror(APLOG_MARK, APLOG_TRACE3,
                                                      0, ctx->f->r,
                                              "H: matched %s, substituting %s",
                                                      m->from.c, m->to));
                                if (s_to > s_from) {
                                    ap_varbuf_grow(&ctx->vb, len + s_to - s_from);
                                    memmove(ctx->vb.buf+s_to, ctx->vb.buf+s_from,
                                            len + 1 - s_from);
                                    memcpy(ctx->vb.buf, m->to, s_to);
                                }
                                else {     /* it fits in the existing space */
                                    memcpy(ctx->vb.buf, m->to, s_to);
                                    memmove(ctx->vb.buf+s_to, ctx->vb.buf+s_from,
                                            len + 1 - s_from);
                                }
                                ctx->vb.strlen = len - s_from + s_to;
                                break;
                            }
                        }
                        /* URIs only want one match unless overridden in the config */
                        if ((num_match > 0) && !(m->flags & M_NOTLAST))
                            break;
                    }
                    break;
                case ATTR_EVENT:
                    for (m = themap; m; m = m->next) {
                        num_match = 0;        /* reset here since we're working per-rule */
                        if (!(m->flags & M_EVENTS))
                            continue;
                        if (m->flags & M_REGEX) {
                            temp.strlen = 0;
                            nmatch = 10;
                            offs = 0;
                            eflags = 0;
                            len = strlen(ctx->vb.buf);
                            do {
                                /* See dump_content() */
                                if (ap_regexec_ex(m->from.r, ctx->vb.buf, len,
                                                  offs, nmatch, pmatch,
                                                  eflags)
                                    || !match_in_range(&pmatch[0], offs,
                                                       len)) {
                                    if (!eflags) {
                                        break;
                                    }
                                    ap_varbuf_strmemcat(&temp, ctx->vb.buf+offs, 1);
                                    ++offs;
                                    eflags = 0;
                                    continue;
                                }
                                for (i = 0; i < (int)nmatch; ++i) {
                                    if (pmatch[i].rm_so >= 0) {
                                        pmatch[i].rm_so -= offs;
                                        pmatch[i].rm_eo -= offs;
                                    }
                                }
                                match = pmatch[0].rm_so;
                                s_from = pmatch[0].rm_eo - match;
                                VERBOSE({
                                    const char *f;
                                    f = apr_pstrndup(ctx->f->r->pool,
                                                     ctx->vb.buf + offs + match, s_from);
                                    ap_log_rerror(APLOG_MARK, APLOG_TRACE3, 0,
                                                  ctx->f->r,
                                           "E/RX: match at %s, substituting with pattern %s",
                                                  f, m->to);
                                })
                                /* Copy text before match */
                                ap_varbuf_strmemcat(&temp, ctx->vb.buf+offs, match);
                                /* Append substitution */
                                ap_varbuf_regsub(&temp, m->to, ctx->vb.buf+offs, nmatch, pmatch, 0);
                                /* Continue past the match */
                                offs += pmatch[0].rm_eo;
                                ++num_match;
                                eflags = (s_from == 0)
                                         ? AP_REG_NOTEMPTY_ATSTART | AP_REG_ANCHORED
                                         : 0;
                            } while (ctx->vb.buf[offs]);
                            /* Copy any remaining text */
                            ap_varbuf_strcat(&temp, ctx->vb.buf+offs);
                            /* Replace buffer */
                            ctx->vb.strlen = 0;
                            ap_varbuf_strmemcat(&ctx->vb, temp.buf, temp.strlen);
                        }
                        else {
                            found = strstr(ctx->vb.buf, m->from.c);
                            if ((m->flags & M_ATSTART) && (found != ctx->vb.buf))
                                continue;
                            while (found) {
                                s_from = strlen(m->from.c);
                                s_to = strlen(m->to);
                                match = found - ctx->vb.buf;
                                if ((s_from < strlen(found))
                                    && (m->flags & M_ATEND)) {
                                    found = strstr(ctx->vb.buf+match+s_from,
                                                   m->from.c);
                                    continue;
                                }
                                else {
                                    found = strstr(ctx->vb.buf+match+s_to,
                                                   m->from.c);
                                }
                                VERBOSE(ap_log_rerror(APLOG_MARK, APLOG_TRACE3,
                                                      0, ctx->f->r,
                                              "E: matched %s, substituting %s",
                                                      m->from.c, m->to));
                                len = ctx->vb.strlen;
                                if (s_to > s_from) {
                                    ap_varbuf_grow(&ctx->vb, len + s_to - s_from);
                                    memmove(ctx->vb.buf+match+s_to,
                                            ctx->vb.buf+match+s_from,
                                            len + 1 - s_from - match);
                                    memcpy(ctx->vb.buf+match, m->to, s_to);
                                }
                                else {
                                    memcpy(ctx->vb.buf+match, m->to, s_to);
                                    memmove(ctx->vb.buf+match+s_to,
                                            ctx->vb.buf+match+s_from,
                                            len + 1 - s_from - match);
                                }
                                ctx->vb.strlen = len - s_from + s_to;
                                ++num_match;
                            }
                        }
                        if (num_match && (m->flags & M_LAST))
                            break;
                    }
                    break;
                case ATTR_IGNORE:
                    break;
                }
            }
            if (!a[1])
                ap_fputstrs(ctx->f->next, ctx->bb, " ", a[0], NULL);
            else {

                if (ctx->cfg->flags != 0)
                    normalise(ctx->cfg->flags, &ctx->vb);

                /* write the attribute, using pcharacters to html-escape
                   anything that needs it in the value.
                */
                ap_fputstrs(ctx->f->next, ctx->bb, " ", a[0], "=\"", NULL);
                pcharacters(ctx, (const xmlChar*)ctx->vb.buf, ctx->vb.strlen);
                ap_fputc(ctx->f->next, ctx->bb, '"');
            }
            /* PR#64443: watch for accept-charset from backend */
            if (accept_charset && !strcasecmp(a[0], "accept-charset")) {
                accept_charset = NULL;
            }
        }
    }
    /* PR#64443: we've seen all we need, so add accept-charset if necessary */
    if (accept_charset != NULL) {
        ap_fprintf(ctx->f->next, ctx->bb, " accept-charset=\"%s\"",
                   accept_charset);
    }
    ctx->vb.strlen = 0;
    ctx->overflow = 0;
    if (empty)
        ap_fputs(ctx->f->next, ctx->bb, ctx->etag);
    else
        ap_fputc(ctx->f->next, ctx->bb, '>');

#ifdef PROXY_HTML_ENFORCE
    if ((enforce > 0) && (required_attrs > 0)) {
        /* if there are more required attributes than we found then complain */
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, ctx->f->r, APLOGNO(01420)
                      "HTML element %s is missing %d required attributes",
                      name, required_attrs);
    }
#endif
    ap_varbuf_free(&temp);
}

static meta *metafix(request_rec *r, const char *buf, apr_size_t len)
{
    meta *ret = NULL;
    size_t offs = 0;
    const char *p;
    const char *q;
    const char *end = buf + len;
    char *header;
    char *content;
    ap_regmatch_t pmatch[2];
    char delim;

    while (offs < len &&
           !ap_regexec_len(seek_meta, buf + offs, len - offs, 2, pmatch, 0)) {
        header = NULL;
        content = NULL;
        p = buf+offs+pmatch[1].rm_eo;
        while (++p < end && !apr_isalpha(*p));
        for (q = p; q < end && (apr_isalnum(*q) || (*q == '-')); ++q);
        if (q == p) {
            /* No header name (the tag ran up against the end of the
             * buffer); nothing to lift, so skip past this match.
             */
            offs += pmatch[0].rm_eo;
            continue;
        }
        header = apr_pstrmemdup(r->pool, p, q-p);
        if (!ap_cstr_casecmpn(header, "Content-Type", 12)) {
            ret = apr_palloc(r->pool, sizeof(meta));
            ret->start = offs+pmatch[0].rm_so;
            ret->end = offs+pmatch[0].rm_eo;
        }
        else {
            /* find content=... string */
            p = apr_strmatch(seek_content, buf+offs+pmatch[0].rm_so,
                              pmatch[0].rm_eo - pmatch[0].rm_so);
            /* if it doesn't contain "content", ignore, don't crash! */
            if (p != NULL) {
                while (p < end && *p) {
                    p += 7;
                    while (p < end && apr_isspace(*p))
                        ++p;
                    /* XXX Should we search for another content= pattern? */
                    if (p >= end || *p != '=')
                        break;
                    while (++p < end && apr_isspace(*p));
                    if (p < end && ((*p == '\'') || (*p == '"'))) {
                        delim = *p++;
                        for (q = p; q < end && *q != delim; ++q);
                        /* No terminating delimiter found? Skip the bogus directive */
                        if (q >= end || *q != delim)
                           break;
                    } else {
                        for (q = p; q < end && !apr_isspace(*q) && (*q != '>'); ++q);
                    }
                    content = apr_pstrmemdup(r->pool, p, q-p);
                    break;
                }
            }
        }
        if (header && content) {
#ifndef GO_FASTER
            ap_log_rerror(APLOG_MARK, APLOG_TRACE2, 0, r,
                          "Adding header [%s: %s] from HTML META",
                          header, content); 
#endif
            apr_table_setn(r->headers_out, header, content);
        }
        offs += pmatch[0].rm_eo;
    }
    return ret;
}

static const char *interpolate_vars(request_rec *r, const char *str)
{
    const char *start;
    const char *end;
    const char *delim;
    const char *before;
    const char *after;
    const char *replacement;
    const char *var;
    for (;;) {
        if ((start = ap_strstr_c(str, "${")) == NULL)
            break;

        if ((end = ap_strchr_c(start+2, '}')) == NULL)
            break;

        delim = ap_strchr_c(start+2, '|');

        /* Restrict delim to ${...} */
        if (delim && delim >= end) {
            delim = NULL;
        }

        before = apr_pstrmemdup(r->pool, str, start-str);
        after = end+1;
        if (delim) {
            var = apr_pstrmemdup(r->pool, start+2, delim-start-2);
        }
        else {
            var = apr_pstrmemdup(r->pool, start+2, end-start-2);
        }
        replacement = apr_table_get(r->subprocess_env, var);
        if (!replacement) {
            if (delim)
                replacement = apr_pstrmemdup(r->pool, delim+1, end-delim-1);
            else
                replacement = "";
        }
        str = apr_pstrcat(r->pool, before, replacement, after, NULL);
        ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r,
                      "Interpolating %s  =>  %s", var, replacement);
    }
    return str;
}
/* Whether any rule has a regex which is compiled per request. */
static int has_request_regex(const urlmap *map)
{
    for (; map; map = map->next) {
        if ((map->flags & M_REGEX) && (map->flags & M_INTERPOLATE_FROM))
            return 1;
    }
    return 0;
}

/* Build the map for this request.  Conditions and interpolation only
 * apply with ProxyHTMLInterp on; without it the pattern of a regex rule
 * flagged for interpolation is compiled as written.
 */
static void fixup_rules(saxctxt *ctx)
{
    urlmap *newp;
    urlmap *p;
    urlmap *prev = NULL;
    request_rec *r = ctx->f->r;
    int interp = (ctx->cfg->interp > 0);

    for (p = ctx->cfg->map; p; p = p->next) {
        if (interp && p->cond != NULL) {
            const char *err;
            int ok = ap_expr_exec(r, p->cond, &err);
            if (err) {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(01421)
                              "Error evaluating expr: %s", err);
            }
            if (ok == 0) {
                continue;  /* condition is unsatisfied */
            }
        }

        newp = apr_pmemdup(r->pool, p, sizeof(urlmap));

        if (newp->flags & M_INTERPOLATE_FROM) {
            if (interp)
                newp->from.c = interpolate_vars(r, newp->from.c);
            if (!newp->from.c || !*newp->from.c)
                continue;        /* don't use empty from-pattern */
            if (newp->flags & M_REGEX) {
                const char *pattern = newp->from.c;

                newp->from.r = ap_pregcomp(r->pool, pattern, newp->regflags);
                if (!newp->from.r) {
                    ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10705)
                                  "ProxyHTMLURLMap: could not compile "
                                  "regex '%s', rule ignored", pattern);
                    continue;
                }
            }
        }
        if (interp && (newp->flags & M_INTERPOLATE_TO)) {
            newp->to = interpolate_vars(r, newp->to);
        }
        /* evaluate p->cond; continue if unsatisfied */
        /* create new urlmap with memcpy and append to map */
        /* interpolate from if flagged to do so */
        /* interpolate to if flagged to do so */

        if (prev != NULL)
            prev->next = newp;
        else
            ctx->map = newp;
        prev = newp;
    }

    if (prev)
        prev->next = NULL;
}

static saxctxt *check_filter_init (ap_filter_t *f)
{
    saxctxt *fctx;
    if (!f->ctx) {
        proxy_html_conf *cfg;
        const char *force;
        const char *errmsg = NULL;
        apr_size_t bufsz;

        cfg = ap_get_module_config(f->r->per_dir_config, &proxy_html_module);
        force = apr_table_get(f->r->subprocess_env, "PROXY_HTML_FORCE");

        if (!force) {
            if (!f->r->proxyreq) {
                errmsg = "Non-proxy request; not inserting proxy-html filter";
            }
            else if (!f->r->content_type) {
                errmsg = "No content-type; bailing out of proxy-html filter";
            }
            else if (ap_cstr_casecmpn(f->r->content_type, "text/html", 9) &&
                     ap_cstr_casecmpn(f->r->content_type,
                                 "application/xhtml+xml", 21)) {
                errmsg = "Non-HTML content; not inserting proxy-html filter";
            }
        }
        if (!cfg->links) {
            errmsg = "No links configured: nothing for proxy-html filter to do";
        }

        if (errmsg) {
#ifndef GO_FASTER
            ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, f->r, "%s", errmsg);
#endif
            return NULL;
        }

        fctx = f->ctx = apr_pcalloc(f->r->pool, sizeof(saxctxt));
        fctx->f = f;
        fctx->bb = apr_brigade_create(f->r->pool,
                                      f->r->connection->bucket_alloc);
        fctx->cfg = cfg;
        fctx->etag = cfg->etag;
        bufsz = (cfg->bufsz <= 0 || cfg->bufsz > (128 * 1024)) ? DEFAULT_BUFSZ : cfg->bufsz;
        ap_varbuf_init(f->r->pool, &fctx->vb, bufsz);
        apr_table_unset(f->r->headers_out, "Content-Length");

        if (cfg->interp > 0 || has_request_regex(cfg->map))
            fixup_rules(fctx);
        else
            fctx->map = cfg->map;
        /* defer dealing with charset_out until after sniffing charset_in
         * so we can support setting one to t'other.
         */
    }
    return f->ctx;
}

static void prepend_rbuf(saxctxt *ctxt, apr_bucket_brigade *bb)
{
    if (ctxt->rlen) {
        apr_bucket *b = apr_bucket_transient_create(ctxt->rbuf,
                                                    ctxt->rlen,
                                                    bb->bucket_alloc);
        APR_BRIGADE_INSERT_HEAD(bb, b);
        ctxt->rlen = 0;
    }
}

static apr_status_t proxy_html_filter(ap_filter_t *f, apr_bucket_brigade *bb)
{
    xmlCharEncoding enc;
    const char *buf;
    apr_size_t bytes;
#ifndef USE_OLD_LIBXML2
    int xmlopts = XML_PARSE_RECOVER | XML_PARSE_NONET |
                  XML_PARSE_NOBLANKS | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
#endif

    saxctxt *ctxt = check_filter_init(f);
    if (!ctxt) {
        ap_remove_output_filter(f);
        return ap_pass_brigade(f->next, bb);
    }

    while (!APR_BRIGADE_EMPTY(bb)) {
        apr_bucket *b = APR_BRIGADE_FIRST(bb);

        if (APR_BUCKET_IS_METADATA(b)) {
            if (APR_BUCKET_IS_EOS(b)) {
                if (ctxt->parser != NULL) {
                    consume_buffer(ctxt, "", 0, 1);
                    APR_BRIGADE_PREPEND(bb, ctxt->bb);
                }
                else {
                    prepend_rbuf(ctxt, bb);
                }
                ap_remove_output_filter(f);
                return ap_pass_brigade(f->next, bb);
            }
            else if (APR_BUCKET_IS_FLUSH(b)) {
                /* pass on flush, except at start where it would cause
                 * headers to be sent before doc sniffing
                 */
                if (ctxt->parser != NULL) {
                    ap_fflush(f->next, ctxt->bb);
                    apr_brigade_cleanup(ctxt->bb);
                }
            }
        }
        else if (apr_bucket_read(b, &buf, &bytes, APR_BLOCK_READ)
                 == APR_SUCCESS) {
            if (ctxt->parser == NULL) {
                const char *cenc;

                /* For documents smaller than four bytes, there is no reason to do
                 * HTML rewriting. The URL schema (i.e. 'http') needs four bytes alone.
                 * And the HTML parser needs at least four bytes to initialise correctly.
                 */
                ctxt->rmin += bytes;
                if (ctxt->rmin < sizeof(ctxt->rbuf)) {
                    memcpy(ctxt->rbuf + ctxt->rlen, buf, bytes);
                    ctxt->rlen += bytes;
                    apr_bucket_delete(b);
                    continue;
                }
                if (ctxt->rlen && ctxt->rlen < sizeof(ctxt->rbuf)) {
                    apr_size_t rem = sizeof(ctxt->rbuf) - ctxt->rlen;
                    memcpy(ctxt->rbuf + ctxt->rlen, buf, rem);
                    ctxt->rlen += rem;
                    buf += rem;
                    bytes -= rem;
                }

                if (!xml2enc_charset ||
                    (xml2enc_charset(f->r, &enc, &cenc) != APR_SUCCESS)) {
                    if (!xml2enc_charset)
                        ap_log_rerror(APLOG_MARK, APLOG_WARNING, 0, f->r, APLOGNO(01422)
                                      "No i18n support found.  Install mod_xml2enc if required");
                    enc = XML_CHAR_ENCODING_NONE;
                    ap_set_content_type_ex(f->r, "text/html;charset=utf-8", 1);
                }
                else {
                    /* if we wanted a non-default charset_out, insert the
                     * xml2enc filter now that we've sniffed it
                     */
                    if (ctxt->cfg->charset_out && xml2enc_filter) {
                        if (*ctxt->cfg->charset_out != '*')
                            cenc = ctxt->cfg->charset_out;
                        xml2enc_filter(f->r, cenc, ENCIO_OUTPUT);
                        ap_set_content_type(f->r,
                                            apr_pstrcat(f->r->pool,
                                                        "text/html;charset=",
                                                        cenc, NULL));
                    }
                    else /* Normal case, everything worked, utf-8 output */
                        ap_set_content_type_ex(f->r, "text/html;charset=utf-8", 1);
                }

                ap_fputs(f->next, ctxt->bb, ctxt->cfg->doctype);

                if (ctxt->rlen) {
                    ctxt->parser = htmlCreatePushParserCtxt(&sax, ctxt,
                                                            ctxt->rbuf,
                                                            ctxt->rlen,
                                                            NULL, enc);
                }
                else {
                    ctxt->parser = htmlCreatePushParserCtxt(&sax, ctxt, buf, 4,
                                                            NULL, enc);
                    buf += 4;
                    bytes -= 4;
                }
                if (ctxt->parser == NULL) {
                    prepend_rbuf(ctxt, bb);
                    ap_remove_output_filter(f);
                    return ap_pass_brigade(f->next, bb);
                }
                ctxt->rlen = 0;
                apr_pool_cleanup_register(f->r->pool, ctxt->parser,
                                          (int(*)(void*))htmlFreeParserCtxt,
                                          apr_pool_cleanup_null);
#ifndef USE_OLD_LIBXML2
                if (xmlopts = xmlCtxtUseOptions(ctxt->parser, xmlopts), xmlopts)
                    ap_log_rerror(APLOG_MARK, APLOG_WARNING, 0, f->r, APLOGNO(01423)
                                  "Unsupported parser opts %x", xmlopts);
#endif
                if (ctxt->cfg->metafix > 0) {
                    meta *m = metafix(f->r, buf, bytes);
                    if (m) {
                        consume_buffer(ctxt, buf, m->start, 0);
                        buf += m->end;
                        bytes -= m->end;
                    }
                }
            }
            consume_buffer(ctxt, buf, bytes, 0);
        }
        else {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, f->r, APLOGNO(01424)
                          "Error in bucket read");
        }

        apr_bucket_delete(b);
    }
#if 0  /* uncomment for debug */
    ap_fflush(f->next, ctxt->bb);
    apr_brigade_cleanup(ctxt->bb);
#endif
    return APR_SUCCESS;
}

static void *proxy_html_config(apr_pool_t *pool, char *x)
{
    proxy_html_conf *ret = apr_pcalloc(pool, sizeof(proxy_html_conf));
    ret->doctype = DEFAULT_DOCTYPE;
    ret->etag = DEFAULT_ETAG;
    ret->bufsz = DEFAULT_BUFSZ;
    ret->maxbufsz = DEFAULT_MAXBUFSZ;
    ret->enabled = ret->interp = ret->extfix = ret->metafix
                 = ret->strip_comments = -1;
    /* ret->interp = 1; */
    /* don't initialise links and events until they get set/used */
    return ret;
}

static void *proxy_html_merge(apr_pool_t *pool, void *BASE, void *ADD)
{
    proxy_html_conf *base = (proxy_html_conf *) BASE;
    proxy_html_conf *add = (proxy_html_conf *) ADD;
    proxy_html_conf *conf = apr_palloc(pool, sizeof(proxy_html_conf));

    /* don't merge declarations - just use the most specific */
    conf->links = (add->links == NULL) ? base->links : add->links;
    conf->events = (add->events == NULL) ? base->events : add->events;

    conf->charset_out = (add->charset_out == NULL)
                        ? base->charset_out : add->charset_out;

    if (add->map && base->map) {
        urlmap *a;
        conf->map = NULL;
        for (a = base->map; a; a = a->next) {
            urlmap *save = conf->map;
            conf->map = apr_pmemdup(pool, a, sizeof(urlmap));
            conf->map->next = save;
        }
        for (a = add->map; a; a = a->next) {
            urlmap *save = conf->map;
            conf->map = apr_pmemdup(pool, a, sizeof(urlmap));
            conf->map->next = save;
        }
    }
    else
        conf->map = add->map ? add->map : base->map;

    conf->doctype = (add->doctype == DEFAULT_DOCTYPE)
                    ? base->doctype : add->doctype;
    conf->etag = (add->etag == DEFAULT_ETAG) ? base->etag : add->etag;
    conf->bufsz = add->bufsz;
    conf->maxbufsz = add->maxbufsz_set ? add->maxbufsz : base->maxbufsz;
    conf->maxbufsz_set = add->maxbufsz_set | base->maxbufsz_set;
    if (add->flags & NORM_RESET) {
        conf->flags = add->flags ^ NORM_RESET;
        conf->metafix = (add->metafix == -1) ? 0 : add->metafix;
        conf->extfix = (add->extfix == -1) ? 0 : add->extfix;
        conf->interp = (add->interp == -1) ? 0 : add->interp;
        conf->strip_comments = (add->strip_comments == -1)
                               ? 0 : add->strip_comments;
        conf->enabled = (add->enabled == -1) ? 0 : add->enabled;
    }
    else {
        conf->flags = base->flags | add->flags;
        conf->metafix = (add->metafix == -1) ? base->metafix : add->metafix;
        conf->extfix = (add->extfix == -1) ? base->extfix : add->extfix;
        conf->interp = (add->interp == -1) ? base->interp : add->interp;
        conf->strip_comments = (add->strip_comments == -1)
                               ? base->strip_comments : add->strip_comments;
        conf->enabled = (add->enabled == -1) ? base->enabled : add->enabled;
    }
    return conf;
}
#define REGFLAG(n,s,c) ((s&&(ap_strchr_c((s),(c))!=NULL)) ? (n) : 0)
#define XREGFLAG(n,s,c) ((!s||(ap_strchr_c((s),(c))==NULL)) ? (n) : 0)
static const char *comp_urlmap(cmd_parms *cmd, urlmap *newmap,
                               const char *from, const char *to,
                               const char *flags, const char *cond)
{
    const char *err = NULL;
    newmap->flags
        = XREGFLAG(M_HTML,flags,'h')
        | XREGFLAG(M_EVENTS,flags,'e')
        | XREGFLAG(M_CDATA,flags,'c')
        | REGFLAG(M_ATSTART,flags,'^')
        | REGFLAG(M_ATEND,flags,'$')
        | REGFLAG(M_REGEX,flags,'R')
        | REGFLAG(M_LAST,flags,'L')
        | REGFLAG(M_NOTLAST,flags,'l')
        | REGFLAG(M_INTERPOLATE_TO,flags,'V')
        | REGFLAG(M_INTERPOLATE_FROM,flags,'v');

    newmap->regflags
        = REGFLAG(AP_REG_EXTENDED,flags,'x')
        | REGFLAG(AP_REG_ICASE,flags,'i')
        | REGFLAG(AP_REG_NOSUB,flags,'n')
        | REGFLAG(AP_REG_NEWLINE,flags,'s');
    newmap->to = to;

    if ((newmap->flags & M_INTERPOLATE_FROM) || !(newmap->flags & M_REGEX)) {
        newmap->from.c = from;
    }
    else {
        newmap->from.r = ap_pregcomp(cmd->pool, from, newmap->regflags);
        if (!newmap->from.r) {
            return apr_pstrcat(cmd->pool, "ProxyHTMLURLMap: could not "
                               "compile regex '", from, "'", NULL);
        }
    }
    if (cond != NULL) {
        /* back-compatibility: support old-style ENV expressions
         * by converting to ap_expr syntax.
         *
         * 1. var --> env(var)
         * 2. var=val --> env(var)=val
         * 3. !var --> !env(var)
         * 4. !var=val --> env(var)!=val
         */
        char *newcond = NULL;
        if (ap_rxplus_exec(cmd->temp_pool, old_expr, cond, &newcond)) {
           /* we got a substitution.  Check for the case (3) above
            * that the regexp gets wrong: a negation without a comparison.
            */
            if ((cond[0] == '!') && !ap_strchr_c(cond, '=')) {
                memmove(newcond+1, newcond, strlen(newcond)-1);
                newcond[0] = '!';
            }
            cond = newcond;
        }
        newmap->cond = ap_expr_parse_cmd(cmd, cond, 0, &err, NULL);
    }
    else {
        newmap->cond = NULL;
    }
    return err;
}

static const char *set_urlmap(cmd_parms *cmd, void *CFG, const char *args)
{
    proxy_html_conf *cfg = (proxy_html_conf *)CFG;
    urlmap *map;
    apr_pool_t *pool = cmd->pool;
    urlmap *newmap;
    const char *usage =
              "Usage: ProxyHTMLURLMap from-pattern to-pattern [flags] [cond]";
    const char *from;
    const char *to;
    const char *flags;
    const char *cond = NULL;
  
    if (from = ap_getword_conf(cmd->pool, &args), !from)
        return usage;
    if (to = ap_getword_conf(cmd->pool, &args), !to)
        return usage;
    flags = ap_getword_conf(cmd->pool, &args);
    if (flags && *flags)
        cond = ap_getword_conf(cmd->pool, &args);
    if (cond && !*cond)
        cond = NULL;

    /* the args look OK, so let's use them */
    newmap = apr_palloc(pool, sizeof(urlmap));
    newmap->next = NULL;
    if (cfg->map) {
        for (map = cfg->map; map->next; map = map->next);
        map->next = newmap;
    }
    else
        cfg->map = newmap;

    return comp_urlmap(cmd, newmap, from, to, flags, cond);
}

static const char *set_doctype(cmd_parms *cmd, void *CFG,
                               const char *t, const char *l)
{
    proxy_html_conf *cfg = (proxy_html_conf *)CFG;
    if (!strcasecmp(t, "auto")) {
        cfg->doctype = DEFAULT_DOCTYPE; /* activates pinternalSubset */
    }
#ifdef PROXY_HTML_ENFORCE
    else if (!strcasecmp(t, "xhtml")) {
        cfg->etag = xhtml_etag;
        if (l && !strcasecmp(l, "legacy"))
            cfg->doctype = fpi_xhtml_legacy;
        else
            cfg->doctype = fpi_xhtml;
    }
    else if (!strcasecmp(t, "html")) {
        cfg->etag = html_etag;
        if (l && !strcasecmp(l, "legacy"))
            cfg->doctype = fpi_html_legacy;
        else
            cfg->doctype = fpi_html;
    }
#else
    else if (!strcasecmp(t, "xhtml") || !strcasecmp(t, "html")) {
        return "ProxyHTMLDocType HTML and XHTML are not available "
               "with libxml2 2.14 or later";
    }
#endif
    else if (!strcasecmp(t, "html5")) {
        cfg->etag = html_etag;
        cfg->doctype = fpi_html5;
    }
    else {
        cfg->doctype = t;
        if (l && ((l[0] == 'x') || (l[0] == 'X')))
            cfg->etag = xhtml_etag;
        else
            cfg->etag = html_etag;
    }
    return NULL;
}

static const char *set_flags(cmd_parms *cmd, void *CFG, const char *arg)
{
    proxy_html_conf *cfg = CFG;
    if (arg && *arg) {
        if (!strcasecmp(arg, "lowercase"))
            cfg->flags |= NORM_LC;
        else if (!strcasecmp(arg, "dospath"))
            cfg->flags |= NORM_MSSLASH;
        else if (!strcasecmp(arg, "reset"))
            cfg->flags |= NORM_RESET;
    }
    return NULL;
}

static const char *set_maxbufsz(cmd_parms *cmd, void *CFG, const char *arg)
{
    proxy_html_conf *cfg = CFG;
    apr_off_t max;
    apr_status_t rv;

    rv = ap_size_parameter_parse(arg, &max);
    if (rv == APR_ERANGE) {
        return "ProxyHTMLMaxBufSize value too large";
    }
    if (rv != APR_SUCCESS || max < 0) {
        return "ProxyHTMLMaxBufSize must be a non-negative integer "
               "optionally suffixed with 'b', 'k', 'm' or 'g'";
    }
    cfg->maxbufsz = (apr_size_t)max;
    cfg->maxbufsz_set = 1;
    return NULL;
}

static const char *set_events(cmd_parms *cmd, void *CFG, const char *arg)
{
    tattr *attr;
    proxy_html_conf *cfg = CFG;
    if (cfg->events == NULL)
        cfg->events = apr_array_make(cmd->pool, 20, sizeof(tattr));
    attr = apr_array_push(cfg->events);
    attr->val = arg;
    return NULL;
}

static const char *set_links(cmd_parms *cmd, void *CFG,
                             const char *elt, const char *att)
{
    apr_array_header_t *attrs;
    tattr *attr;
    proxy_html_conf *cfg = CFG;

    if (cfg->links == NULL)
        cfg->links = apr_hash_make(cmd->pool);

    attrs = apr_hash_get(cfg->links, elt, APR_HASH_KEY_STRING);
    if (!attrs) {
        attrs = apr_array_make(cmd->pool, 2, sizeof(tattr*));
        apr_hash_set(cfg->links, elt, APR_HASH_KEY_STRING, attrs);
    }
    attr = apr_array_push(attrs);
    attr->val = att;
    return NULL;
}
static const command_rec proxy_html_cmds[] = {
    AP_INIT_ITERATE("ProxyHTMLEvents", set_events, NULL,
                    RSRC_CONF|ACCESS_CONF,
                    "Strings to be treated as scripting events"),
    AP_INIT_ITERATE2("ProxyHTMLLinks", set_links, NULL,
                     RSRC_CONF|ACCESS_CONF, "Declare HTML Attributes"),
    AP_INIT_RAW_ARGS("ProxyHTMLURLMap", set_urlmap, NULL,
                     RSRC_CONF|ACCESS_CONF, "Map URL From To"),
    AP_INIT_TAKE12("ProxyHTMLDoctype", set_doctype, NULL,
                   RSRC_CONF|ACCESS_CONF, "(HTML|XHTML) [Legacy]"),
    AP_INIT_ITERATE("ProxyHTMLFixups", set_flags, NULL,
                    RSRC_CONF|ACCESS_CONF, "Options are lowercase, dospath"),
    AP_INIT_FLAG("ProxyHTMLMeta", ap_set_flag_slot,
                 (void*)APR_OFFSETOF(proxy_html_conf, metafix),
                 RSRC_CONF|ACCESS_CONF, "Fix META http-equiv elements"),
    AP_INIT_FLAG("ProxyHTMLInterp", ap_set_flag_slot,
                 (void*)APR_OFFSETOF(proxy_html_conf, interp),
                 RSRC_CONF|ACCESS_CONF,
                 "Support interpolation and conditions in URLMaps"),
    AP_INIT_FLAG("ProxyHTMLExtended", ap_set_flag_slot,
                 (void*)APR_OFFSETOF(proxy_html_conf, extfix),
                 RSRC_CONF|ACCESS_CONF, "Map URLs in Javascript and CSS"),
    AP_INIT_FLAG("ProxyHTMLStripComments", ap_set_flag_slot,
                 (void*)APR_OFFSETOF(proxy_html_conf, strip_comments),
                 RSRC_CONF|ACCESS_CONF, "Strip out comments"),
    AP_INIT_TAKE1("ProxyHTMLBufSize", ap_set_int_slot,
                  (void*)APR_OFFSETOF(proxy_html_conf, bufsz),
                  RSRC_CONF|ACCESS_CONF, "Buffer size"),
    AP_INIT_TAKE1("ProxyHTMLMaxBufSize", set_maxbufsz, NULL,
                  RSRC_CONF|ACCESS_CONF,
                  "Maximum size of a script, stylesheet or comment which "
                  "is rewritten, 0 for no limit"),
    AP_INIT_TAKE1("ProxyHTMLCharsetOut", ap_set_string_slot,
                  (void*)APR_OFFSETOF(proxy_html_conf, charset_out),
                  RSRC_CONF|ACCESS_CONF, "Usage: ProxyHTMLCharsetOut charset"),
    AP_INIT_FLAG("ProxyHTMLEnable", ap_set_flag_slot,
                 (void*)APR_OFFSETOF(proxy_html_conf, enabled),
                 RSRC_CONF|ACCESS_CONF,
                 "Enable proxy-html and xml2enc filters"),
    { NULL }
};
static int mod_proxy_html(apr_pool_t *p, apr_pool_t *p1, apr_pool_t *p2)
{
    seek_meta = ap_pregcomp(p, "<meta[^>]*(http-equiv)[^>]*>",
                            AP_REG_EXTENDED|AP_REG_ICASE);
    seek_content = apr_strmatch_precompile(p, "content", 0);
    memset(&sax, 0, sizeof(htmlSAXHandler));
    sax.startElement = pstartElement;
    sax.endElement = pendElement;
    sax.characters = pcharacters;
    sax.comment = pcomment;
    sax.cdataBlock = pcdata;
    sax.internalSubset = pinternalSubset;
    xml2enc_charset = APR_RETRIEVE_OPTIONAL_FN(xml2enc_charset);
    xml2enc_filter = APR_RETRIEVE_OPTIONAL_FN(xml2enc_filter);
    if (!xml2enc_charset) {
        ap_log_perror(APLOG_MARK, APLOG_NOTICE, 0, p2, APLOGNO(01425)
                      "I18n support in mod_proxy_html requires mod_xml2enc. "
                      "Without it, non-ASCII characters in proxied pages are "
                      "likely to display incorrectly.");
    }

    /* old_expr only needs to last the life of the config phase */
    old_expr = ap_rxplus_compile(p1, "s/^(!)?(\\w+)((=)(.+))?$/reqenv('$2')$1$4'$5'/");
    return OK;
}
static void proxy_html_insert(request_rec *r)
{
    proxy_html_conf *cfg;
    cfg = ap_get_module_config(r->per_dir_config, &proxy_html_module);
    if (cfg->enabled > 0) {
        if (xml2enc_filter)
            xml2enc_filter(r, NULL, ENCIO_INPUT_CHECKS);
        ap_add_output_filter("proxy-html", NULL, r, r->connection);
    }
}
static void proxy_html_hooks(apr_pool_t *p)
{
    static const char *const aszSucc[] = { "mod_filter.c", NULL };
    ap_register_output_filter_protocol("proxy-html", proxy_html_filter,
                                       NULL, AP_FTYPE_RESOURCE,
                          AP_FILTER_PROTO_CHANGE|AP_FILTER_PROTO_CHANGE_LENGTH);
    /* move this to pre_config so old_expr is available to interpret
     * old-style conditions on URL maps.
     */
    ap_hook_pre_config(mod_proxy_html, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_insert_filter(proxy_html_insert, NULL, aszSucc, APR_HOOK_MIDDLE);
}

AP_DECLARE_MODULE(proxy_html) = {
    STANDARD20_MODULE_STUFF,
    proxy_html_config,
    proxy_html_merge,
    NULL,
    NULL,
    proxy_html_cmds,
    proxy_html_hooks
};
