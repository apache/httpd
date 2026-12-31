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

#include "apr.h"
#include "apr_lib.h"
#include "apr_strings.h"
#include "apr_escape.h"

#define APR_WANT_STRFUNC
#include "apr_want.h"

#if APR_HAVE_STDLIB_H
#include <stdlib.h>
#endif

#include "ap_config.h"
#include "httpd.h"
#include "http_config.h"
#include "http_main.h"
#include "http_log.h"
#include "http_core.h"
#include "http_protocol.h"
#include "http_request.h"       /* for sub_req_lookup_uri() */
#include "util_script.h"
#include "core.h"               /* for ap_cgilike_cl_filter() */
#include "apr_date.h"           /* For apr_date_parse_http() */
#include "util_ebcdic.h"

#ifdef OS2
#define INCL_DOS
#include <os2.h>
#endif

/*
 * Various utility functions which are common to a whole lot of
 * script-type extensions mechanisms, and might as well be gathered
 * in one place (if only to avoid creating inter-module dependencies
 * where there don't have to be).
 */

/* we know core's module_index is 0 */
#undef APLOG_MODULE_INDEX
#define APLOG_MODULE_INDEX AP_CORE_MODULE_INDEX

static char *http2env(request_rec *r, const char *w)
{
    char *res = (char *)apr_palloc(r->pool, sizeof("HTTP_") + strlen(w));
    char *cp = res;
    char c;

    *cp++ = 'H';
    *cp++ = 'T';
    *cp++ = 'T';
    *cp++ = 'P';
    *cp++ = '_';

    while ((c = *w++) != 0) {
        if (apr_isalnum(c)) {
            *cp++ = apr_toupper(c);
        }
        else if (c == '-') {
            *cp++ = '_';
        }
        else {
            if (APLOGrtrace1(r))
                ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r,
                            "Not exporting header with invalid name as envvar: %s",
                            ap_escape_logitem(r->pool, w));
            return NULL;
        }
    }
    *cp = 0;

    return res;
}

static void add_unless_null(apr_table_t *table, const char *name, const char *val)
{
    if (name && val) {
        apr_table_addn(table, name, val);
    }
}

/* Sets variable @name in table @dest from r->subprocess_env if
 * available, else from the environment, else from @fallback if
 * non-NULL. */
static void env2env(apr_table_t *dest, request_rec *r,
                    const char *name, const char *fallback)
{
    const char *val;

    val = apr_table_get(r->subprocess_env, name);
    if (!val)
        val = apr_pstrdup(r->pool, getenv(name));
    if (!val)
        val = apr_pstrdup(r->pool, fallback);
    if (val)
        apr_table_addn(dest, name, val);
}

AP_DECLARE(char **) ap_create_environment(apr_pool_t *p, apr_table_t *t)
{
    const apr_array_header_t *env_arr = apr_table_elts(t);
    const apr_table_entry_t *elts = (const apr_table_entry_t *) env_arr->elts;
    char **env = (char **) apr_palloc(p, (env_arr->nelts + 2) * sizeof(char *));
    int i, j;
    char *tz;
    char *whack;

    j = 0;
    if (!apr_table_get(t, "TZ")) {
        tz = getenv("TZ");
        if (tz != NULL) {
            env[j++] = apr_pstrcat(p, "TZ=", tz, NULL);
        }
    }
    for (i = 0; i < env_arr->nelts; ++i) {
        int changed = 0;

        if (!elts[i].key) {
            continue;
        }
        env[j] = apr_pstrcat(p, elts[i].key, "=", elts[i].val, NULL);
        whack = env[j];
        if (apr_isdigit(*whack)) {
            *whack++ = '_';
            changed = 1;
        }
        while (*whack != '=') {
#ifdef WIN32
            if (!apr_isalnum(*whack) && *whack != '_' && *whack != '(' && *whack != ')') {
#else
            if (!apr_isalnum(*whack) && *whack != '_') {
#endif
                *whack = '_';
                changed = 1;
            }
            ++whack;
        }
        if (changed) {
            *whack = '\0';
            /*
             * If after cleaning up the key the key is identical to an existing key
             * in the table drop this environment variable. This also prevents
             * to override CGI reserved environment variables with variables whose
             * names have an invalid character instead of '_', but are otherwise
             * equal to the names CGI reserved environment variables.
             */
            if (!apr_table_get(t, env[j])) {
                ++j;
                *whack = '=';
            }
        }
        else {
            ++j;
        }
    }

    env[j] = NULL;
    return env;
}

AP_DECLARE(void) ap_add_common_vars(request_rec *r)
{
    apr_table_t *e;
    server_rec *s = r->server;
    core_dir_config *conf =
        (core_dir_config *)ap_get_core_module_config(r->per_dir_config);
    const char *env_temp;
    const apr_array_header_t *hdrs_arr = apr_table_elts(r->headers_in);
    const apr_table_entry_t *hdrs = (const apr_table_entry_t *) hdrs_arr->elts;
    int i;
    apr_port_t rport;
    char *q;

    /* use a temporary apr_table_t which we'll overlap onto
     * r->subprocess_env later
     * (exception: if r->subprocess_env is empty at the start,
     * write directly into it)
     */
    if (apr_is_empty_table(r->subprocess_env)) {
        e = r->subprocess_env;
    }
    else {
        e = apr_table_make(r->pool, 25 + hdrs_arr->nelts);
    }

    /* First, add environment vars from headers... this is as per
     * CGI specs, though other sorts of scripting interfaces see
     * the same vars...
     */

    for (i = 0; i < hdrs_arr->nelts; ++i) {
        if (!hdrs[i].key) {
            continue;
        }

        /* A few headers are special cased --- Authorization to prevent
         * rogue scripts from capturing passwords; content-type and -length
         * for no particular reason.
         */

        if (!ap_cstr_casecmp(hdrs[i].key, "Content-type")) {
            apr_table_addn(e, "CONTENT_TYPE", hdrs[i].val);
        }
        else if (!ap_cstr_casecmp(hdrs[i].key, "Content-length")) {
            apr_table_addn(e, "CONTENT_LENGTH", hdrs[i].val);
        }
        /* HTTP_PROXY collides with a popular envvar used to configure
         * proxies, don't let clients set/override it.  But, if you must...
         */
#ifndef SECURITY_HOLE_PASS_PROXY
        else if (!ap_cstr_casecmp(hdrs[i].key, "Proxy")) {
            ;
        }
#endif
        /*
         * You really don't want to disable this check, since it leaves you
         * wide open to CGIs stealing passwords and people viewing them
         * in the environment with "ps -e".  But, if you must...
         */
#ifndef SECURITY_HOLE_PASS_AUTHORIZATION
        else if (!ap_cstr_casecmp(hdrs[i].key, "Authorization")
                 || !ap_cstr_casecmp(hdrs[i].key, "Proxy-Authorization")) {
            if (conf->cgi_pass_auth == AP_CGI_PASS_AUTH_ON) {
                add_unless_null(e, http2env(r, hdrs[i].key), hdrs[i].val);
            }
        }
#endif
        else
            add_unless_null(e, http2env(r, hdrs[i].key), hdrs[i].val);
    }

    env2env(e, r, "PATH", DEFAULT_PATH);
#if defined(WIN32)
    env2env(e, r, "SystemRoot", NULL);
    env2env(e, r, "COMSPEC", NULL);
    env2env(e, r, "PATHEXT", NULL);
    env2env(e, r, "WINDIR", NULL);
#elif defined(OS2)
    env2env(e, r, "COMSPEC", NULL);
    env2env(e, r, "ETC", NULL);
    env2env(e, r, "DPATH", NULL);
    env2env(e, r, "PERLLIB_PREFIX", NULL);
#elif defined(BEOS)
    env2env(e, r, "LIBRARY_PATH", NULL);
#elif defined(DARWIN)
    env2env(e, r, "DYLD_LIBRARY_PATH", NULL);
#elif defined(_AIX)
    env2env(e, r, "LIBPATH", NULL);
#elif defined(__HPUX__)
    /* HPUX PARISC 2.0W knows both, otherwise redundancy is harmless */
    env2env(e, r, "SHLIB_PATH", NULL);
    env2env(e, r, "LD_LIBRARY_PATH", NULL);
#else /* Some Unix */
    env2env(e, r, "LD_LIBRARY_PATH", NULL);
#endif

    apr_table_addn(e, "SERVER_SIGNATURE", ap_psignature("", r));
    apr_table_addn(e, "SERVER_SOFTWARE", ap_get_server_banner());
    apr_table_addn(e, "SERVER_NAME",
                   ap_escape_html(r->pool, ap_get_server_name_for_url(r)));
    apr_table_addn(e, "SERVER_ADDR", r->connection->local_ip);  /* Apache */
    apr_table_addn(e, "SERVER_PORT",
                  apr_psprintf(r->pool, "%u", ap_get_server_port(r)));
    add_unless_null(e, "REMOTE_HOST",
                    ap_get_useragent_host(r, REMOTE_HOST, NULL));
    apr_table_addn(e, "REMOTE_ADDR", r->useragent_ip);
    apr_table_addn(e, "DOCUMENT_ROOT", ap_document_root(r));    /* Apache */
    apr_table_setn(e, "REQUEST_SCHEME", ap_http_scheme(r));
    apr_table_addn(e, "CONTEXT_PREFIX", ap_context_prefix(r));
    apr_table_addn(e, "CONTEXT_DOCUMENT_ROOT", ap_context_document_root(r));
    apr_table_addn(e, "SERVER_ADMIN", s->server_admin); /* Apache */
    if (apr_table_get(r->notes, "proxy-noquery") && (q = ap_strchr(r->filename, '?'))) {
        char *script_filename = apr_pstrmemdup(r->pool, r->filename, q - r->filename);
        apr_table_addn(e, "SCRIPT_FILENAME", script_filename);
    }
    else {
        apr_table_addn(e, "SCRIPT_FILENAME", r->filename);  /* Apache */
    }

    rport = r->useragent_addr->port;
    apr_table_addn(e, "REMOTE_PORT", apr_itoa(r->pool, rport));

    if (r->user) {
        apr_table_addn(e, "REMOTE_USER", r->user);
    }
    else if (r->prev) {
        request_rec *back = r->prev;

        while (back) {
            if (back->user) {
                apr_table_addn(e, "REDIRECT_REMOTE_USER", back->user);
                break;
            }
            back = back->prev;
        }
    }
    add_unless_null(e, "AUTH_TYPE", r->ap_auth_type);
    env_temp = ap_get_remote_logname(r);
    if (env_temp) {
        apr_table_addn(e, "REMOTE_IDENT", apr_pstrdup(r->pool, env_temp));
    }

    /* Apache custom error responses. If we have redirected set two new vars */

    if (r->prev) {
        if (conf->qualify_redirect_url != AP_CORE_CONFIG_ON) { 
            add_unless_null(e, "REDIRECT_URL", r->prev->uri);
        }
        else { 
            /* PR#57785: reconstruct full URL here */
            apr_uri_t *uri = &r->prev->parsed_uri;
            if (!uri->scheme) {
                uri->scheme = (char*)ap_http_scheme(r->prev);
            }
            if (!uri->port) {
                uri->port = ap_get_server_port(r->prev);
                uri->port_str = apr_psprintf(r->pool, "%u", uri->port);
            }
            if (!uri->hostname) {
                uri->hostname = (char*)ap_get_server_name_for_url(r->prev);
            }
            add_unless_null(e, "REDIRECT_URL",
                            apr_uri_unparse(r->pool, uri, 0));
        }
        add_unless_null(e, "REDIRECT_QUERY_STRING", r->prev->args);
    }

    if (e != r->subprocess_env) {
        apr_table_overlap(r->subprocess_env, e, APR_OVERLAP_TABLES_SET);
    }
}

/* This "cute" little function comes about because the path info on
 * filenames and URLs aren't always the same. So we take the two,
 * and find as much of the two that match as possible.
 */

AP_DECLARE(int) ap_find_path_info(const char *uri, const char *path_info)
{
    int lu = strlen(uri);
    int lp = strlen(path_info);

    while (lu-- && lp-- && uri[lu] == path_info[lp]) {
        if (path_info[lp] == '/') {
            while (lu && uri[lu-1] == '/') lu--;
        }
    }

    if (lu == -1) {
        lu = 0;
    }

    while (uri[lu] != '\0' && uri[lu] != '/') {
        lu++;
    }
    return lu;
}

/* Obtain the Request-URI from the original request-line, returning
 * a new string from the request pool containing the URI or "".
 */
static char *original_uri(request_rec *r)
{
    char *first, *last;

    if (r->the_request == NULL) {
        return (char *) apr_pcalloc(r->pool, 1);
    }

    first = r->the_request;     /* use the request-line */

    while (*first && !apr_isspace(*first)) {
        ++first;                /* skip over the method */
    }
    while (apr_isspace(*first)) {
        ++first;                /*   and the space(s)   */
    }

    last = first;
    while (*last && !apr_isspace(*last)) {
        ++last;                 /* end at next whitespace */
    }

    return apr_pstrmemdup(r->pool, first, last - first);
}

AP_DECLARE(void) ap_add_cgi_vars(request_rec *r)
{
    apr_table_t *e = r->subprocess_env;
    core_dir_config *conf =
        (core_dir_config *)ap_get_core_module_config(r->per_dir_config);
    int request_uri_from_original = 1;
    const char *request_uri_rule;
    const char *user;

    apr_table_setn(e, "GATEWAY_INTERFACE", "CGI/1.1");
    apr_table_setn(e, "SERVER_PROTOCOL", r->protocol);
    apr_table_setn(e, "REQUEST_METHOD", r->method);
    apr_table_setn(e, "QUERY_STRING", r->args ? r->args : "");

    user = apr_table_get(r->headers_in, "User");
    if (user != NULL) {
        user = apr_punescape_url(r->pool, user, NULL, NULL, 0);
        if (user == NULL) {
            /* Bad escape sequence, maybe report an error */
        } else {
            /* Consider parsing for NAI grammar compliance */
            apr_table_setn(e, "LOCAL_USER", user);
            apr_table_merge(r->headers_out, "Vary", "User");
       }
    }
    if (user == NULL) {
        apr_table_unset(e, "LOCAL_USER");
    }

    if (conf->cgi_var_rules) {
        request_uri_rule = apr_hash_get(conf->cgi_var_rules, "REQUEST_URI",
                                        APR_HASH_KEY_STRING);
        if (request_uri_rule && !strcmp(request_uri_rule, "current-uri")) {
            request_uri_from_original = 0;
        }
    }
    apr_table_setn(e, "REQUEST_URI",
                   request_uri_from_original ? original_uri(r) : r->uri);

    /* Note that the code below special-cases scripts run from includes,
     * because it "knows" that the sub_request has been hacked to have the
     * args and path_info of the original request, and not any that may have
     * come with the script URI in the include command.  Ugh.
     */

    if (!strcmp(r->protocol, "INCLUDED")) {
        apr_table_setn(e, "SCRIPT_NAME", r->uri);
        if (r->path_info && *r->path_info) {
            apr_table_setn(e, "PATH_INFO", r->path_info);
        }
    }
    else if (!r->path_info || !*r->path_info) {
        apr_table_setn(e, "SCRIPT_NAME", r->uri);
    }
    else {
        int path_info_start = ap_find_path_info(r->uri, r->path_info);

        apr_table_setn(e, "SCRIPT_NAME",
                      apr_pstrndup(r->pool, r->uri, path_info_start));

        apr_table_setn(e, "PATH_INFO", r->path_info);
    }

    if (r->path_info && r->path_info[0]) {
        /*
         * To get PATH_TRANSLATED, treat PATH_INFO as a URI path.
         * Need to re-escape it for this, since the entire URI was
         * un-escaped before we determined where the PATH_INFO began.
         */
        request_rec *pa_req;

        pa_req = ap_sub_req_lookup_uri(ap_escape_uri(r->pool, r->path_info), r,
                                       NULL);

        if (pa_req->filename) {
            char *pt = apr_pstrcat(r->pool, pa_req->filename, pa_req->path_info,
                                  NULL);
#ifdef WIN32
            /* We need to make this a real Windows path name */
            apr_filepath_merge(&pt, "", pt, APR_FILEPATH_NATIVE, r->pool);
#endif
            apr_table_setn(e, "PATH_TRANSLATED", pt);
        }
        ap_destroy_sub_req(pa_req);
    }
}


static int set_cookie_doo_doo(void *v, const char *key, const char *val)
{
    apr_table_addn(v, key, val);
    return 1;
}

#define HTTP_UNSET (-HTTP_OK)
#define SCRIPT_LOG_MARK  __FILE__,__LINE__,module_index

/* Copy the line that caused an error to the caller's buffer, if any */
static void scan_script_error_line(const ap_scan_script_params_t *params, const char *line)
{
    if (params->errbuf && params->errbuf_size) {
        apr_cpystrn(params->errbuf, line, params->errbuf_size);
    }
}

static int scan_script_header_core(request_rec *r, int (*getsfunc) (char *, int, void *),
                                   void *getsfunc_data, const ap_scan_script_params_t *params)
{
    char x[MAX_STRING_LEN];
    char *w = x, *l;
    apr_size_t p;
    int cgi_status = HTTP_UNSET;
    apr_table_t *merge;
    apr_table_t *cookie_table;
    int module_index = params->module_index;
    int trace_log = APLOG_R_MODULE_IS_LEVEL(r, module_index, APLOG_TRACE1);
    int first_header = 1;

    *w = '\0';
    scan_script_error_line(params, w);

    /* temporary place to hold headers to merge in later */
    merge = apr_table_make(r->pool, 10);

    /* The HTTP specification says that it is legal to merge duplicate
     * headers into one.  Some browsers that support Cookies don't like
     * merged headers and prefer that each Set-Cookie header is sent
     * separately.  Lets humour those browsers by not merging.
     * Oh what a pain it is.
     */
    cookie_table = apr_table_make(r->pool, 2);
    apr_table_do(set_cookie_doo_doo, cookie_table, r->err_headers_out, "Set-Cookie", NULL);

    while (1) {

        int rv = (*getsfunc) (w, MAX_STRING_LEN - 1, getsfunc_data);
        if (rv == 0) {
            const char *msg = "Premature end of script headers";
            if (first_header)
                msg = "End of script output before headers";
            /* Intentional no APLOGNO */
            ap_log_rerror(SCRIPT_LOG_MARK, APLOG_ERR|APLOG_TOCLIENT, 0, r,
                          "%s: %s", msg,
                          apr_filepath_name_get(r->filename));
            scan_script_error_line(params, w);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        else if (rv == -1) {
            /* Intentional no APLOGNO */
            ap_log_rerror(SCRIPT_LOG_MARK, APLOG_ERR|APLOG_TOCLIENT, 0, r,
                          "Script timed out before returning headers: %s",
                          apr_filepath_name_get(r->filename));
            scan_script_error_line(params, w);
            return HTTP_GATEWAY_TIME_OUT;
        }

        /* Delete terminal (CR?)LF */

        p = strlen(w);
             /* Indeed, the host's '\n':
                '\012' for UNIX; '\015' for MacOS; '\025' for OS/390
                 -- whatever the script generates.
             */
        if (p > 0 && w[p - 1] == '\n') {
            if (p > 1 && w[p - 2] == CR) {
                w[p - 2] = '\0';
            }
            else {
                w[p - 1] = '\0';
            }
        }

        /*
         * If we've finished reading the headers, check to make sure any
         * HTTP/1.1 conditions are met.  If so, we're done; normal processing
         * will handle the script's output.  If not, just return the error.
         * The appropriate thing to do would be to send the script process a
         * SIGPIPE to let it know we're ignoring it, close the channel to the
         * script process, and *then* return the failed-to-meet-condition
         * error.  Otherwise we'd be waiting for the script to finish
         * blithering before telling the client the output was no good.
         * However, we don't have the information to do that, so we have to
         * leave it to an upper layer.
         */
        if (w[0] == '\0') {
            int cond_status = OK;

            /* PR#38070: This fails because it gets confused when a
             * CGI Status header overrides ap_meets_conditions.
             *
             * We can fix that by dropping ap_meets_conditions when
             * Status has been set.  Since this is the only place
             * cgi_status gets used, let's test it explicitly.
             *
             * The alternative would be to ignore CGI Status when
             * ap_meets_conditions returns anything interesting.
             * That would be safer wrt HTTP, but would break CGI.
             */
            if ((cgi_status == HTTP_UNSET) && (r->method_number == M_GET)) {
                cond_status = ap_meets_conditions(r);
            }
            apr_table_overlap(r->err_headers_out, merge,
                APR_OVERLAP_TABLES_MERGE);
            if (!apr_is_empty_table(cookie_table)) {
                /* the cookies have already been copied to the cookie_table */
                apr_table_unset(r->err_headers_out, "Set-Cookie");
                r->err_headers_out = apr_table_overlay(r->pool,
                    r->err_headers_out, cookie_table);
            }
            return cond_status;
        }

        if (trace_log) {
            if (first_header)
                ap_log_rerror(SCRIPT_LOG_MARK, APLOG_TRACE4, 0, r,
                              "Headers from script '%s':",
                              apr_filepath_name_get(r->filename));
            ap_log_rerror(SCRIPT_LOG_MARK, APLOG_TRACE4, 0, r, "  %s", w);
        }

        /* if we see a bogus header don't ignore it. Shout and scream */

#if APR_CHARSET_EBCDIC
            /* Chances are that we received an ASCII header text instead of
             * the expected EBCDIC header lines. Try to auto-detect:
             */
        if (!(l = strchr(w, ':'))) {
            int maybeASCII = 0, maybeEBCDIC = 0;
            unsigned char *cp, native;
            apr_size_t inbytes_left, outbytes_left;

            for (cp = w; *cp != '\0'; ++cp) {
                native = apr_xlate_conv_byte(ap_hdrs_from_ascii, *cp);
                if (apr_isprint(*cp) && !apr_isprint(native))
                    ++maybeEBCDIC;
                if (!apr_isprint(*cp) && apr_isprint(native))
                    ++maybeASCII;
            }
            if (maybeASCII > maybeEBCDIC) {
                ap_log_error(SCRIPT_LOG_MARK, APLOG_ERR, 0, r->server,
                             APLOGNO(02660) "CGI Interface Error: "
                             "Script headers apparently ASCII: (CGI = %s)",
                             r->filename);
                inbytes_left = outbytes_left = cp - w;
                apr_xlate_conv_buffer(ap_hdrs_from_ascii,
                                      w, &inbytes_left, w, &outbytes_left);
            }
        }
#endif /*APR_CHARSET_EBCDIC*/
        if (!(l = strchr(w, ':'))) {
            /* Log before soaking up the output, which overwrites w */
            /* Intentional no APLOGNO */
            ap_log_rerror(SCRIPT_LOG_MARK, APLOG_ERR|APLOG_TOCLIENT, 0, r,
                          "malformed header from script '%s': Bad header: %.30s",
                          apr_filepath_name_get(r->filename), w);
            scan_script_error_line(params, w);

            if (!(params->flags & AP_SCAN_SCRIPT_NO_SOAK)) {
                /* Soak up all the script output - may save an outright kill */
                while ((*getsfunc)(w, MAX_STRING_LEN - 1, getsfunc_data) > 0) {
                    continue;
                }
            }
            return HTTP_INTERNAL_SERVER_ERROR;
        }

        *l++ = '\0';
        while (apr_isspace(*l)) {
            ++l;
        }

        if (!ap_cstr_casecmp(w, "Content-type")) {
            char *tmp, *end;

            /* Nuke trailing whitespace */

            end = ap_cstr_stripws(l);

            tmp = apr_pstrmemdup(r->pool, l, end - l);
            ap_content_type_tolower(tmp);
            ap_set_content_type(r, tmp);
        }
        /*
         * If the script returned a specific status, that's what
         * we'll use - otherwise we assume 200 OK.
         */
        else if (!ap_cstr_casecmp(w, "Status")) {
            r->status = cgi_status = atoi(l);
            if (!ap_is_HTTP_VALID_RESPONSE(cgi_status))
                /* Intentional no APLOGNO */
                ap_log_rerror(SCRIPT_LOG_MARK, APLOG_ERR|APLOG_TOCLIENT, 0, r,
                              "Invalid status line from script '%s': %.30s",
                              apr_filepath_name_get(r->filename), l);
            else
                if (APLOGrtrace1(r))
                   ap_log_rerror(SCRIPT_LOG_MARK, APLOG_TRACE1, 0, r,
                                 "Status line from script '%s': %.30s",
                                 apr_filepath_name_get(r->filename), l);
            r->status_line = apr_pstrdup(r->pool, l);
        }
        else if (!ap_cstr_casecmp(w, "Location")) {
            apr_table_set(r->headers_out, w, l);
        }
        else if (!ap_cstr_casecmp(w, "Content-Length")) {
            apr_size_t len = strlen(l);

            /* Trailing whitespace (OWS) is not part of the value */
            while (len && (l[len - 1] == ' ' || l[len - 1] == '\t')) {
                l[--len] = '\0';
            }
            if (params->flags & AP_SCAN_SCRIPT_CGILIKE) {
                /* Each one is checked by ap_cgilike_setup_content_length() */
                apr_table_add(r->headers_out, w, l);
            }
            else {
                apr_table_set(r->headers_out, w, l);
            }
        }
        else if (!ap_cstr_casecmp(w, "Content-Range")) {
            apr_table_set(r->headers_out, w, l);
        }
        else if (!ap_cstr_casecmp(w, "Transfer-Encoding")) {
            if (params->flags & AP_SCAN_SCRIPT_CGILIKE) {
                /* Each one is checked by ap_cgilike_setup_content_length() */
                apr_table_add(r->headers_out, w, l);
            }
            else {
                apr_table_set(r->headers_out, w, l);
            }
        }
        else if (!ap_cstr_casecmp(w, "ETag")) {
            apr_table_set(r->headers_out, w, l);
        }
        /*
         * If the script gave us a Last-Modified header, we can't just
         * pass it on blindly because of restrictions on future or invalid values.
         */
        else if (!ap_cstr_casecmp(w, "Last-Modified")) {
            apr_time_t parsed_date = apr_date_parse_http(l);
            if (parsed_date != APR_DATE_BAD) {
                ap_update_mtime(r, parsed_date);
                ap_set_last_modified(r);
                if (APLOGrtrace1(r)) {
                    apr_time_t last_modified_date = apr_date_parse_http(apr_table_get(r->headers_out,
                                                                                      "Last-Modified"));
                    /*
                     * A Last-Modified header value coming from a (F)CGI source
                     * is considered HTTP input so we assume the GMT timezone.
                     * The following logs should inform the admin about violations
                     * and related actions taken by httpd.
                     * The apr_date_parse_rfc function is 'timezone aware'
                     * and it will be used to generate a more informative set of logs
                     * (we don't use it as a replacement of apr_date_parse_http
                     * for the aforementioned reason).
                     */
                    apr_time_t parsed_date_tz_aware = apr_date_parse_rfc(l);

                    /* 
                     * The parsed Last-Modified header datestring has been replaced by httpd.
                     */
                    if (parsed_date > last_modified_date) {
                        ap_log_rerror(SCRIPT_LOG_MARK, APLOG_TRACE1, 0, r,
                                      "The Last-Modified header value %s (%s) "
                                      "has been replaced with '%s'", l,
                                      parsed_date != parsed_date_tz_aware ? "not in GMT"
                                                                          : "in the future",
                                      apr_table_get(r->headers_out, "Last-Modified"));
                    /* 
                     * Last-Modified header datestring not in GMT and not considered in the future
                     * by httpd (like now() + 1 hour in the PST timezone). No action is taken but
                     * the admin is warned about the violation.
                     */
                    } else if (parsed_date != parsed_date_tz_aware) {
                        ap_log_rerror(SCRIPT_LOG_MARK, APLOG_TRACE1, 0, r,
                                      "The Last-Modified header value is not set "
                                      "within the GMT timezone (as required)");
                    }
                }
            }
            else {
                ap_log_rerror(SCRIPT_LOG_MARK, APLOG_INFO, 0, r, APLOGNO(10247)
                              "Ignored invalid header value: Last-Modified: '%s'", l);
            }
        }
        else if (!ap_cstr_casecmp(w, "Set-Cookie")) {
            apr_table_add(cookie_table, w, l);
        }
        else {
            apr_table_add(merge, w, l);
        }
        first_header = 0;
    }
    /* never reached - we leave this function within the while loop above */
    return OK;
}

AP_DECLARE(int) ap_scan_script_header_err_core_ex(request_rec *r, char *buffer,
                                       int (*getsfunc) (char *, int, void *),
                                       void *getsfunc_data,
                                       int module_index)
{
    ap_scan_script_params_t params = { 0 };

    params.module_index = module_index;
    if (buffer) {
        /* The caller logs the line and the rest of the output itself */
        params.errbuf = buffer;
        params.errbuf_size = MAX_STRING_LEN;
        params.flags |= AP_SCAN_SCRIPT_NO_SOAK;
    }
    return scan_script_header_core(r, getsfunc, getsfunc_data, &params);
}

AP_DECLARE(int) ap_scan_script_header_err_core(request_rec *r, char *buffer,
                                       int (*getsfunc) (char *, int, void *),
                                       void *getsfunc_data)
{
    return ap_scan_script_header_err_core_ex(r, buffer, getsfunc,
                                             getsfunc_data,
                                             APLOG_MODULE_INDEX);
}

static int getsfunc_FILE(char *buf, int len, void *f)
{
    return apr_file_gets(buf, len, (apr_file_t *) f) == APR_SUCCESS;
}

AP_DECLARE(int) ap_scan_script_header_err(request_rec *r, apr_file_t *f,
                                          char *buffer)
{
    return ap_scan_script_header_err_core_ex(r, buffer, getsfunc_FILE, f,
                                             APLOG_MODULE_INDEX);
}

AP_DECLARE(int) ap_scan_script_header_err_ex(request_rec *r, apr_file_t *f,
                                          char *buffer, int module_index)
{
    return ap_scan_script_header_err_core_ex(r, buffer, getsfunc_FILE, f,
                                             module_index);
}


static int getsfunc_BRIGADE(char *buf, int len, void *arg)
{
    apr_bucket_brigade *bb = (apr_bucket_brigade *)arg;
    const char *dst_end = buf + len - 1; /* leave room for terminating null */
    char *dst = buf;
    apr_bucket *e = APR_BRIGADE_FIRST(bb);
    apr_status_t rv;
    int done = 0;

    while ((dst < dst_end) && !done && e != APR_BRIGADE_SENTINEL(bb)
           && !APR_BUCKET_IS_EOS(e)) {
        const char *bucket_data;
        apr_size_t bucket_data_len;
        const char *src;
        const char *src_end;
        apr_bucket * next;

        rv = apr_bucket_read(e, &bucket_data, &bucket_data_len,
                             APR_BLOCK_READ);
        if (rv != APR_SUCCESS || (bucket_data_len == 0)) {
            *dst = '\0';
            return APR_STATUS_IS_TIMEUP(rv) ? -1 : 0;
        }
        src = bucket_data;
        src_end = bucket_data + bucket_data_len;
        while ((src < src_end) && (dst < dst_end) && !done) {
            if (*src == '\n') {
                done = 1;
            }
            else if (*src != '\r') {
                *dst++ = *src;
            }
            src++;
        }

        if (src < src_end) {
            apr_bucket_split(e, src - bucket_data);
        }
        next = APR_BUCKET_NEXT(e);
        apr_bucket_delete(e);
        e = next;
    }
    *dst = 0;
    return done;
}

AP_DECLARE(int) ap_scan_script_header_err_brigade(request_rec *r,
                                                  apr_bucket_brigade *bb,
                                                  char *buffer)
{
    return ap_scan_script_header_err_core_ex(r, buffer, getsfunc_BRIGADE, bb,
                                             APLOG_MODULE_INDEX);
}

AP_DECLARE(int) ap_scan_script_header_err_brigade_ex(request_rec *r,
                                                     apr_bucket_brigade *bb,
                                                     char *buffer,
                                                     int module_index)
{
    return ap_scan_script_header_err_core_ex(r, buffer, getsfunc_BRIGADE, bb,
                                             module_index);
}

AP_DECLARE(int) ap_scan_script_headers_brigade(request_rec *r, apr_bucket_brigade *bb,
                                               const ap_scan_script_params_t *params)
{
    return scan_script_header_core(r, getsfunc_BRIGADE, bb, params);
}


struct vastrs {
    va_list args;
    int arg;
    const char *curpos;
};

static int getsfunc_STRING(char *w, int len, void *pvastrs)
{
    struct vastrs *strs = (struct vastrs*) pvastrs;
    const char *p;
    apr_size_t t;

    if (!strs->curpos || !*strs->curpos) {
        w[0] = '\0';
        return 0;
    }
    p = ap_strchr_c(strs->curpos, '\n');
    if (p)
        ++p;
    else
        p = ap_strchr_c(strs->curpos, '\0');
    t = p - strs->curpos;
    if (t > len)
        t = len;
    strncpy (w, strs->curpos, t);
    w[t] = '\0';
    if (!strs->curpos[t]) {
        ++strs->arg;
        strs->curpos = va_arg(strs->args, const char *);
    }
    else
        strs->curpos += t;
    return t;
}

/* ap_scan_script_header_err_strs() accepts additional const char* args...
 * each is treated as one or more header lines, and the first non-header
 * character is returned to **arg, **data.  (The first optional arg is
 * counted as 0.)
 */
AP_DECLARE_NONSTD(int) ap_scan_script_header_err_strs_ex(request_rec *r,
                                                         char *buffer,
                                                         int module_index,
                                                         const char **termch,
                                                         int *termarg, ...)
{
    struct vastrs strs;
    int res;

    va_start(strs.args, termarg);
    strs.arg = 0;
    strs.curpos = va_arg(strs.args, char*);
    res = ap_scan_script_header_err_core_ex(r, buffer, getsfunc_STRING,
                                            (void *) &strs, module_index);
    if (termch)
        *termch = strs.curpos;
    if (termarg)
        *termarg = strs.arg;
    va_end(strs.args);
    return res;
}

AP_DECLARE_NONSTD(int) ap_scan_script_header_err_strs(request_rec *r,
                                                      char *buffer,
                                                      const char **termch,
                                                      int *termarg, ...)
{
    struct vastrs strs;
    int res;

    va_start(strs.args, termarg);
    strs.arg = 0;
    strs.curpos = va_arg(strs.args, char*);
    res = ap_scan_script_header_err_core_ex(r, buffer, getsfunc_STRING,
                                            (void *) &strs, APLOG_MODULE_INDEX);
    if (termch)
        *termch = strs.curpos;
    if (termarg)
        *termarg = strs.arg;
    va_end(strs.args);
    return res;
}

static void
argstr_to_table(char *str, apr_table_t *parms)
{
    char *key;
    char *value;
    char *strtok_state;

    if (str == NULL) {
        return;
    }

    key = apr_strtok(str, "&", &strtok_state);
    while (key) {
        value = strchr(key, '=');
        if (value) {
            *value = '\0';      /* Split the string in two */
            value++;            /* Skip passed the = */
        }
        else {
            value = "1";
        }
        ap_unescape_url(key);
        ap_unescape_url(value);
        apr_table_set(parms, key, value);
        key = apr_strtok(NULL, "&", &strtok_state);
    }
}

AP_DECLARE(void) ap_args_to_table(request_rec *r, apr_table_t **table)
{
    apr_table_t *t = apr_table_make(r->pool, 10);
    argstr_to_table(apr_pstrdup(r->pool, r->args), t);
    *table = t;
}

typedef struct {
    apr_pool_t *pool;
    const char *first;          /* the first value, without trailing space */
    const char *second;         /* the second one, if any */
    apr_off_t length;           /* the first value, if valid */
    unsigned int valid:1;       /* the first value is valid */
} cgilike_cl_found;

/* Called for each Content-Length line, which stops at the second one:
 * repeating the header is refused, whatever the values.
 */
static int find_cgilike_cl(void *baton, const char *key, const char *value)
{
    cgilike_cl_found *found = baton;
    apr_size_t vlen = strlen(value);
    const char *trimmed = value;

    /* The whitespace after the value is not part of it (RFC 9110 section
     * 5.5), whatever the module's header parser does with it.
     */
    while (vlen && (value[vlen - 1] == ' ' || value[vlen - 1] == '\t')) {
        vlen--;
    }
    if (value[vlen]) {
        trimmed = apr_pstrmemdup(found->pool, value, vlen);
    }

    if (found->first) {
        found->second = trimmed;
        return 0;
    }
    found->first = trimmed;
    found->valid = ap_parse_strict_length(&found->length, trimmed);
    return 1;
}

typedef struct {
    const char *cl;             /* the Content-Length enforced */
    apr_off_t length;           /* its value */
    apr_off_t remaining;        /* the body bytes still expected */
    apr_bucket_brigade *tmpbb;
    int error_status;           /* strict HEAD: the module's error status, recreated at EOS */
    unsigned int checked:1;
    unsigned int strict_head:1; /* a HEAD request with strict checks */
    unsigned int passed:1;      /* something was passed down already */
    unsigned int failed:1;      /* the body did not match */
    unsigned int ended:1;       /* the response was ended (EOS passed) */
    unsigned int errored:1;     /* an error bucket was passed already */
} cgilike_cl_ctx;

/* A response has no configurable limits (yet): bound its chunk-size and trailer lines, and its
 * number of trailer fields, by httpd's defaults for requests.
 */
#define CGILIKE_TE_LINE_MAX     DEFAULT_LIMIT_REQUEST_FIELDSIZE
#define CGILIKE_TE_TRAILERS_MAX DEFAULT_LIMIT_REQUEST_FIELDS

/* The states of the CGILIKE_TE filter, from AP_CHUNK_STATE_USER on (the parser's own are below) */
#define CGILIKE_TE_TRAILER_LF AP_CHUNK_STATE_USER       /* got CR in a trailer line, expect LF */
#define CGILIKE_TE_DONE       (AP_CHUNK_STATE_USER + 1) /* the last chunk and trailer fields are parsed */

typedef enum {
    CGILIKE_TE_FAIL_NONE,
    CGILIKE_TE_FAIL_SOURCE,     /* the body was invalid or too long, the response is fine */
    CGILIKE_TE_FAIL_RESPONSE    /* the response is failed too (502 or error bucket) */
} cgilike_te_failure_e;

typedef struct {
    ap_chunk_parser_t parser;   /* its state is an AP_CHUNK_* or a CGILIKE_TE_* one */
    apr_bucket_brigade *tmpbb;
    int error_status;           /* strict HEAD: the module's error status, recreated at EOS */
    apr_size_t trailer_line;    /* bytes of the current trailer line */
    apr_size_t trailer_lines;   /* trailer lines so far */
    cgilike_te_failure_e failure;
    unsigned int checked:1;
    unsigned int strict_head:1; /* a HEAD request with strict checks */
    unsigned int passed:1;      /* something was passed down already */
    unsigned int ended:1;       /* the response was ended (EOS passed) */
    unsigned int errored:1;     /* an error bucket was passed already */
} cgilike_te_ctx;

typedef struct {
    const char *first;          /* the first Transfer-Encoding line */
    const char *second;         /* the second one, if any */
} cgilike_te_found;

/* Called for each Transfer-Encoding line, which stops at the second one */
static int find_cgilike_te(void *baton, const char *key, const char *value)
{
    cgilike_te_found *found = baton;

    if (found->first) {
        found->second = value;
        return 0;
    }
    found->first = value;
    return 1;
}

/* Whether the Transfer-Encoding is "chunked" alone, the only one that can
 * be decoded
 */
static int cgilike_te_is_chunked(const char *te)
{
    apr_size_t len;

    while (*te == ' ' || *te == '\t') {
        te++;
    }
    len = strlen(te);
    while (len && (te[len - 1] == ' ' || te[len - 1] == '\t')) {
        len--;
    }
    return len == 7 && ap_cstr_casecmpn(te, "chunked", 7) == 0;
}

/* Check the Content-Length: an invalid value or a repeated header fails the
 * response at once, before any of it is sent (logged here). Make the body
 * sent match a valid one, which is forwarded as its canonical number.
 */
static int cgilike_check_content_length(request_rec *r)
{
    cgilike_cl_found found = { NULL };
    cgilike_cl_ctx *ctx;

    found.pool = r->pool;
    apr_table_do(find_cgilike_cl, &found, r->headers_out, "Content-Length", NULL);
    if (!found.first) {
        return OK;
    }

    if (!found.valid || found.second) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10735)
                      "invalid or repeated Content-Length in the response (%s)",
                      ap_escape_logitem(r->pool, (found.second
                                                  ? apr_pstrcat(r->pool, found.first, ", ", found.second, NULL)
                                                  : found.first)));
        apr_table_unset(r->headers_out, "Content-Length");
        return HTTP_BAD_GATEWAY;
    }

    ctx = apr_pcalloc(r->pool, sizeof(*ctx));
    ctx->length = ctx->remaining = found.length;
    ctx->cl = apr_off_t_toa(r->pool, found.length);
    apr_table_setn(r->headers_out, "Content-Length", ctx->cl);
    ctx->strict_head = (r->header_only && apr_table_get(r->subprocess_env, AP_CGILIKE_STRICT_HEAD_ENVVAR));
    ap_add_output_filter("CGILIKE_CL", ctx, r, r->connection);
    return OK;
}

AP_DECLARE(int) ap_cgilike_setup_content_length(request_rec *r)
{
    cgilike_te_found tf = { NULL };

    /* A Transfer-Encoding overrides the Content-Length, which must then be
     * removed rather than forwarded (RFC 9112 section 6.3), whatever it is
     * configured to. The Transfer-Encoding is removed too since CGI-like
     * modules do not apply it, the core frames the response by itself,
     * after decoding a chunked body.
     */
    apr_table_do(find_cgilike_te, &tf, r->headers_out, "Transfer-Encoding", NULL);
    if (tf.first) {
        const char *cl = apr_table_get(r->headers_out, "Content-Length");
        const char *te_log = ap_escape_logitem(r->pool, (tf.second
                                                         ? apr_pstrcat(r->pool, tf.first, ", ", tf.second, NULL)
                                                         : tf.first));
        const char *cl_log = cl ? ap_escape_logitem(r->pool, cl) : "n/a";

        /* The body is passed as is when asked to, in a subrequest whose
         * response is part of another one (which a failure to decode would
         * break), and for a status without a body (none to decode nor to
         * fail).
         */
        if (r->main || AP_STATUS_IS_HEADER_ONLY(r->status)
            || apr_table_get(r->subprocess_env, AP_CGILIKE_DROP_TE_ENVVAR)) {
            ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r,
                          "removing Transfer-Encoding (%s) and Content-Length (%s) from the response",
                          te_log, cl_log);
        }
        else if (!tf.second && cgilike_te_is_chunked(tf.first)) {
            /* A single "chunked": decoded, or failed if not validly chunked
             * (whether a body is chunked is not guessed from its content).
             */
            cgilike_te_ctx *ctx = apr_pcalloc(r->pool, sizeof(*ctx));
            ctx->parser.linelimit = CGILIKE_TE_LINE_MAX;
            ctx->parser.flags = AP_CHUNK_PARSER_STRICT;
            ctx->strict_head = (r->header_only && apr_table_get(r->subprocess_env, AP_CGILIKE_STRICT_HEAD_ENVVAR));
            ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r,
                          "decoding the chunked response body, removing Transfer-Encoding (%s) and Content-Length (%s)",
                          te_log, cl_log);
            ap_add_output_filter("CGILIKE_TE", ctx, r, r->connection);
        }
        else {
            /* Only a single "chunked" can be decoded (not repeated, nor with
             * other codings): fail the response at once rather than send it
             * undecoded.
             */
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10748)
                          "cannot decode the response's Transfer-Encoding: %s", te_log);
            apr_table_unset(r->headers_out, "Transfer-Encoding");
            apr_table_unset(r->headers_out, "Content-Length");
            return HTTP_BAD_GATEWAY;
        }
        apr_table_unset(r->headers_out, "Transfer-Encoding");
        apr_table_unset(r->headers_out, "Content-Length");
        return OK;
    }

    /* A subrequest's response is part of another one: its Content-Length is
     * never sent, and its body is not failed (which would break the main
     * response) nor cut, so it is removed as with AP_CGILIKE_DROP_CL_ENVVAR.
     */
    if (r->main) {
        apr_table_unset(r->headers_out, "Content-Length");
        return OK;
    }

    /* A response whose status has no body (a script's 204 or 304) has none
     * to check, and does not send its Content-Length (whatever it is).
     */
    if (AP_STATUS_IS_HEADER_ONLY(r->status)) {
        apr_table_unset(r->headers_out, "Content-Length");
        return OK;
    }

    /* Asked to remove the Content-Length (whatever it is), the core then
     * determines the length (or the chunking) from the body actually sent.
     * AP_TRUST_CGILIKE_CL_ENVVAR is obsolete, it has no effect.
     */
    if (apr_table_get(r->subprocess_env, AP_CGILIKE_DROP_CL_ENVVAR)) {
        apr_table_unset(r->headers_out, "Content-Length");
        return OK;
    }

    return cgilike_check_content_length(r);
}

/* Discard the buckets of bb before e (all of them if e is the sentinel) */
static void cgilike_discard_before(apr_bucket_brigade *bb, apr_bucket *e, apr_bucket_brigade *tmpbb)
{
    apr_brigade_split_ex(bb, e, tmpbb);
    apr_brigade_cleanup(bb);
    APR_BRIGADE_CONCAT(bb, tmpbb);
}

/* Fail the response: with a 502 if nothing was passed down yet (dropping
 * what bb holds before eos), else with an error bucket that closes the
 * connection (or resets the stream). The error bucket goes before eos, or
 * at the end of bb if eos is NULL.
 */
static void cgilike_fail_response(request_rec *r, apr_bucket_brigade *bb, apr_bucket_brigade *tmpbb,
                                  apr_bucket *eos, int passed)
{
    apr_bucket *e;

    if (!passed) {
        cgilike_discard_before(bb, (eos) ? eos : APR_BRIGADE_SENTINEL(bb), tmpbb);
    }
    e = ap_bucket_error_create(HTTP_BAD_GATEWAY, NULL, r->pool, r->connection->bucket_alloc);
    if (eos) {
        APR_BUCKET_INSERT_BEFORE(eos, e);
    }
    else {
        APR_BRIGADE_INSERT_TAIL(bb, e);
    }
    r->no_cache = 1;
}

/* The response was ended already: drop what comes after, up to the module's
 * EOS, which ends the filter too
 */
static apr_status_t cgilike_drop_ended(ap_filter_t *f, apr_bucket_brigade *bb)
{
    apr_bucket *e;

    for (e = APR_BRIGADE_FIRST(bb); e != APR_BRIGADE_SENTINEL(bb); e = APR_BUCKET_NEXT(e)) {
        if (APR_BUCKET_IS_EOS(e)) {
            ap_remove_output_filter(f);
            break;
        }
    }
    apr_brigade_cleanup(bb);
    return AP_FILTER_ERROR;
}

/* Read a bucket of indeterminate length where data may be passed down as the body is read:
 * without blocking with data pending in the brigade before it (passed down with a FLUSH then).
 * Not for a strict HEAD, where nothing may be passed down before EOS.
 */
static apr_status_t cgilike_read_bucket(ap_filter_t *f, apr_bucket_brigade *bb, apr_bucket *e,
                                        apr_bucket_brigade *tmpbb, int *passed)
{
    const char *data;
    apr_size_t len;
    apr_status_t rv;

    rv = apr_bucket_read(e, &data, &len, APR_NONBLOCK_READ);
    if (APR_STATUS_IS_EAGAIN(rv)) {
        APR_BUCKET_INSERT_BEFORE(e, apr_bucket_flush_create(f->c->bucket_alloc));
        apr_brigade_split_ex(bb, e, tmpbb);
        *passed = 1;
        rv = ap_pass_brigade(f->next, bb);
        apr_brigade_cleanup(bb);
        APR_BRIGADE_CONCAT(bb, tmpbb);
        if (rv != APR_SUCCESS) {
            return rv;
        }
        rv = apr_bucket_read(e, &data, &len, APR_BLOCK_READ);
    }
    return rv;
}

/* Split a bucket, reading it first if its type can't be split (which
 * morphs it into a heap bucket).
 */
static apr_status_t cgilike_split_bucket(apr_bucket *e, apr_size_t point)
{
    apr_status_t rv = apr_bucket_split(e, point);

    if (rv == APR_ENOTIMPL) {
        const char *data;
        apr_size_t len;

        /* Only to make it splittable: the callers read a bucket of indeterminate length already */
        rv = apr_bucket_read(e, &data, &len, APR_BLOCK_READ);
        if (rv == APR_SUCCESS) {
            rv = apr_bucket_split(e, point);
        }
    }
    return rv;
}

/* For a HEAD request with AP_CGILIKE_STRICT_HEAD_ENVVAR: pass nothing down
 * until the body (discarded) is known to match the Content-Length, then
 * pass the response, or fail it with a 502 (nothing was sent yet).
 */
static apr_status_t cgilike_cl_strict_head(ap_filter_t *f, apr_bucket_brigade *bb)
{
    request_rec *r = f->r;
    cgilike_cl_ctx *ctx = f->ctx;
    apr_bucket *e, *eos = NULL;
    apr_status_t rv;

    while (!APR_BRIGADE_EMPTY(bb)) {
        const char *data;
        apr_size_t len;

        e = APR_BRIGADE_FIRST(bb);
        if (APR_BUCKET_IS_EOS(e)) {
            eos = e;
            break;
        }
        if (AP_BUCKET_IS_ERROR(e)) {
            /* The module failed the response: keep its status, to recreate the error at EOS (its
             * bucket is not held, its data may not live as long)
             */
            ctx->errored = 1;
            ctx->error_status = ((ap_bucket_error *)e->data)->status;
            apr_bucket_delete(e);
            continue;
        }
        if (APR_BUCKET_IS_METADATA(e) || ctx->failed) {
            /* Nothing is flushed, and the body is not sent */
            apr_bucket_delete(e);
            continue;
        }
        /* Nothing is passed down before EOS: block (cgilike_read_bucket() would pass a FLUSH) */
        rv = apr_bucket_read(e, &data, &len, APR_BLOCK_READ);
        if (rv != APR_SUCCESS) {
            return rv;
        }
        if ((apr_off_t)len > ctx->remaining) {
            if (!ctx->errored) {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10738)
                              "response body to a HEAD request exceeds its Content-Length (%s)",
                              ctx->cl);
            }
            ctx->failed = 1;
        }
        else {
            ctx->remaining -= len;
        }
        apr_bucket_delete(e);
    }

    if (eos && !ctx->failed && !ctx->errored && ctx->remaining > 0 && ctx->remaining < ctx->length) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10739)
                      "response body to a HEAD request is %" APR_OFF_T_FMT " bytes short of its Content-Length (%s)",
                      ctx->remaining, ctx->cl);
        ctx->failed = 1;
    }
    if (!eos && !ctx->failed) {
        /* Wait for EOS (the module's error status, if any, is kept) */
        return APR_SUCCESS;
    }

    /* End the response: as is, or failed with a 502 */
    if (!eos) {
        eos = apr_bucket_eos_create(f->c->bucket_alloc);
        APR_BRIGADE_INSERT_TAIL(bb, eos);
        /* Drop what the module may still pass, up to its own EOS */
        ctx->ended = 1;
    }
    if (ctx->error_status) {
        e = ap_bucket_error_create(ctx->error_status, NULL, r->pool, f->c->bucket_alloc);
        APR_BRIGADE_INSERT_HEAD(bb, e);
        ctx->error_status = 0;
    }
    if (ctx->failed && !ctx->errored) {
        cgilike_fail_response(r, bb, ctx->tmpbb, eos, 0);
    }
    /* Drop what follows the end of the response */
    apr_brigade_split_ex(bb, APR_BUCKET_NEXT(eos), ctx->tmpbb);
    apr_brigade_cleanup(ctx->tmpbb);
    if (!ctx->ended) {
        /* The module's EOS ends this filter */
        ap_remove_output_filter(f);
    }
    rv = ap_pass_brigade(f->next, bb);
    if (rv != APR_SUCCESS) {
        return rv;
    }
    return ctx->failed ? AP_FILTER_ERROR : APR_SUCCESS;
}

apr_status_t ap_cgilike_cl_filter(ap_filter_t *f, apr_bucket_brigade *bb)
{
    request_rec *r = f->r;
    conn_rec *c = f->c;
    cgilike_cl_ctx *ctx = f->ctx;
    int seen_eos = 0;
    apr_bucket *e, *next;
    apr_status_t rv;

    if (!ctx) {
        /* Not added by ap_cgilike_setup_content_length() */
        ap_remove_output_filter(f);
        return ap_pass_brigade(f->next, bb);
    }
    if (ctx->ended) {
        return cgilike_drop_ended(f, bb);
    }

    if (!ctx->checked) {
        const char *cl = apr_table_get(r->headers_out, "Content-Length");
        int ours = (cl && strcmp(cl, ctx->cl) == 0);

        /* Nothing to enforce if the response is not the one whose
         * Content-Length was checked anymore (an error page replaced it, for
         * instance), or if its status has no body.
         */
        ctx->checked = 1;
        if (!ours || AP_STATUS_IS_HEADER_ONLY(r->status)) {
            ap_remove_output_filter(f);
            return ap_pass_brigade(f->next, bb);
        }
        ctx->tmpbb = apr_brigade_create(r->pool, c->bucket_alloc);
    }
    if (ctx->strict_head) {
        return cgilike_cl_strict_head(f, bb);
    }

    for (e = APR_BRIGADE_FIRST(bb); e != APR_BRIGADE_SENTINEL(bb); e = next) {
        int indeterminate;

        next = APR_BUCKET_NEXT(e);

        if (APR_BUCKET_IS_EOS(e)) {
            seen_eos = 1;
            if (ctx->errored) {
                /* The module failed the response already (with an error
                 * bucket), keep its status and don't log it again.
                 */
            }
            else if (r->header_only) {
                /* A HEAD response's body is not sent, the script should not
                 * send it but can: only one of another length than the
                 * Content-Length is a failure (of the source only).
                 */
                if (ctx->remaining > 0 && ctx->remaining < ctx->length) {
                    ap_log_rerror(APLOG_MARK, APLOG_WARNING, 0, r, APLOGNO(10740)
                                  "response body is %" APR_OFF_T_FMT " bytes short of its Content-Length (%s)",
                                  ctx->remaining, ctx->cl);
                    ctx->failed = 1;
                    /* Discard what was not passed yet, so that the core does not take its length
                     * for the Content-Length.
                     */
                    cgilike_discard_before(bb, e, ctx->tmpbb);
                }
                else if (ctx->remaining == 0 && ctx->length && !ctx->failed) {
                    ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r,
                                  "discarding the body sent for a HEAD request");
                }
            }
            else if (ctx->remaining > 0) {
                ctx->failed = 1;
                if (!c->aborted) {
                    ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10736)
                                  "response body is %" APR_OFF_T_FMT " bytes short of its Content-Length (%s)",
                                  ctx->remaining, ctx->cl);
                    /* If nothing was sent yet, fail with a 502 response, else it's too late to fix
                     * the response: fail the connection so that the client does not take it as
                     * complete.
                     */
                    cgilike_fail_response(r, bb, ctx->tmpbb, e, ctx->passed);
                }
            }
            ap_remove_output_filter(f);
            break;
        }
        if (AP_BUCKET_IS_ERROR(e)) {
            ctx->errored = 1;
        }
        if (APR_BUCKET_IS_METADATA(e)) {
            continue;
        }
        if (ctx->failed) {
            /* Excess already, no need to read it */
            apr_bucket_delete(e);
            continue;
        }

        indeterminate = (e->length == (apr_size_t)-1);
        if (indeterminate) {
            int passed = 0;

            rv = cgilike_read_bucket(f, bb, e, ctx->tmpbb, &passed);
            if (passed) {
                ctx->passed = 1;
            }
            if (rv != APR_SUCCESS) {
                return rv;
            }
            /* The read may have inserted the rest of the data after e */
            next = APR_BUCKET_NEXT(e);
        }

        if (ctx->remaining == 0) {
            if (e->length) {
                ap_log_rerror(APLOG_MARK, APLOG_WARNING, 0, r, APLOGNO(10737)
                              "response body exceeds its Content-Length (%s), discarding the excess",
                              ctx->cl);
                ctx->failed = 1;
            }
            apr_bucket_delete(e);
            continue;
        }
        if ((apr_off_t)e->length > ctx->remaining) {
            rv = cgilike_split_bucket(e, (apr_size_t)ctx->remaining);
            if (rv != APR_SUCCESS) {
                return rv;
            }
            next = APR_BUCKET_NEXT(e);
        }
        ctx->remaining -= e->length;

        /* Pass down what was read from a bucket of indeterminate length (a
         * pipe or a socket) before reading more, as the core's
         * CONTENT_LENGTH filter does, so that a fast source is not buffered
         * whole.
         */
        if (indeterminate && next != APR_BRIGADE_SENTINEL(bb) && !APR_BUCKET_IS_EOS(next)) {
            apr_brigade_split_ex(bb, next, ctx->tmpbb);
            ctx->passed = 1;
            rv = ap_pass_brigade(f->next, bb);
            apr_brigade_cleanup(bb);
            APR_BRIGADE_CONCAT(bb, ctx->tmpbb);
            if (rv != APR_SUCCESS) {
                return rv;
            }
            next = APR_BRIGADE_FIRST(bb);
        }
    }

    if (ctx->failed && !seen_eos) {
        /* The body exceeded its Content-Length, so the response is complete
         * already: end it here, the caller will stop on the error below
         * without ending it (whose length the client knows though).
         */
        APR_BRIGADE_INSERT_TAIL(bb, apr_bucket_eos_create(c->bucket_alloc));
        ctx->ended = 1;
    }

    if (!APR_BRIGADE_EMPTY(bb)) {
        ctx->passed = 1;
        rv = ap_pass_brigade(f->next, bb);
        if (rv != APR_SUCCESS) {
            return rv;
        }
    }

    /* Let the caller know that the body did not match, so that it does not
     * produce more of it nor reuse the source of it (a backend connection
     * for instance). A final response (complete or failed) was always passed
     * down by then, so AP_FILTER_ERROR tells the caller that nothing else is
     * to be sent.
     */
    return ctx->failed ? AP_FILTER_ERROR : APR_SUCCESS;
}

/* Whether some of the chunked body was received: the parser left its initial
 * state (the line count of a new chunk-size line is never 0 after a call).
 */
static int cgilike_te_started(const cgilike_te_ctx *ctx)
{
    return ctx->parser.state != AP_CHUNK_SIZE || ctx->parser.used != 0;
}

/* Mark the body failed, logging msg (unless NULL): only the source failed
 * (the response is fine, complete or not sent) unless broken, then the
 * response is failed too, by cgilike_te_finish(). Once the module failed the
 * response itself (with an error bucket), its status is kept: only the
 * source fails.
 */
static void cgilike_te_fail(ap_filter_t *f, int broken, apr_status_t rv, const char *msg)
{
    cgilike_te_ctx *ctx = f->ctx;

    if (ctx->errored) {
        broken = 0;
    }
    if (msg) {
        ap_log_rerror(APLOG_MARK, (broken) ? APLOG_ERR : APLOG_WARNING, rv, f->r, "%s", msg);
    }
    ctx->failure = (broken) ? CGILIKE_TE_FAIL_RESPONSE : CGILIKE_TE_FAIL_SOURCE;
}

/* Make the data of e available: a bucket of indeterminate length (a pipe or
 * a socket) is read now, the others when needed.
 */
static apr_status_t cgilike_te_read(ap_filter_t *f, apr_bucket_brigade *bb, apr_bucket *e)
{
    cgilike_te_ctx *ctx = f->ctx;
    int passed = 0;
    apr_status_t rv;

    if (e->length != (apr_size_t)-1) {
        return APR_SUCCESS;
    }
    if (ctx->strict_head) {
        const char *data;
        apr_size_t len;

        /* Strict HEAD: nothing is passed down before EOS, so block directly
         * (cgilike_read_bucket() would pass a FLUSH)
         */
        return apr_bucket_read(e, &data, &len, APR_BLOCK_READ);
    }

    /* Pass down what was decoded from the previous reads before reading
     * more, as the core's CONTENT_LENGTH filter does, so that a fast source
     * is not buffered whole.
     */
    if (e != APR_BRIGADE_FIRST(bb)) {
        apr_brigade_split_ex(bb, e, ctx->tmpbb);
        ctx->passed = 1;
        rv = ap_pass_brigade(f->next, bb);
        apr_brigade_cleanup(bb);
        APR_BRIGADE_CONCAT(bb, ctx->tmpbb);
        if (rv != APR_SUCCESS) {
            return rv;
        }
    }
    rv = cgilike_read_bucket(f, bb, e, ctx->tmpbb, &passed);
    if (passed) {
        ctx->passed = 1;
    }
    return rv;
}

/* Take the chunk data at the start of e: returns its length, up to the end
 * of the chunk.
 */
static apr_size_t cgilike_te_data(cgilike_te_ctx *ctx, apr_bucket *e)
{
    apr_size_t n = e->length;

    if ((apr_off_t)n > ctx->parser.remaining) {
        n = (apr_size_t)ctx->parser.remaining;
    }
    ctx->parser.remaining -= n;
    if (ctx->parser.remaining == 0) {
        /* Next, the CRLF ending the chunk data */
        ctx->parser.state = AP_CHUNK_END;
        ctx->parser.used = 0;
    }
    return n;
}

/* Parse a trailer line from the start of data, up to its LF: *n is set to
 * the bytes parsed. The trailer fields are discarded, but their lines must be
 * valid like the chunk lines (ended by a CRLF, or a bare LF unless
 * AP_CHUNK_PARSER_STRICT, with no control character but HTAB), within
 * CGILIKE_TE_LINE_MAX (their CRLF excluded) and CGILIKE_TE_TRAILERS_MAX. An
 * empty line ends the body.
 */
static apr_status_t cgilike_te_trailer_line(cgilike_te_ctx *ctx, const char *data,
                                            apr_size_t len, apr_size_t *n)
{
    int strict = (ctx->parser.flags & AP_CHUNK_PARSER_STRICT) != 0;
    apr_size_t i = 0;

    while (i < len) {
        unsigned char c = data[i++];
        int eol = 0;

        if (ctx->parser.state == CGILIKE_TE_TRAILER_LF) {
            if (c != APR_ASCII_LF) {
                return APR_EINVAL;
            }
            eol = 1;
        }
        else if (c == APR_ASCII_LF) {
            /* A bare LF ends the line unless strict */
            if (strict) {
                return APR_EINVAL;
            }
            eol = 1;
        }
        else if (c == APR_ASCII_CR) {
            ctx->parser.state = CGILIKE_TE_TRAILER_LF;
        }
        else if (c != '\t' && apr_iscntrl(c)) {
            return APR_EINVAL;
        }
        else if (++ctx->trailer_line > CGILIKE_TE_LINE_MAX) {
            return APR_ENOSPC;
        }

        if (eol) {
            if (!ctx->trailer_line) {
                ctx->parser.state = CGILIKE_TE_DONE;
            }
            else if (++ctx->trailer_lines > CGILIKE_TE_TRAILERS_MAX) {
                return APR_ENOSPC;
            }
            else {
                ctx->parser.state = AP_CHUNK_TRAILER;
                ctx->trailer_line = 0;
            }
            break;
        }
    }
    *n = i;
    return APR_SUCCESS;
}

/* Parse the framing at the start of e (a chunk-size line, the CRLF ending the
 * chunk data or a trailer line), up to its LF: *n is set to the bytes to
 * drop, all of e if it is invalid (then failed). The chunk parser stops after
 * the LF by itself (and refuses a line over the limit as it scans it).
 */
static apr_status_t cgilike_te_framing(ap_filter_t *f, apr_bucket_brigade *bb, apr_bucket *e, apr_size_t *n)
{
    request_rec *r = f->r;
    cgilike_te_ctx *ctx = f->ctx;
    const char *data;
    apr_size_t len;
    apr_status_t rv;

    /* The bucket is in memory already (read before if of indeterminate
     * length), so this read does not block.
     */
    rv = apr_bucket_read(e, &data, &len, APR_BLOCK_READ);
    if (rv != APR_SUCCESS) {
        return rv;
    }
    if (ctx->parser.state == AP_CHUNK_TRAILER || ctx->parser.state == CGILIKE_TE_TRAILER_LF) {
        rv = cgilike_te_trailer_line(ctx, data, len, n);
    }
    else {
        rv = ap_parse_chunk_size(&ctx->parser, data, len, n);
    }
    if (rv != APR_SUCCESS) {
        /* For a HEAD request, the body is not sent: only the source fails,
         * unless strict.
         */
        int source_only = (r->header_only && !ctx->strict_head);

        if (source_only) {
            /* Discard what was not passed yet, so that the core does not
             * take its length for the Content-Length.
             */
            cgilike_discard_before(bb, e, ctx->tmpbb);
        }
        cgilike_te_fail(f, !source_only, rv, APLOGNO(10749) "invalid chunked response body");
        *n = e->length;
    }
    return APR_SUCCESS;
}

/* At EOS: whether the body is complete, if it did not fail already */
static void cgilike_te_eos(ap_filter_t *f, apr_bucket_brigade *bb, apr_bucket *eos)
{
    request_rec *r = f->r;
    cgilike_te_ctx *ctx = f->ctx;
    int done = (ctx->parser.state == CGILIKE_TE_DONE);

    if (ctx->errored) {
        /* The module failed the response already (with an error bucket),
         * keep its status and don't log it again.
         */
        return;
    }
    if (ctx->failure != CGILIKE_TE_FAIL_NONE) {
        return;
    }
    if (r->header_only) {
        /* A HEAD response's body is not sent, the script should not send it
         * but can: only an incomplete one is a failure (of the source only,
         * unless strict: nothing was sent then, the response gets a 502),
         * discarded as an invalid one (see cgilike_te_framing()).
         */
        if (done) {
            ap_log_rerror(APLOG_MARK, APLOG_TRACE1, 0, r,
                          "discarding the chunked body sent for a HEAD request");
        }
        else if (cgilike_te_started(ctx)) {
            cgilike_te_fail(f, ctx->strict_head, APR_SUCCESS, APLOGNO(10750)
                            "chunked response body is truncated");
            cgilike_discard_before(bb, eos, ctx->tmpbb);
        }
    }
    else if (!done && f->c->aborted) {
        /* The client is gone, only the source fails (nothing to log) */
        cgilike_te_fail(f, 0, APR_SUCCESS, NULL);
    }
    else if (!done) {
        cgilike_te_fail(f, 1, APR_SUCCESS, APLOGNO(10751)
                        "chunked response body is truncated");
    }
}

/* Pass down what the filter kept of bb (eos is its EOS, if any), holding it
 * under strict HEAD, failing or ending the response as the body failed, and
 * tell the caller whether it did.
 */
static apr_status_t cgilike_te_finish(ap_filter_t *f, apr_bucket_brigade *bb, apr_bucket *eos, int was_broken)
{
    cgilike_te_ctx *ctx = f->ctx;
    int fail_response = (ctx->failure == CGILIKE_TE_FAIL_RESPONSE && !was_broken);
    apr_status_t rv;

    if (ctx->strict_head && !eos && ctx->failure == CGILIKE_TE_FAIL_NONE) {
        /* Strict HEAD: nothing is passed until EOS (everything was dropped, the
         * module's error status, if any, is kept)
         */
        return APR_SUCCESS;
    }
    if (ctx->error_status) {
        apr_bucket *e = ap_bucket_error_create(ctx->error_status, NULL, f->r->pool,
                                               f->c->bucket_alloc);
        APR_BRIGADE_INSERT_HEAD(bb, e);
        ctx->error_status = 0;
    }
    if (fail_response && !ctx->errored) {
        /* A 502 if nothing was sent yet, else an error bucket */
        cgilike_fail_response(f->r, bb, ctx->tmpbb, eos, ctx->passed);
    }
    else if ((ctx->failure == CGILIKE_TE_FAIL_SOURCE || fail_response) && !eos && !ctx->ended) {
        /* The response is complete, not sent (HEAD) or failed by the module
         * already (its error bucket came after the invalid data in bb: no
         * second one), but the caller will stop on the error below without
         * ending it, so end it here.
         */
        APR_BRIGADE_INSERT_TAIL(bb, apr_bucket_eos_create(f->c->bucket_alloc));
        ctx->ended = 1;
    }
    if (!APR_BRIGADE_EMPTY(bb)) {
        ctx->passed = 1;
        rv = ap_pass_brigade(f->next, bb);
        if (rv != APR_SUCCESS) {
            return rv;
        }
    }

    /* Let the caller know that the body was not valid, so that it does not
     * produce more of it nor reuse the source of it.
     */
    return (ctx->failure != CGILIKE_TE_FAIL_NONE) ? AP_FILTER_ERROR : APR_SUCCESS;
}

apr_status_t ap_cgilike_te_filter(ap_filter_t *f, apr_bucket_brigade *bb)
{
    request_rec *r = f->r;
    cgilike_te_ctx *ctx = f->ctx;
    apr_bucket *e, *next, *eos = NULL;
    int was_broken;
    apr_status_t rv;

    if (!ctx) {
        /* Not added by ap_cgilike_setup_content_length() */
        ap_remove_output_filter(f);
        return ap_pass_brigade(f->next, bb);
    }
    if (ctx->ended) {
        return cgilike_drop_ended(f, bb);
    }

    if (!ctx->checked) {
        ctx->checked = 1;
        /* Nothing to decode if the response's status has no body */
        if (AP_STATUS_IS_HEADER_ONLY(r->status)) {
            ap_remove_output_filter(f);
            return ap_pass_brigade(f->next, bb);
        }
        ctx->tmpbb = apr_brigade_create(r->pool, f->c->bucket_alloc);
    }
    was_broken = (ctx->failure == CGILIKE_TE_FAIL_RESPONSE);

    for (e = APR_BRIGADE_FIRST(bb); e != APR_BRIGADE_SENTINEL(bb); e = next) {
        apr_size_t n;
        int keep = 0;

        next = APR_BUCKET_NEXT(e);

        if (APR_BUCKET_IS_EOS(e)) {
            eos = e;
            cgilike_te_eos(f, bb, eos);
            ap_remove_output_filter(f);
            break;
        }
        if (APR_BUCKET_IS_METADATA(e)) {
            if (AP_BUCKET_IS_ERROR(e)) {
                ctx->errored = 1;
                if (ctx->strict_head) {
                    /* Strict HEAD: keep its status, to recreate the error at EOS (its
                     * bucket is not held, its data may not live as long)
                     */
                    ctx->error_status = ((ap_bucket_error *)e->data)->status;
                    apr_bucket_delete(e);
                }
            }
            else if (ctx->strict_head) {
                /* Strict HEAD: nothing is flushed until EOS */
                apr_bucket_delete(e);
            }
            continue;
        }
        if (ctx->failure != CGILIKE_TE_FAIL_NONE) {
            apr_bucket_delete(e);
            continue;
        }

        rv = cgilike_te_read(f, bb, e);
        if (rv != APR_SUCCESS) {
            return rv;
        }
        /* The read may have inserted the rest of the data after e */
        next = APR_BUCKET_NEXT(e);
        if (e->length == 0) {
            continue;
        }

        if (ctx->parser.state == AP_CHUNK_DATA) {
            /* Kept, unless under strict HEAD (not sent, and nothing is
             * passed down until EOS)
             */
            n = cgilike_te_data(ctx, e);
            keep = !ctx->strict_head;
        }
        else if (ctx->parser.state == CGILIKE_TE_DONE) {
            /* The response is ended at the source's EOS rather than at the
             * last chunk (as CGILIKE_CL does after the Content-Length), so
             * that data after the body is detected and fails the source (a
             * backend connection is not reused then). The trade-off is that a
             * source keeping its output open after the last chunk delays the
             * end of the response until it closes it (or times out).
             */
            cgilike_te_fail(f, ctx->strict_head, APR_SUCCESS, APLOGNO(10752)
                            "data after the chunked response body, discarding it");
            n = e->length;
        }
        else {
            rv = cgilike_te_framing(f, bb, e, &n);
            if (rv != APR_SUCCESS) {
                return rv;
            }
            /* Reading e may have inserted the rest of its data after it */
            next = APR_BUCKET_NEXT(e);
        }

        /* Split off what was taken from e (the rest is the next bucket), and
         * drop it unless it is chunk data to pass down.
         */
        if (n < e->length) {
            rv = cgilike_split_bucket(e, n);
            if (rv != APR_SUCCESS) {
                return rv;
            }
            next = APR_BUCKET_NEXT(e);
        }
        if (!keep) {
            apr_bucket_delete(e);
        }
    }

    return cgilike_te_finish(f, bb, eos, was_broken);
}
