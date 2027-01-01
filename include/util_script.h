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

/**
 * @file  util_script.h
 * @brief Apache script tools
 *
 * @defgroup APACHE_CORE_SCRIPT Script Tools
 * @ingroup  APACHE_CORE
 * @{
 */

#ifndef APACHE_UTIL_SCRIPT_H
#define APACHE_UTIL_SCRIPT_H

#include "apr_buckets.h"
#include "ap_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef APACHE_ARG_MAX
#ifdef _POSIX_ARG_MAX
#define APACHE_ARG_MAX _POSIX_ARG_MAX
#else
#define APACHE_ARG_MAX 512
#endif
#endif

/**
 * Create an environment variable out of an Apache table of key-value pairs
 * @param p pool to allocate out of
 * @param t Apache table of key-value pairs
 * @return An array containing the same key-value pairs suitable for
 *         use with an exec call.
 * @fn char **ap_create_environment(apr_pool_t *p, apr_table_t *t)
 */
AP_DECLARE(char **) ap_create_environment(apr_pool_t *p, apr_table_t *t);

/**
 * This "cute" little function comes about because the path info on
 * filenames and URLs aren't always the same. So we take the two,
 * and find as much of the two that match as possible.
 * @param uri The uri we are currently parsing
 * @param path_info The current path info
 * @return The length of the path info
 * @fn int ap_find_path_info(const char *uri, const char *path_info)
 */
AP_DECLARE(int) ap_find_path_info(const char *uri, const char *path_info);

/**
 * Add CGI environment variables required by HTTP/1.1 to the request's
 * environment table
 * @param r the current request
 * @fn void ap_add_cgi_vars(request_rec *r)
 */
AP_DECLARE(void) ap_add_cgi_vars(request_rec *r);

/**
 * Add common CGI environment variables to the requests environment table
 * @param r The current request
 * @fn void ap_add_common_vars(request_rec *r)
 */
AP_DECLARE(void) ap_add_common_vars(request_rec *r);

/**
 * Read headers output from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param f The file to read from
 * @param buffer Empty when calling the function.  On output, if there was an
 *               error, the string that cause the error is stored here.
 * @return HTTP_OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 * @fn int ap_scan_script_header_err(request_rec *r, apr_file_t *f, char *buffer)
 */
AP_DECLARE(int) ap_scan_script_header_err(request_rec *r, apr_file_t *f, char *buffer);

/**
 * Read headers output from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param f The file to read from
 * @param buffer Empty when calling the function.  On output, if there was an
 *               error, the string that cause the error is stored here.
 * @param module_index The module index to be used for logging
 * @return HTTP_OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 */
AP_DECLARE(int) ap_scan_script_header_err_ex(request_rec *r, apr_file_t *f,
                                             char *buffer, int module_index);


/**
 * Read headers output from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param bb The brigade from which to read
 * @param buffer Empty when calling the function.  On output, if there was an
 *               error, the string that cause the error is stored here.
 * @return HTTP_OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 * @fn int ap_scan_script_header_err_brigade(request_rec *r, apr_bucket_brigade *bb, char *buffer)
 */
AP_DECLARE(int) ap_scan_script_header_err_brigade(request_rec *r,
                                                  apr_bucket_brigade *bb,
                                                  char *buffer);

/**
 * Read headers output from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param bb The brigade from which to read
 * @param buffer Empty when calling the function.  On output, if there was an
 *               error, the string that cause the error is stored here.
 * @param module_index The module index to be used for logging
 * @return HTTP_OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 */
AP_DECLARE(int) ap_scan_script_header_err_brigade_ex(request_rec *r,
                                                     apr_bucket_brigade *bb,
                                                     char *buffer,
                                                     int module_index);

/**
 * Read headers strings from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param buffer Empty when calling the function.  On output, if there was an
 *               error, the string that cause the error is stored here.
 * @param termch Pointer to the last character parsed.
 * @param termarg Pointer to an int to capture the last argument parsed.
 *
 * The varargs are string arguments to parse consecutively for headers,
 * with a NULL argument to terminate the list.
 *
 * @return HTTP_OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 */
AP_DECLARE_NONSTD(int) ap_scan_script_header_err_strs(request_rec *r,
                                                      char *buffer,
                                                      const char **termch,
                                                      int *termarg, ...)
                       AP_FN_ATTR_SENTINEL;

/**
 * Read headers strings from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param buffer Empty when calling the function.  On output, if there was an
 *               error, the string that cause the error is stored here.
 * @param module_index The module index to be used for logging
 * @param termch Pointer to the last character parsed.
 * @param termarg Pointer to an int to capture the last argument parsed.
 *
 * The varargs are string arguments to parse consecutively for headers,
 * with a NULL argument to terminate the list.
 *
 * @return HTTP_OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 */
AP_DECLARE_NONSTD(int) ap_scan_script_header_err_strs_ex(request_rec *r,
                                                         char *buffer,
                                                         int module_index,
                                                         const char **termch,
                                                         int *termarg, ...)
                       AP_FN_ATTR_SENTINEL;


/**
 * Read headers output from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param buffer Empty when calling the function.  On output, if there was an
 *               error, the string that cause the error is stored here.
 * @param getsfunc Function to read the headers from.  This function should
                   act like gets()
 * @param getsfunc_data The place to read from
 * @return HTTP_OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 */
AP_DECLARE(int) ap_scan_script_header_err_core(request_rec *r, char *buffer,
                                               int (*getsfunc) (char *, int, void *),
                                               void *getsfunc_data);

/**
 * Read headers output from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param buffer Empty when calling the function.  On output, if there was an
 *               error, the string that cause the error is stored here.
 * @param getsfunc Function to read the headers from.  This function should
                   act like gets()
 * @param getsfunc_data The place to read from
 * @param module_index The module index to be used for logging
 * @return HTTP_OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 */
AP_DECLARE(int) ap_scan_script_header_err_core_ex(request_rec *r, char *buffer,
                                        int (*getsfunc) (char *, int, void *),
                                        void *getsfunc_data, int module_index);

/**
 * Parameters of ap_scan_script_headers_brigade(), zero-initialized by the
 * caller.
 */
typedef struct {
    /** AP_SCAN_SCRIPT_* flags */
    unsigned int flags;
    /** The module index to be used for logging (APLOG_MODULE_INDEX) */
    int module_index;
    /** If not NULL, receives the (truncated) header line that caused an
     * error, as a NUL-terminated string of at most errbuf_size bytes (an
     * empty string if no line did)
     */
    char *errbuf;
    /** The size of errbuf */
    apr_size_t errbuf_size;
    /** The size of the buffer to read a header line into, so a line can be
     * at most max_line_len - 3 bytes long, without its line break. 0 means
     * the default, MAX_STRING_LEN.
     */
    apr_size_t max_line_len;
} ap_scan_script_params_t;

/** Add each Content-Length and Transfer-Encoding line of the script to the
 * headers out (rather than keep the last one), for
 * ap_cgilike_setup_content_length() to refuse a repeated one
 */
#define AP_SCAN_SCRIPT_CGILIKE (1u << 0)
/** On error, leave the rest of the script's output unread (for the caller
 * to read or log it), rather than read and discard it
 */
#define AP_SCAN_SCRIPT_NO_SOAK (1u << 1)

/**
 * Read headers output from a script, ensuring that the output is valid.  If
 * the output is valid, then the headers are added to the headers out of the
 * current request. If the request method is GET or HEAD and the script's
 * response will not meet the request's HTTP conditions, a conditional status
 * code is returned.
 * @param r The current request
 * @param bb The brigade from which to read
 * @param params The parameters of the scan, see ap_scan_script_params_t
 * @return OK on success, HTTP_INTERNAL_SERVER_ERROR or other 5xx status
 *         code on failure, or a conditional status code (HTTP_NOT_MODIFIED or
 *         HTTP_PRECONDITION_FAILED) to indicate that the script's response does
 *         not meet the request's conditions
 */
AP_DECLARE(int) ap_scan_script_headers_brigade(request_rec *r, apr_bucket_brigade *bb,
                                               const ap_scan_script_params_t *params);


/**
 * Parse query args for the request and store in a new table allocated
 * from the request pool.
 * For args with no value, "1" will be used instead.
 * If no query args were specified, the table will be empty.
 * @param r The current request
 * @param table A new table on output.
 */
AP_DECLARE(void) ap_args_to_table(request_rec *r, apr_table_t **table);

/** Obsolete: this variable has no effect, the Content-Length supplied by a
 * CGI-like script is kept and enforced unless AP_CGILIKE_DROP_CL_ENVVAR is
 * set, see ap_cgilike_setup_content_length().
 */
#define AP_TRUST_CGILIKE_CL_ENVVAR "ap_trust_cgilike_cl"

/** Variable asking that the Content-Length supplied by a CGI-like script be
 * removed rather than enforced, see ap_cgilike_setup_content_length().
 */
#define AP_CGILIKE_DROP_CL_ENVVAR "ap_cgilike_drop_cl"

/** Variable asking that the body supplied by a CGI-like script for a HEAD
 * request be checked against its Content-Length before the response is
 * sent, see ap_cgilike_setup_content_length().
 */
#define AP_CGILIKE_STRICT_HEAD_ENVVAR "ap_cgilike_strict_head"

/** Variable asking that the Transfer-Encoding supplied by a CGI-like script
 * be removed and the body passed as is, rather than a chunked body decoded,
 * see ap_cgilike_setup_content_length().
 */
#define AP_CGILIKE_DROP_TE_ENVVAR "ap_cgilike_drop_te"

/**
 * Set up the handling of the Content-Length header of a response produced
 * by a CGI-like script or backend, whose body is delimited by its own
 * framing (end of the pipe or connection, FastCGI or AJP records...)
 * rather than by the Content-Length it declares. Call it once the response's
 * status and headers are final (in r->status and r->headers_out), and only
 * for a response that sends the script's body, before any of it is passed
 * down the filters.
 *
 * If r->headers_out has a Transfer-Encoding, both it and the Content-Length
 * are removed (the core then frames the response by itself), and the body
 * is decoded if there is exactly one Transfer-Encoding line and its value
 * is "chunked" alone (a body that is not validly chunked fails the
 * response, whether it is chunked is not guessed from its content), else
 * it is logged and HTTP_BAD_GATEWAY is returned (more than one line, or
 * another coding). The body is passed as is instead if the
 * AP_CGILIKE_DROP_TE_ENVVAR variable is set in r->subprocess_env (to any
 * value), in a subrequest and for a status without a body (204 or 304).
 * With AP_CGILIKE_STRICT_HEAD_ENVVAR, the chunked body for a HEAD request
 * is checked before the response is sent, as below.
 *
 * Otherwise, in a subrequest, whose response is part of another one, for a
 * status without a body (204 or 304), and if the AP_CGILIKE_DROP_CL_ENVVAR
 * variable is set (to any value), the Content-Length is removed: the core
 * then determines the length (or the chunking) from the body actually sent.
 * Otherwise the Content-Length in r->headers_out (each line of the
 * script's header block with AP_SCAN_SCRIPT_CGILIKE, see
 * ap_scan_script_headers_brigade()) is checked: an invalid value, or more
 * than one line (whatever the values) is logged, removed, and
 * HTTP_BAD_GATEWAY is returned. A valid one is kept, forwarded as its
 * canonical number (without leading zeros nor trailing whitespace), and the
 * body sent is made to match it: what exceeds it is discarded, and
 * a body that ends short of it fails the response (with a 502 if nothing
 * was sent yet, otherwise the connection is closed, or the HTTP/2 stream
 * reset).
 * For a HEAD request, the body (not sent) may be missing or of the
 * Content-Length, otherwise it is logged and the source of the response
 * fails (not reused), while the response is sent; if the
 * AP_CGILIKE_STRICT_HEAD_ENVVAR variable is set (to any value), nothing is
 * sent until the body is known, and the response fails with a 502 then.
 * @param r The current request
 * @return OK, or HTTP_BAD_GATEWAY if the Content-Length (or the
 *         Transfer-Encoding) is not valid (the error is logged already):
 *         the caller must then fail the response with this status, not
 *         send the script's body, and not reuse its source (e.g. a backend
 *         connection)
 */
AP_DECLARE(int) ap_cgilike_setup_content_length(request_rec *r);

#ifdef __cplusplus
}
#endif

#endif  /* !APACHE_UTIL_SCRIPT_H */
/** @} */
