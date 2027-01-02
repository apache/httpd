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

/*
 * Test-only helper for PR63305: the "ldaptest-break-lock" handler destroys
 * mod_ldap's live cache mutex on demand, reproducing the end state of the
 * graceful-restart race deterministically instead of depending on timing.
 */

#include <httpd.h>
#include <http_config.h>
#include <http_protocol.h>
#include <http_log.h>

/* APR_HAS_LDAP is 0 when apr-util lacks LDAP support; this header then
 * declares nothing else. Must still compile cleanly either way, since
 * this module is unconditionally part of the test suite's own build. */
#include <util_ldap.h>

static void ldaptest_hooks(apr_pool_t *pool);

AP_DECLARE_MODULE(ldaptest) = {
    STANDARD20_MODULE_STUFF,
    NULL, NULL, NULL, NULL,
    NULL,              /* command handlers */
    ldaptest_hooks,
#if defined(AP_MODULE_FLAG_NONE)
    AP_MODULE_FLAG_ALWAYS_MERGE
#endif
};

#if APR_HAS_LDAP

#include <apr_global_mutex.h>

static int ldaptest_break_lock_handler(request_rec *r)
{
    module *mod;
    util_ldap_state_t *st;
    apr_status_t rv;

    if (strcmp(r->handler, "ldaptest-break-lock")) {
        return DECLINED;
    }

    mod = ap_find_linked_module("util_ldap.c");
    if (!mod) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "ldaptest: ldap_module not loaded");
        ap_rputs("ldap_module not loaded\n", r);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    st = ap_get_module_config(r->server->module_config, mod);
    if (!st || !st->util_ldap_cache_lock) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "ldaptest: no ldap cache mutex to break (st=%pp, lock=%pp)",
                      (void *)st, st ? (void *)st->util_ldap_cache_lock : NULL);
        ap_rputs("no ldap cache mutex to break\n", r);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    /* Destroy the mutex while the pointer still refers to it: the state a
     * request from a superseded generation observes once the parent tears
     * down that generation's pool during a graceful restart. */
    rv = apr_global_mutex_destroy(st->util_ldap_cache_lock);
    ap_log_rerror(APLOG_MARK, APLOG_INFO, rv, r,
                  "ldaptest: destroyed the LDAP cache mutex, rv=%d", rv);
    ap_rprintf(r, "destroyed rv=%d\n", rv);
    return OK;
}

#else /* !APR_HAS_LDAP */

static int ldaptest_break_lock_handler(request_rec *r)
{
    if (strcmp(r->handler, "ldaptest-break-lock")) {
        return DECLINED;
    }
    ap_rputs("mod_ldaptest: built without APR_HAS_LDAP, nothing to break\n", r);
    return HTTP_NOT_IMPLEMENTED;
}

#endif /* APR_HAS_LDAP */

static void ldaptest_hooks(apr_pool_t *pool)
{
    ap_hook_handler(ldaptest_break_lock_handler, NULL, NULL, APR_HOOK_MIDDLE);
}
