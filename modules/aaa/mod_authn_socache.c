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

#include "apr_strings.h"

#include "ap_config.h"
#include "ap_provider.h"
#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"

#include "mod_auth.h"

#include "ap_socache.h"
#include "util_mutex.h"
#include "apr_optional.h"

module AP_MODULE_DECLARE_DATA authn_socache_module;

typedef struct authn_cache_dircfg {
    apr_interval_time_t timeout;
    apr_array_header_t *providers;
    const char *context;
    unsigned int timeout_set:1;
} authn_cache_dircfg;

/* FIXME:
 * I think the cache and mutex should be global
 */
static apr_global_mutex_t *authn_cache_mutex = NULL;
static ap_socache_provider_t *socache_provider = NULL;
static ap_socache_instance_t *socache_instance = NULL;
static const char *const authn_cache_id = "authn-socache";
static int configured;

static apr_status_t remove_lock(void *data)
{
    if (authn_cache_mutex) {
        apr_global_mutex_destroy(authn_cache_mutex);
        authn_cache_mutex = NULL;
    }
    return APR_SUCCESS;
}

static apr_status_t destroy_cache(void *data)
{
    if (socache_instance) {
        socache_provider->destroy(socache_instance, (server_rec*)data);
        socache_instance = NULL;
    }
    return APR_SUCCESS;
}

static int authn_cache_precfg(apr_pool_t *pconf, apr_pool_t *plog, apr_pool_t *ptmp)
{
    apr_status_t rv = ap_mutex_register(pconf, authn_cache_id,
                                        NULL, APR_LOCK_DEFAULT, 0);
    if (rv != APR_SUCCESS) {
        ap_log_perror(APLOG_MARK, APLOG_CRIT, rv, plog, APLOGNO(01673)
                      "failed to register %s mutex", authn_cache_id);
        return 500; /* An HTTP status would be a misnomer! */
    }
    socache_provider = ap_lookup_provider(AP_SOCACHE_PROVIDER_GROUP,
                                          AP_SOCACHE_DEFAULT_PROVIDER,
                                          AP_SOCACHE_PROVIDER_VERSION);
    configured = 0;
    return OK;
}

static int authn_cache_post_config(apr_pool_t *pconf, apr_pool_t *plog,
                                   apr_pool_t *ptmp, server_rec *s)
{
    apr_status_t rv;
    static struct ap_socache_hints authn_cache_hints = {64, 32, 60000000};
    const char *errmsg;

    if (!configured) {
        return OK;    /* don't waste the overhead of creating mutex & cache */
    }
    if (socache_provider == NULL) {
        ap_log_perror(APLOG_MARK, APLOG_CRIT, 0, plog, APLOGNO(01674)
                      "Please select a socache provider with AuthnCacheSOCache "
                      "(no default found on this platform). Maybe you need to "
                      "load mod_socache_shmcb or another socache module first");
        return 500; /* An HTTP status would be a misnomer! */
    }

    /* We have socache_provider, but do not have socache_instance. This should
     * happen only when using "default" socache_provider, so create default
     * socache_instance in this case. */
    if (socache_instance == NULL) {
        errmsg = socache_provider->create(&socache_instance, NULL,
                                          ptmp, pconf);
        if (errmsg) {
            ap_log_perror(APLOG_MARK, APLOG_CRIT, 0, plog, APLOGNO(02612)
                        "failed to create mod_socache_shmcb socache "
                        "instance: %s", errmsg);
            return 500; /* An HTTP status would be a misnomer! */
        }
    }

    rv = ap_global_mutex_create(&authn_cache_mutex, NULL,
                                authn_cache_id, NULL, s, pconf, 0);
    if (rv != APR_SUCCESS) {
        ap_log_perror(APLOG_MARK, APLOG_CRIT, rv, plog, APLOGNO(01675)
                      "failed to create %s mutex", authn_cache_id);
        return 500; /* An HTTP status would be a misnomer! */
    }
    apr_pool_cleanup_register(pconf, NULL, remove_lock, apr_pool_cleanup_null);

    rv = socache_provider->init(socache_instance, authn_cache_id,
                                &authn_cache_hints, s, pconf);
    if (rv != APR_SUCCESS) {
        ap_log_perror(APLOG_MARK, APLOG_CRIT, rv, plog, APLOGNO(01677)
                      "failed to initialise %s cache", authn_cache_id);
        return 500; /* An HTTP status would be a misnomer! */
    }
    apr_pool_cleanup_register(pconf, (void*)s, destroy_cache, apr_pool_cleanup_null);
    return OK;
}

static void authn_cache_child_init(apr_pool_t *p, server_rec *s)
{
    const char *lock;
    apr_status_t rv;
    if (!configured) {
        return;       /* don't waste the overhead of creating mutex & cache */
    }
    lock = apr_global_mutex_lockfile(authn_cache_mutex);
    rv = apr_global_mutex_child_init(&authn_cache_mutex, lock, p);
    if (rv != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s, APLOGNO(01678)
                     "failed to initialise mutex in child_init");
    }
}

static const char *authn_cache_socache(cmd_parms *cmd, void *CFG,
                                       const char *arg)
{
    const char *errmsg = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    const char *sep, *name;

    if (errmsg)
        return errmsg;

    /* Argument is of form 'name:args' or just 'name'. */
    sep = ap_strchr_c(arg, ':');
    if (sep) {
        name = apr_pstrmemdup(cmd->pool, arg, sep - arg);
        sep++;
    }
    else {
        name = arg;
    }

    socache_provider = ap_lookup_provider(AP_SOCACHE_PROVIDER_GROUP, name,
                                          AP_SOCACHE_PROVIDER_VERSION);
    if (socache_provider == NULL) {
        errmsg = apr_psprintf(cmd->pool,
                              "Unknown socache provider '%s'. Maybe you need "
                              "to load the appropriate socache module "
                              "(mod_socache_%s?)", arg, arg);
    }
    else {
        errmsg = socache_provider->create(&socache_instance, sep,
                                          cmd->temp_pool, cmd->pool);
    }

    if (errmsg) {
        errmsg = apr_psprintf(cmd->pool, "AuthnCacheSOCache: %s", errmsg);
    }
    return errmsg;
}

static const char *authn_cache_enable(cmd_parms *cmd, void *CFG)
{
    const char *errmsg = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    configured = 1;
    return errmsg;
}

static const char *const directory = "directory";
static void* authn_cache_dircfg_create(apr_pool_t *pool, char *s)
{
    authn_cache_dircfg *ret = apr_palloc(pool, sizeof(authn_cache_dircfg));
    ret->timeout = apr_time_from_sec(300);
    ret->providers = NULL;
    ret->context = directory;
    ret->timeout_set = 0;
    return ret;
}

/* not sure we want this.  Might be safer to document use-all-or-none */
static void* authn_cache_dircfg_merge(apr_pool_t *pool, void *BASE, void *ADD)
{
    authn_cache_dircfg *base = BASE;
    authn_cache_dircfg *add = ADD;
    authn_cache_dircfg *ret = apr_pmemdup(pool, add, sizeof(authn_cache_dircfg));
    /* preserve context and timeout if not set here */
    if (add->context == directory) {
        ret->context = base->context;
    }
    if (!add->timeout_set) {
        ret->timeout = base->timeout;
        ret->timeout_set = base->timeout_set;
    }
    if (add->providers == NULL) {
        ret->providers = base->providers;
    }
    return ret;
}

static const char *authn_cache_setprovider(cmd_parms *cmd, void *CFG,
                                           const char *arg)
{
    authn_cache_dircfg *cfg = CFG;
    if (cfg->providers == NULL) {
        cfg->providers = apr_array_make(cmd->pool, 4, sizeof(const char*));
    }
    APR_ARRAY_PUSH(cfg->providers, const char*) = arg;
    /* The cache is only set up at startup, so cannot be brought into
     * use by an htaccess file. */
    if (ap_check_cmd_context(cmd, NOT_IN_HTACCESS) == NULL) {
        configured = 1;
    }
    return NULL;
}

static const char *authn_cache_timeout(cmd_parms *cmd, void *CFG,
                                       const char *arg)
{
    authn_cache_dircfg *cfg = CFG;
    apr_off_t secs;

    if (!ap_parse_strict_length(&secs, arg) || secs > APR_INT32_MAX) {
        return "AuthnCacheTimeout must be a number of seconds between 0 and "
               "2147483647";
    }
    cfg->timeout = apr_time_from_sec(secs);
    cfg->timeout_set = 1;
    return NULL;
}

static const command_rec authn_cache_cmds[] =
{
    /* global stuff: cache and mutex */
    AP_INIT_TAKE1("AuthnCacheSOCache", authn_cache_socache, NULL, RSRC_CONF,
                  "socache provider for authn cache"),
    AP_INIT_NO_ARGS("AuthnCacheEnable", authn_cache_enable, NULL, RSRC_CONF,
                    "enable socache configuration in htaccess even if not enabled anywhere else"),
    /* per-dir stuff */
    AP_INIT_ITERATE("AuthnCacheProvideFor", authn_cache_setprovider, NULL,
                    OR_AUTHCFG, "Determine what authn providers to cache for"),
    AP_INIT_TAKE1("AuthnCacheTimeout", authn_cache_timeout, NULL,
                  OR_AUTHCFG, "Timeout (secs) for cached credentials"),
    AP_INIT_TAKE1("AuthnCacheContext", ap_set_string_slot,
                  (void*)APR_OFFSETOF(authn_cache_dircfg, context),
                  ACCESS_CONF, "Context for authn cache"),
    {NULL}
};

static const char *construct_key(request_rec *r, const char *context,
                                 const char *provider, const char *user,
                                 const char *realm)
{
    const char *type = ap_auth_type(r);
    char *ltype = apr_pstrdup(r->pool, type ? type : "");

    /* AuthType is not case-sensitive. */
    ap_str_tolower(ltype);

    /* handle "special" context values */
    if (!strcmp(context, directory)) {
        const char *slash = ap_strrchr_c(r->uri, '/');
        /* The port is that configured for the server, not
         * ap_get_server_port(), which the client can choose in the
         * Host header.
         *
         * The directory context identifies an entry by the server and
         * the directory of the request URI.  Within one directory,
         * entries are separated by the provider and realm mixed into
         * the key below; a configuration that varies the credential
         * source within a single directory and realm (for example
         * <Files> sections with different AuthUserFile settings) must
         * use distinct AuthName values or a custom AuthnCacheContext
         * to keep the sources apart, as the documentation states.
         */
        if (slash) {
            context = apr_psprintf(r->pool, "%s:%u%.*s",
                                   r->server->server_hostname,
                                   (unsigned)r->server->port,
                                   (int)(slash - r->uri), r->uri);
        }
        else {
            context = apr_psprintf(r->pool, "%s:%u%s",
                                   r->server->server_hostname,
                                   (unsigned)r->server->port, r->uri);
        }
    }
    else if (!strcmp(context, "server")) {
        context = apr_psprintf(r->pool, "%s:%u",
                               r->server->server_hostname,
                               (unsigned)r->server->port);
    }
    /* any other context value is literal */

    if (realm == NULL) {
        /* Basic auth: the protection space (AuthName) is the realm. */
        realm = ap_auth_name(r);
    }

    /* The key is bound to the provider that produced the entry, so a
     * hash stored by one credential source is never validated against
     * a request for another, and to the realm, so entries are not
     * shared between protection spaces.  It is bound to the auth type
     * since what is cached differs between them: a password hash for
     * Basic, the hash of user, realm and password for Digest.
     *
     * Each field is joined with its byte length prefixed so that the
     * key is injective: a field that itself contains the ':' delimiter
     * (a form-submitted or Digest username, a realm, or a "host:port"
     * context) cannot shift a field boundary and collide with a
     * different (user, realm) tuple in another protection space.
     */
    {
        const char *fields[5];
        struct iovec vec[10];
        apr_size_t i, n = 0;

        fields[n++] = context;
        fields[n++] = provider;
        fields[n++] = ltype;
        fields[n++] = user;
        if (realm != NULL) {
            fields[n++] = realm;
        }
        for (i = 0; i < n; i++) {
            apr_size_t len = strlen(fields[i]);
            char *prefix = apr_psprintf(r->pool, "%" APR_SIZE_T_FMT ":",
                                        len);

            vec[2 * i].iov_base = prefix;
            vec[2 * i].iov_len = strlen(prefix);
            vec[2 * i + 1].iov_base = (void *)fields[i];
            vec[2 * i + 1].iov_len = len;
        }
        return apr_pstrcatv(r->pool, vec, 2 * n, NULL);
    }
}

/* Size of the buffer the lookups below read a cached value into,
 * room for its terminating NUL included.
 */
#define MAX_VAL_LEN 256

/* The cached value is the provider's data followed, for each variable
 * in env, by a NUL, its name, a NUL and its value. None of them can hold
 * a NUL, and a value without one is the data alone.
 */
static unsigned char *cache_value(apr_pool_t *p, const char *data,
                                  const apr_table_t *env, apr_size_t *len)
{
    const apr_array_header_t *arr;
    const apr_table_entry_t *elts;
    apr_size_t datalen = strlen(data);
    unsigned char *val, *pos;
    int i;

    if (env == NULL || apr_is_empty_table(env)) {
        *len = datalen;
        return (unsigned char *)data;
    }
    arr = apr_table_elts(env);
    elts = (const apr_table_entry_t *)arr->elts;

    *len = datalen;
    for (i = 0; i < arr->nelts; i++) {
        *len += 1 + strlen(elts[i].key) + 1 + strlen(elts[i].val);
    }

    pos = val = apr_palloc(p, *len);
    memcpy(pos, data, datalen);
    pos += datalen;
    for (i = 0; i < arr->nelts; i++) {
        apr_size_t keylen = strlen(elts[i].key);
        apr_size_t vallen = strlen(elts[i].val);

        *pos++ = '\0';
        memcpy(pos, elts[i].key, keylen);
        pos += keylen;
        *pos++ = '\0';
        memcpy(pos, elts[i].val, vallen);
        pos += vallen;
    }
    return val;
}

/* Terminate the data of a cached value of vallen bytes in place, with
 * val[vallen] available for that, and set the variables stored with it.
 */
static void restore_cached_env(request_rec *r, unsigned char *val,
                               unsigned int vallen)
{
    const char *end = (const char *)val + vallen;
    const char *pos;

    val[vallen] = '\0';
    pos = (const char *)val + strlen((const char *)val);
    while (pos < end) {
        const char *key = pos + 1;
        const char *value = key + strlen(key) + 1;

        if (value > end) {
            break;
        }
        apr_table_set(r->subprocess_env, key, value);
        pos = value + strlen(value);
    }
}

static void ap_authn_cache_store_env(request_rec *r, const char *module,
                                     const char *user, const char *realm,
                                     const char *data, const apr_table_t *env)
{
    apr_status_t rv;
    authn_cache_dircfg *dcfg;
    const char *key;
    apr_time_t expiry;
    unsigned char *val;
    apr_size_t vallen;

    /* first check whether we're caching for this module */
    dcfg = ap_get_module_config(r->per_dir_config, &authn_socache_module);
    if (!configured || !dcfg->providers) {
        return;
    }
    if (!ap_array_str_contains(dcfg->providers, module)) {
        return;
    }

    val = cache_value(r->pool, data, env, &vallen);
    if (env != NULL && vallen >= MAX_VAL_LEN) {
        /* Cached, it would be read back without its variables */
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(10701)
                      "authn credentials for %s not cached: %" APR_SIZE_T_FMT
                      " bytes with their variables, over the cache value "
                      "limit", user, vallen);
        return;
    }

    /* OK, we're on.  Grab mutex to do our business */
    rv = apr_global_mutex_trylock(authn_cache_mutex);
    if (APR_STATUS_IS_EBUSY(rv)) {
        /* don't wait around; just abandon it */
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, rv, r, APLOGNO(01679)
                      "authn credentials for %s not cached (mutex busy)", user);
        return;
    }
    else if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO(01680)
                      "Failed to cache authn credentials for %s in %s",
                      module, dcfg->context);
        return;
    }

    /* We have the mutex, so go ahead */
    /* first build our key and determine expiry time */
    key = construct_key(r, dcfg->context, module, user, realm);
    expiry = apr_time_now() + dcfg->timeout;

    /* store it */
    rv = socache_provider->store(socache_instance, r->server,
                                 (unsigned char*)key, strlen(key), expiry,
                                 val, vallen, r->pool);
    if (rv == APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01681)
                      "Cached authn credentials for %s in %s",
                      user, dcfg->context);
    }
    else {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO(01682)
                      "Failed to cache authn credentials for %s in %s",
                      module, dcfg->context);
    }

    /* We're done with the mutex */
    rv = apr_global_mutex_unlock(authn_cache_mutex);
    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO(01683) "Failed to release mutex!");
    }
}

static void ap_authn_cache_store(request_rec *r, const char *module,
                                 const char *user, const char *realm,
                                 const char* data)
{
    ap_authn_cache_store_env(r, module, user, realm, data, NULL);
}

/* Retrieve a cached entry by key.  Providers flagged AP_SOCACHE_FLAG_NOTMPSAFE
 * (shmcb, dbm) are not safe for concurrent access: they update shared state in
 * place, even on retrieval, so a store running in another thread or process can
 * leave a reader looking at an inconsistent index or data area.  Serialise such
 * access with the same mutex used for storing.  Thread-safe providers need no
 * lock.
 */
static apr_status_t authn_cache_retrieve(request_rec *r, const char *key,
                                         unsigned char *val,
                                         unsigned int *vallen)
{
    apr_status_t rv;
    int locked = 0;

    if (socache_provider->flags & AP_SOCACHE_FLAG_NOTMPSAFE) {
        rv = apr_global_mutex_lock(authn_cache_mutex);
        if (rv != APR_SUCCESS) {
            return rv;
        }
        locked = 1;
    }

    rv = socache_provider->retrieve(socache_instance, r->server,
                                    (unsigned char*)key, strlen(key),
                                    val, vallen, r->pool);

    if (locked) {
        apr_global_mutex_unlock(authn_cache_mutex);
    }

    return rv;
}

static authn_status check_password(request_rec *r, const char *user,
                                   const char *password)
{
    /* construct key
     * look it up
     * if found, test password
     */
    apr_status_t rv;
    const char *key;
    authn_cache_dircfg *dcfg;
    unsigned char val[MAX_VAL_LEN];
    unsigned int vallen = MAX_VAL_LEN - 1;
    int i;
    dcfg = ap_get_module_config(r->per_dir_config, &authn_socache_module);
    if (!configured || !dcfg->providers) {
        return AUTH_USER_NOT_FOUND;
    }
    /* Entries are stored under the key of the provider that produced
     * them; try each provider this configuration caches for.
     */
    rv = APR_NOTFOUND;
    for (i = 0; i < dcfg->providers->nelts; i++) {
        const char *provider = APR_ARRAY_IDX(dcfg->providers, i,
                                             const char *);
        vallen = MAX_VAL_LEN - 1;
        key = construct_key(r, dcfg->context, provider, user, NULL);
        rv = authn_cache_retrieve(r, key, val, &vallen);
        if (rv == APR_SUCCESS || !APR_STATUS_IS_NOTFOUND(rv)) {
            break;
        }
    }

    if (APR_STATUS_IS_NOTFOUND(rv)) {
        /* not found - just return */
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01684)
                      "Authn cache: no credentials found for %s", user);
        return AUTH_USER_NOT_FOUND;
    }
    else if (rv == APR_SUCCESS) {
        /* OK, we got a value */
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01685)
                      "Authn cache: found credentials for %s", user);
        restore_cached_env(r, val, vallen);
    }
    else {
        /* error: give up and pass the buck */
        /* FIXME: getting this for NOTFOUND - prolly a bug in mod_socache */
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO(01686)
                      "Error accessing authentication cache");
        return AUTH_USER_NOT_FOUND;
    }

    rv = ap_password_validate(r, user, password, (char*) val);
    if (rv != APR_SUCCESS) {
        return AUTH_DENIED;
    }

    return AUTH_GRANTED;
}

static authn_status get_realm_hash(request_rec *r, const char *user,
                                   const char *realm, char **rethash)
{
    apr_status_t rv;
    const char *key;
    authn_cache_dircfg *dcfg;
    unsigned char val[MAX_VAL_LEN];
    unsigned int vallen = MAX_VAL_LEN - 1;
    int i;
    dcfg = ap_get_module_config(r->per_dir_config, &authn_socache_module);
    if (!configured || !dcfg->providers) {
        return AUTH_USER_NOT_FOUND;
    }
    rv = APR_NOTFOUND;
    for (i = 0; i < dcfg->providers->nelts; i++) {
        const char *provider = APR_ARRAY_IDX(dcfg->providers, i,
                                             const char *);
        vallen = MAX_VAL_LEN - 1;
        key = construct_key(r, dcfg->context, provider, user, realm);
        rv = authn_cache_retrieve(r, key, val, &vallen);
        if (rv == APR_SUCCESS || !APR_STATUS_IS_NOTFOUND(rv)) {
            break;
        }
    }

    if (APR_STATUS_IS_NOTFOUND(rv)) {
        /* not found - just return */
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01687)
                      "Authn cache: no credentials found for %s", user);
        return AUTH_USER_NOT_FOUND;
    }
    else if (rv == APR_SUCCESS) {
        /* OK, we got a value */
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01688)
                      "Authn cache: found credentials for %s", user);
        restore_cached_env(r, val, vallen);
    }
    else {
        /* error: give up and pass the buck */
        /* FIXME: getting this for NOTFOUND - prolly a bug in mod_socache */
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r, APLOGNO(01689)
                      "Error accessing authentication cache");
        return AUTH_USER_NOT_FOUND;
    }
    *rethash = apr_pstrdup(r->pool, (char *)val);

    return AUTH_USER_FOUND;
}

static const authn_provider authn_cache_provider =
{
    &check_password,
    &get_realm_hash,
};

static void register_hooks(apr_pool_t *p)
{
    ap_register_auth_provider(p, AUTHN_PROVIDER_GROUP, "socache",
                              AUTHN_PROVIDER_VERSION,
                              &authn_cache_provider, AP_AUTH_INTERNAL_PER_CONF);
    APR_REGISTER_OPTIONAL_FN(ap_authn_cache_store);
    APR_REGISTER_OPTIONAL_FN(ap_authn_cache_store_env);
    ap_hook_pre_config(authn_cache_precfg, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_post_config(authn_cache_post_config, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_child_init(authn_cache_child_init, NULL, NULL, APR_HOOK_MIDDLE);
}

AP_DECLARE_MODULE(authn_socache) =
{
    STANDARD20_MODULE_STUFF,
    authn_cache_dircfg_create,
    authn_cache_dircfg_merge,
    NULL,
    NULL,
    authn_cache_cmds,
    register_hooks
};
